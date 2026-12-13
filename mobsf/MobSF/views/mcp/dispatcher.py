# -*- coding: utf_8 -*-
"""Internal Django REST API dispatcher for MobSF MCP tools."""
import base64
import json
import logging
import queue
import threading
import time

from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import HttpRequest, QueryDict, StreamingHttpResponse

from mobsf.MobSF.security import (
    is_path_traversal,
    sanitize_filename,
    sanitize_for_logging,
)

logger = logging.getLogger(__name__)

_COPIED_META_KEYS = (
    'HTTP_HOST',
    'SERVER_NAME',
    'SERVER_PORT',
    'wsgi.url_scheme',
    'REMOTE_ADDR',
    'SCRIPT_NAME',
    'HTTP_X_FORWARDED_PROTO',
    'HTTP_X_FORWARDED_HOST',
    'HTTP_X_FORWARDED_PORT',
)

_BINARY_CONTENT_TYPES = (
    'application/pdf',
    'application/octet-stream',
    'application/vnd.tcpdump.pcap',
    'application/zip',
    'application/x-tar',
)

_UPLOAD_CONTROL_KEYS = frozenset({'filename', 'file_base64', 'content_type'})
_STREAM_CONTROL_KEYS = frozenset({'max_lines', 'timeout_seconds'})
_MAX_LOGCAT_LINES = 1000
_MAX_LOGCAT_TIMEOUT = 30
_DEFAULT_LOGCAT_LINES = 200
_DEFAULT_LOGCAT_TIMEOUT = 5


def _build_uploaded_file(arguments):
    """Validate and decode a base64 upload into a SimpleUploadedFile."""
    filename = arguments.get('filename')
    file_b64 = arguments.get('file_base64')
    if not isinstance(filename, str) or not filename.strip():
        return None, 'Missing or invalid filename'
    if not isinstance(file_b64, str) or not file_b64:
        return None, 'Missing or invalid file_base64'
    if ('/' in filename or '\\' in filename
            or is_path_traversal(filename)):
        return None, 'Invalid filename'
    safe_name = sanitize_filename(filename)
    max_bytes = getattr(
        settings, 'DATA_UPLOAD_MAX_MEMORY_SIZE', 256 * 1024 * 1024)
    max_b64_len = ((max_bytes // 3) + 2) * 4
    if len(file_b64) > max_b64_len:
        return None, 'Uploaded file exceeds maximum allowed size'
    try:
        raw = base64.b64decode(file_b64, validate=True)
    except ValueError:
        return None, 'Invalid base64 file content'
    if len(raw) > max_bytes:
        return None, 'Uploaded file exceeds maximum allowed size'
    content_type = arguments.get('content_type') or 'application/octet-stream'
    if not isinstance(content_type, str):
        content_type = 'application/octet-stream'
    return SimpleUploadedFile(safe_name, raw, content_type=content_type), None


def _populate_querydict(spec, arguments):
    """Convert MCP tool arguments into an immutable Django QueryDict."""
    qd = QueryDict('', mutable=True)
    skip_keys = set()
    if spec.file_upload:
        skip_keys.update(_UPLOAD_CONTROL_KEYS)
    if spec.streaming:
        skip_keys.update(_STREAM_CONTROL_KEYS)
    for key, value in arguments.items():
        if key in skip_keys or value is None:
            continue
        if key in spec.list_params:
            if not isinstance(value, list):
                return None, f'Parameter {key} must be a list'
            qd.setlist(f'{key}[]', [str(item) for item in value])
        else:
            qd[key] = str(value)
    qd._mutable = False
    return qd, None


def _build_internal_request(outer_request, spec, arguments):
    """Create a synthetic Django HttpRequest for an internal REST view call."""
    if not getattr(outer_request, '_mobsf_api_authenticated', False):
        raise PermissionError('Unauthenticated MCP dispatch is forbidden')
    req = HttpRequest()
    req.method = spec.method
    req.path = spec.endpoint
    req.path_info = spec.endpoint
    req.META = {
        key: outer_request.META[key]
        for key in _COPIED_META_KEYS
        if key in outer_request.META
    }
    req.META['REQUEST_METHOD'] = spec.method
    req.META.setdefault('SERVER_NAME', 'localhost')
    req.META.setdefault('SERVER_PORT', '8000')
    req.user = getattr(outer_request, 'user', AnonymousUser())
    req.session = getattr(outer_request, 'session', {})
    req._mobsf_api_authenticated = True
    params, err = _populate_querydict(spec, arguments)
    if err:
        return None, err
    if spec.method == 'GET':
        req.GET = params
    else:
        req.POST = params
    if spec.file_upload:
        uploaded, err = _build_uploaded_file(arguments)
        if err:
            return None, err
        req.FILES['file'] = uploaded
    return req, None


def _read_streaming_response(response, arguments):
    """Consume a bounded number of chunks from a StreamingHttpResponse."""
    max_lines = arguments.get('max_lines', _DEFAULT_LOGCAT_LINES)
    timeout = arguments.get('timeout_seconds', _DEFAULT_LOGCAT_TIMEOUT)
    max_lines = max(1, min(int(max_lines), _MAX_LOGCAT_LINES))
    timeout = max(1, min(int(timeout), _MAX_LOGCAT_TIMEOUT))
    line_queue = queue.Queue()
    stop_event = threading.Event()

    def _reader():
        count = 0
        try:
            for chunk in response.streaming_content:
                if stop_event.is_set() or count >= max_lines:
                    break
                text = (
                    chunk.decode('utf-8', errors='replace')
                    if isinstance(chunk, bytes)
                    else str(chunk)
                )
                line_queue.put(text)
                count += 1
        except Exception as exc:
            line_queue.put(exc)
        finally:
            line_queue.put(None)

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    lines = []
    deadline = time.monotonic() + timeout
    try:
        while len(lines) < max_lines:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                item = line_queue.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                continue
            if item is None:
                break
            if isinstance(item, Exception):
                break
            lines.append(item)
    finally:
        stop_event.set()
        cancel = getattr(response, '_mobsf_cancel', None)
        if callable(cancel):
            cancel()
        thread.join(timeout=2.0)
        try:
            response.close()
        except ValueError:
            pass
    return {
        'content': [{'type': 'text', 'text': ''.join(lines)}],
        'isError': response.status_code >= 400,
    }


def _is_binary_response(response):
    """Return True if an HttpResponse carries binary download content."""
    content_type = response.get('Content-Type', '').split(';')[0].strip().lower()
    if content_type in _BINARY_CONTENT_TYPES or content_type.startswith('image/'):
        return True
    disposition = response.get('Content-Disposition', '').lower()
    return 'attachment' in disposition


def _format_binary_response(spec, response):
    """Format a binary HttpResponse as an MCP resource + summary."""
    content_type = (
        response.get('Content-Type', 'application/octet-stream')
        .split(';')[0]
        .strip()
    )
    raw = response.content
    encoded = base64.b64encode(raw).decode('ascii')
    summary = json.dumps({
        'tool': spec.name,
        'content_type': content_type,
        'size_bytes': len(raw),
    })
    return {
        'content': [
            {'type': 'text', 'text': summary},
            {
                'type': 'resource',
                'resource': {
                    'uri': f'mobsf://{spec.name}/download',
                    'mimeType': content_type,
                    'blob': encoded,
                },
            },
        ],
        'isError': response.status_code >= 400,
    }


def _format_http_response(spec, response, arguments):
    """Convert a Django HttpResponse into an MCP CallToolResult."""
    if isinstance(response, StreamingHttpResponse):
        return _read_streaming_response(response, arguments)
    if _is_binary_response(response):
        return _format_binary_response(spec, response)
    text = response.content.decode('utf-8', errors='replace')
    return {
        'content': [{'type': 'text', 'text': text}],
        'isError': response.status_code >= 400,
    }


def dispatch_tool(outer_request, spec, arguments):
    """Dispatch an MCP tool call to its underlying MobSF REST API view."""
    internal_req, err = _build_internal_request(outer_request, spec, arguments)
    if err is not None:
        return {
            'content': [{'type': 'text', 'text': json.dumps({'error': err})}],
            'isError': True,
        }
    try:
        response = spec.view(internal_req)
    except Exception:
        logger.exception(
            'MCP tool dispatch failed for %s',
            sanitize_for_logging(spec.name),
        )
        return {
            'content': [{
                'type': 'text',
                'text': json.dumps({'error': 'Internal error executing tool'}),
            }],
            'isError': True,
        }
    return _format_http_response(spec, response, arguments)
