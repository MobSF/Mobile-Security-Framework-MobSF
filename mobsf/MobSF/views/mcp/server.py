# -*- coding: utf_8 -*-
"""Embedded Streamable HTTP MCP server endpoint for MobSF."""
import json
import logging
from urllib.parse import urlparse

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from mobsf.MobSF.security import sanitize_for_logging
from mobsf.MobSF.views.mcp.dispatcher import dispatch_tool
from mobsf.MobSF.views.mcp.registry import (
    get_tool,
    list_tools,
    validate_arguments,
)

logger = logging.getLogger(__name__)

SUPPORTED_PROTOCOL_VERSIONS = (
    '2025-06-18',
    '2025-03-26',
    '2024-11-05',
)
DEFAULT_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

_LOCALHOST_HOSTS = frozenset({'localhost', '127.0.0.1', '::1'})

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603


def _jsonrpc_response(req_id, result=None, error=None, status=200):
    """Build a JSON-RPC 2.0 JsonResponse."""
    payload = {'jsonrpc': '2.0', 'id': req_id}
    if error is not None:
        payload['error'] = error
    else:
        payload['result'] = result
    resp = JsonResponse(payload, status=status)
    resp['Content-Type'] = 'application/json; charset=utf-8'
    return resp


def _jsonrpc_error(req_id, code, message, status=200):
    """Build a JSON-RPC 2.0 error response."""
    return _jsonrpc_response(
        req_id,
        error={'code': code, 'message': message},
        status=status,
    )


def _is_origin_allowed(request):
    """Validate Origin header when present to prevent DNS rebinding."""
    origin = request.META.get('HTTP_ORIGIN')
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return False
    hostname = parsed.hostname.lower()
    if hostname in _LOCALHOST_HOSTS:
        return True
    request_host = request.get_host().split(':')[0].lower()
    if hostname == request_host:
        return True
    extra = getattr(settings, 'MCP_ALLOWED_ORIGINS', '') or ''
    allowed = {item.strip() for item in extra.split(',') if item.strip()}
    return origin in allowed


def _handle_initialize(params):
    """Handle MCP initialize handshake."""
    requested = None
    if isinstance(params, dict):
        requested = params.get('protocolVersion')
    version = (
        requested
        if requested in SUPPORTED_PROTOCOL_VERSIONS
        else DEFAULT_PROTOCOL_VERSION
    )
    return {
        'protocolVersion': version,
        'capabilities': {
            'tools': {'listChanged': False},
        },
        'serverInfo': {
            'name': 'mobsf',
            'version': getattr(settings, 'VERSION', '4.7.2'),
        },
        'instructions': (
            'MobSF MCP server exposing static and dynamic mobile security '
            'analysis REST API tools.'
        ),
    }


def _handle_tools_call(request, req_id, params):
    """Handle MCP tools/call request."""
    if not isinstance(params, dict):
        return _jsonrpc_error(
            req_id, JSONRPC_INVALID_PARAMS, 'params must be an object')
    tool_name = params.get('name')
    if not isinstance(tool_name, str) or not tool_name:
        return _jsonrpc_error(
            req_id, JSONRPC_INVALID_PARAMS, 'Missing tool name')
    spec = get_tool(tool_name)
    if spec is None:
        return _jsonrpc_error(
            req_id,
            JSONRPC_INVALID_PARAMS,
            f'Unknown tool: {sanitize_for_logging(tool_name)}',
        )
    arguments = params.get('arguments')
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _jsonrpc_error(
            req_id, JSONRPC_INVALID_PARAMS, 'arguments must be an object')
    err = validate_arguments(spec, arguments)
    if err:
        return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, err)
    result = dispatch_tool(request, spec, arguments)
    return _jsonrpc_response(req_id, result=result)


def _handle_rpc_message(request, message):
    """Route a single validated JSON-RPC 2.0 message."""
    if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
        return _jsonrpc_error(
            None, JSONRPC_INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request')
    method = message.get('method')
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(
            message.get('id'), JSONRPC_INVALID_REQUEST, 'Missing method')
    is_notification = 'id' not in message
    req_id = message.get('id')
    params = message.get('params')
    if is_notification or method.startswith('notifications/'):
        return HttpResponse(status=202)
    if method == 'initialize':
        return _jsonrpc_response(req_id, result=_handle_initialize(params))
    if method == 'ping':
        return _jsonrpc_response(req_id, result={})
    if method == 'tools/list':
        return _jsonrpc_response(req_id, result={'tools': list_tools()})
    if method == 'tools/call':
        return _handle_tools_call(request, req_id, params)
    return _jsonrpc_error(
        req_id,
        JSONRPC_METHOD_NOT_FOUND,
        f'Method not found: {sanitize_for_logging(method)}',
    )


def _check_access(request):
    """Enforce MCP enabled flag, auth flag, and Origin validation."""
    if not getattr(settings, 'MCP_ENABLED', True):
        return JsonResponse({'error': 'MCP is disabled.'}, status=404)
    if not getattr(request, '_mobsf_api_authenticated', False):
        resp = JsonResponse(
            {'error': 'You are unauthorized to make this request.'},
            status=401,
        )
        resp['WWW-Authenticate'] = 'Bearer realm="MobSF MCP"'
        return resp
    if not _is_origin_allowed(request):
        return JsonResponse({'error': 'Origin not allowed.'}, status=403)
    return None


@csrf_exempt
def mcp_endpoint(request):
    """Streamable HTTP MCP endpoint (/mcp)."""
    denied = _check_access(request)
    if denied is not None:
        return denied
    if request.method == 'DELETE':
        return HttpResponse(status=204)
    if request.method != 'POST':
        resp = JsonResponse({'error': 'Method not allowed.'}, status=405)
        resp['Allow'] = 'POST, DELETE'
        return resp
    try:
        message = json.loads(request.body.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _jsonrpc_error(None, JSONRPC_PARSE_ERROR, 'Parse error', status=400)
    return _handle_rpc_message(request, message)
