# -*- coding: utf_8 -*-
"""Stdio-to-HTTP JSON-RPC bridge CLI for MobSF MCP (mobsf-mcp)."""
import json
import os
import sys
from urllib.parse import urlparse

import requests

DEFAULT_MOBSF_URL = 'http://127.0.0.1:8000'
DEFAULT_TIMEOUT = 300


def build_mcp_endpoint(base_url):
    """Validate MOBSF_URL and return the /mcp endpoint URL."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        raise ValueError(
            'MOBSF_URL must be an http:// or https:// URL with a host')
    return f'{base_url.rstrip("/")}/mcp'


def _forward_message(session, endpoint, raw_line, timeout):
    """Forward a single JSON-RPC line to the MobSF /mcp endpoint."""
    try:
        payload = json.loads(raw_line)
    except json.JSONDecodeError:
        return json.dumps({
            'jsonrpc': '2.0',
            'id': None,
            'error': {'code': -32700, 'message': 'Parse error'},
        })
    req_id = payload.get('id') if isinstance(payload, dict) else None
    is_notification = isinstance(payload, dict) and 'id' not in payload
    try:
        resp = session.post(endpoint, json=payload, timeout=timeout)
    except requests.RequestException as exc:
        if is_notification:
            return None
        return json.dumps({
            'jsonrpc': '2.0',
            'id': req_id,
            'error': {'code': -32603, 'message': f'MobSF request failed: {exc}'},
        })
    if resp.status_code == 202 or not resp.text.strip():
        return None
    if resp.status_code >= 400:
        if is_notification:
            return None
        return json.dumps({
            'jsonrpc': '2.0',
            'id': req_id,
            'error': {
                'code': -32603,
                'message': f'MobSF HTTP {resp.status_code}',
            },
        })
    return resp.text.strip()


def run_bridge(
    endpoint,
    api_key,
    stdin=None,
    stdout=None,
    session=None,
    timeout=DEFAULT_TIMEOUT,
):
    """Read JSON-RPC lines from stdin and write responses to stdout."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    http = requests.Session() if session is None else session
    http.headers.update({
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json',
        'Accept': 'application/json',
    })
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        reply = _forward_message(http, endpoint, line, timeout)
        if reply is not None:
            out_stream.write(f'{reply}\n')
            out_stream.flush()


def main():
    """Entrypoint for the mobsf-mcp stdio bridge."""
    api_key = os.getenv('MOBSF_API_KEY', '').strip()
    if not api_key:
        sys.stderr.write(
            'Error: MOBSF_API_KEY environment variable is required.\n')
        raise SystemExit(1)
    base_url = os.getenv('MOBSF_URL', DEFAULT_MOBSF_URL)
    try:
        endpoint = build_mcp_endpoint(base_url)
    except ValueError as exc:
        sys.stderr.write(f'Error: {exc}\n')
        raise SystemExit(1)
    timeout = int(os.getenv('MOBSF_MCP_TIMEOUT', str(DEFAULT_TIMEOUT)))
    run_bridge(endpoint, api_key, timeout=timeout)


if __name__ == '__main__':
    main()
