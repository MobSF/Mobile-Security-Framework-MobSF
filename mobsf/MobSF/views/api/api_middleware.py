# -*- coding: utf_8 -*-
"""REST API Middleware."""
from hmac import compare_digest

from django.http import JsonResponse
from django.utils.deprecation import MiddlewareMixin
from django.conf import settings

from mobsf.MobSF.init import api_key

OK = 200


def make_api_response(data, status=OK):
    """Make API Response."""
    resp = JsonResponse(
        data=data,
        status=status,
        safe=False)
    resp['Access-Control-Allow-Origin'] = '*'
    resp['Access-Control-Allow-Methods'] = 'POST'
    resp['Access-Control-Allow-Headers'] = 'Authorization, X-Mobsf-Api-Key'
    resp['Content-Type'] = 'application/json; charset=utf-8'
    return resp


def _extract_auth_token(meta):
    """Extract API key from X-Mobsf-Api-Key or Authorization header."""
    if 'HTTP_X_MOBSF_API_KEY' in meta:
        return meta['HTTP_X_MOBSF_API_KEY']
    if 'HTTP_AUTHORIZATION' in meta:
        auth = meta['HTTP_AUTHORIZATION']
        if auth[:7].lower() == 'bearer ':
            return auth[7:].strip()
        return auth
    return None


def api_auth(meta):
    """Check if API Key Matches."""
    mobsf_api_key = api_key(settings.MOBSF_HOME)
    token = _extract_auth_token(meta)
    if token is None:
        return False
    return compare_digest(mobsf_api_key, token)


def _is_mcp_path(path_info):
    """Return True if path_info targets the embedded MCP endpoint."""
    return path_info in ('/mcp', '/mcp/')


def _make_mcp_error_response(message, status, www_authenticate=False):
    """Make JSON error response for MCP without wildcard CORS."""
    resp = JsonResponse(
        data={'error': message},
        status=status,
    )
    resp['Content-Type'] = 'application/json; charset=utf-8'
    if www_authenticate:
        resp['WWW-Authenticate'] = 'Bearer realm="MobSF MCP"'
    return resp


class RestApiAuthMiddleware(MiddlewareMixin):
    """
    Middleware.

    Middleware for REST API and MCP endpoint.
    """

    def process_request(self, request):
        """Middleware to handle API and MCP Auth."""
        request._mobsf_api_authenticated = False
        if _is_mcp_path(request.path_info):
            if not getattr(settings, 'MCP_ENABLED', True):
                return _make_mcp_error_response('MCP is disabled.', 404)
            if not api_auth(request.META):
                return _make_mcp_error_response(
                    'You are unauthorized to make this request.',
                    401,
                    www_authenticate=True,
                )
            request._mobsf_api_authenticated = True
            return
        if not request.path_info.startswith('/api/'):
            return
        if request.method == 'OPTIONS':
            return make_api_response({}, 200)
        if not api_auth(request.META):
            return make_api_response(
                {'error': 'You are unauthorized to make this request.'}, 401)
        request._mobsf_api_authenticated = True
