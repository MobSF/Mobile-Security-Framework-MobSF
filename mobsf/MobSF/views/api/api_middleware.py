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


def api_auth(meta):
    """Check if API Key Matches."""
    mobsf_api_key = api_key(settings.MOBSF_HOME)
    if 'HTTP_X_MOBSF_API_KEY' in meta:
        return compare_digest(mobsf_api_key, meta['HTTP_X_MOBSF_API_KEY'])
    elif 'HTTP_AUTHORIZATION' in meta:
        return compare_digest(mobsf_api_key, meta['HTTP_AUTHORIZATION'])
    return False


class RestApiAuthMiddleware(MiddlewareMixin):
    """
    Middleware.

    Middleware for REST API.
    """

    def process_request(self, request):
        """Middleware to handle API Auth."""
        request._mobsf_api_authenticated = False
        if not request.path_info.startswith('/api/'):
            return
        if request.method == 'OPTIONS':
            return make_api_response({}, 200)
        if not api_auth(request.META):
            return make_api_response(
                {'error': 'You are unauthorized to make this request.'}, 401)
        request._mobsf_api_authenticated = True
