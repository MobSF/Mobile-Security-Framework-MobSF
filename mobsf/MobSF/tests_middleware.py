# -*- coding: utf_8 -*-
"""Tests for MobSF middleware."""
import gzip
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse, StreamingHttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import ResolverMatch

from mobsf.MobSF.middleware import CompressionMiddleware
from mobsf.MobSF.views.api.api_middleware import RestApiAuthMiddleware
from mobsf.MobSF.views.authentication import login_required
from mobsf.MobSF.views.authorization import (
    Permissions,
    has_permission,
    permission_required,
)

BODY = b'<html>' + b'report row\n' * 500 + b'</html>'


class CompressionMiddlewareTests(SimpleTestCase):

    def setUp(self):
        self.factory = RequestFactory()

    def _run(self, response, url_name='static_analyzer'):
        request = self.factory.get('/', HTTP_ACCEPT_ENCODING='gzip')
        request.resolver_match = ResolverMatch(
            lambda r: r, (), {}, url_name=url_name)
        middleware = CompressionMiddleware(lambda r: response)
        return middleware(request)

    def test_html_is_compressed(self):
        resp = self._run(HttpResponse(BODY, content_type='text/html'))
        self.assertEqual(resp['Content-Encoding'], 'gzip')
        self.assertEqual(gzip.decompress(resp.content), BODY)

    def test_json_is_compressed(self):
        resp = self._run(HttpResponse(
            BODY, content_type='application/json; charset=utf-8'))
        self.assertEqual(resp['Content-Encoding'], 'gzip')

    def test_binary_is_not_compressed(self):
        resp = self._run(HttpResponse(
            BODY, content_type='application/octet-stream'))
        self.assertFalse(resp.has_header('Content-Encoding'))
        self.assertEqual(resp.content, BODY)

    def test_streaming_is_not_compressed(self):
        resp = self._run(StreamingHttpResponse(
            iter([BODY]), content_type='text/event-stream'))
        self.assertFalse(resp.has_header('Content-Encoding'))
        self.assertEqual(b''.join(resp.streaming_content), BODY)

    def test_streaming_html_is_not_compressed(self):
        resp = self._run(StreamingHttpResponse(
            iter([BODY]), content_type='text/html'))
        self.assertFalse(resp.has_header('Content-Encoding'))

    def test_api_docs_is_not_compressed(self):
        resp = self._run(
            HttpResponse(BODY, content_type='text/html'),
            url_name='api_docs')
        self.assertFalse(resp.has_header('Content-Encoding'))


class RestApiAuthMiddlewareTests(SimpleTestCase):

    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = RestApiAuthMiddleware(
            lambda req: HttpResponse('ok', status=200))

    def _prefixed_request(self, script_name, path_info, **extra):
        req = self.factory.get(path_info, **extra)
        req.path_info = path_info
        req.path = f'{script_name}{path_info}'
        req.META['SCRIPT_NAME'] = script_name
        return req

    def test_root_api_rejects_unauthenticated(self):
        req = self.factory.get('/api/v1/scans')
        resp = self.middleware(req)
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(req._mobsf_api_authenticated)

    def test_prefixed_api_rejects_unauthenticated(self):
        req = self._prefixed_request('/mobsf', '/api/v1/scans')
        resp = self.middleware(req)
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(req._mobsf_api_authenticated)

    def test_prefixed_api_allows_valid_key(self):
        with mock.patch(
            'mobsf.MobSF.views.api.api_middleware.api_auth',
            return_value=True,
        ):
            req = self._prefixed_request(
                '/mobsf', '/api/v1/scans', HTTP_AUTHORIZATION='valid')
            resp = self.middleware(req)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(req._mobsf_api_authenticated)

    def test_non_api_path_sets_flag_false(self):
        req = self._prefixed_request('/mobsf', '/login/')
        resp = self.middleware(req)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(req._mobsf_api_authenticated)

    def test_mcp_rejects_unauthenticated(self):
        req = self.factory.post('/mcp', data='{}', content_type='application/json')
        resp = self.middleware(req)
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(req._mobsf_api_authenticated)
        self.assertIn('Bearer', resp['WWW-Authenticate'])

    def test_mcp_allows_valid_bearer_key(self):
        with mock.patch(
            'mobsf.MobSF.views.api.api_middleware.api_key',
            return_value='secret-key',
        ):
            req = self.factory.post(
                '/mcp',
                data='{}',
                content_type='application/json',
                HTTP_AUTHORIZATION='Bearer secret-key',
            )
            resp = self.middleware(req)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(req._mobsf_api_authenticated)

    @override_settings(MCP_ENABLED=False)
    def test_mcp_disabled_returns_404(self):
        req = self.factory.post('/mcp', data='{}', content_type='application/json')
        resp = self.middleware(req)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(req._mobsf_api_authenticated)

    @override_settings(DISABLE_AUTHENTICATION=False)
    def test_decorators_require_middleware_auth_flag(self):
        @login_required
        def login_view(request, api=False):
            return HttpResponse('ok')

        @permission_required(Permissions.SCAN)
        def perm_view(request, api=False):
            return HttpResponse('ok')

        req = self.factory.get('/api/v1/scans')
        req.user = AnonymousUser()

        # Without the middleware flag, api=True must not bypass auth.
        resp = login_view(req, api=True)
        self.assertEqual(resp.status_code, 302)
        with self.assertRaises(PermissionDenied):
            perm_view(req, api=True)
        self.assertFalse(has_permission(req, Permissions.SCAN, api=True))

        # With the middleware flag set, api=True is permitted.
        req._mobsf_api_authenticated = True
        self.assertEqual(login_view(req, api=True).status_code, 200)
        self.assertEqual(perm_view(req, api=True).status_code, 200)
        self.assertTrue(has_permission(req, Permissions.SCAN, api=True))
