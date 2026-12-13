# -*- coding: utf_8 -*-
"""Tests for the embedded MobSF MCP server and stdio bridge."""
import base64
import io
import json
from unittest import mock

from django.http import HttpResponse, JsonResponse, StreamingHttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings

from mobsf.MobSF import urls as mobsf_urls
from mobsf.MobSF.views.api.api_middleware import RestApiAuthMiddleware
from mobsf.MobSF.views.mcp import dispatcher, registry, server, stdio_bridge
from mobsf.MobSF.views.mcp.spec import ToolSpec, build_schema

TEST_KEY = '0123456789abcdef' * 4


class McpServerProtocolTests(SimpleTestCase):
    """Tests for JSON-RPC 2.0 protocol, Origin checks, and auth on /mcp."""

    def setUp(self):
        self.factory = RequestFactory()
        self.middleware = RestApiAuthMiddleware(server.mcp_endpoint)

    def _call(self, body=None, method='POST', headers=None, authenticated=True):
        extra = dict(headers or {})
        if authenticated and 'HTTP_AUTHORIZATION' not in extra:
            extra.setdefault('HTTP_X_MOBSF_API_KEY', TEST_KEY)
        if method == 'POST':
            raw = (
                json.dumps(body).encode('utf-8')
                if isinstance(body, (dict, list))
                else (body or b'')
            )
            req = self.factory.post(
                '/mcp',
                data=raw,
                content_type='application/json',
                **extra,
            )
        elif method == 'GET':
            req = self.factory.get('/mcp', **extra)
        elif method == 'DELETE':
            req = self.factory.delete('/mcp', **extra)
        else:
            req = self.factory.generic(method, '/mcp', **extra)
        with mock.patch(
            'mobsf.MobSF.views.api.api_middleware.api_key',
            return_value=TEST_KEY,
        ):
            return self.middleware(req)

    def test_unauthenticated_rejected_with_401(self):
        resp = self._call({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
                          authenticated=False)
        self.assertEqual(resp.status_code, 401)
        self.assertIn('Bearer', resp['WWW-Authenticate'])
        self.assertNotIn('Access-Control-Allow-Origin', resp)

    def test_wrong_bearer_token_rejected(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_AUTHORIZATION': 'Bearer wrong-key'},
            authenticated=False,
        )
        self.assertEqual(resp.status_code, 401)

    def test_bearer_token_accepted(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_AUTHORIZATION': f'Bearer {TEST_KEY}'},
            authenticated=False,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)['result'], {})

    def test_raw_authorization_header_accepted(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_AUTHORIZATION': TEST_KEY},
            authenticated=False,
        )
        self.assertEqual(resp.status_code, 200)

    @override_settings(MCP_ENABLED=False)
    def test_disabled_mcp_returns_404(self):
        resp = self._call({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
        self.assertEqual(resp.status_code, 404)

    def test_disallowed_origin_returns_403(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_ORIGIN': 'https://evil.example.com'},
        )
        self.assertEqual(resp.status_code, 403)

    def test_forged_host_matching_origin_still_rejected(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={
                'HTTP_HOST': 'attacker.example',
                'HTTP_ORIGIN': 'http://attacker.example',
            },
        )
        self.assertEqual(resp.status_code, 403)

    def test_localhost_origin_allowed(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_ORIGIN': 'http://127.0.0.1:8000'},
        )
        self.assertEqual(resp.status_code, 200)

    @override_settings(MCP_ALLOWED_ORIGINS='https://trusted.example.com')
    def test_configured_allowed_origin_permitted(self):
        resp = self._call(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            headers={'HTTP_ORIGIN': 'https://trusted.example.com'},
        )
        self.assertEqual(resp.status_code, 200)

    def test_get_returns_405_and_delete_returns_204(self):
        get_resp = self._call(method='GET')
        self.assertEqual(get_resp.status_code, 405)
        self.assertIn('POST', get_resp['Allow'])
        del_resp = self._call(method='DELETE')
        self.assertEqual(del_resp.status_code, 204)

    def test_initialize_handshake(self):
        resp = self._call({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'initialize',
            'params': {'protocolVersion': '2025-03-26'},
        })
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)['result']
        self.assertEqual(data['protocolVersion'], '2025-03-26')
        self.assertEqual(data['serverInfo']['name'], 'mobsf')
        self.assertIn('tools', data['capabilities'])

    def test_notification_returns_202(self):
        resp = self._call({
            'jsonrpc': '2.0',
            'method': 'notifications/initialized',
        })
        self.assertEqual(resp.status_code, 202)

    def test_request_with_id_and_notifications_prefix_returns_method_not_found(self):
        resp = self._call({
            'jsonrpc': '2.0',
            'id': 9,
            'method': 'notifications/unknown',
        })
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)['error']['code'], -32601)

    def test_parse_error_and_invalid_method(self):
        bad_json = self._call(body=b'{not json')
        self.assertEqual(bad_json.status_code, 400)
        self.assertEqual(json.loads(bad_json.content)['error']['code'], -32700)

        bad_method = self._call({
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'nonexistent/method',
        })
        self.assertEqual(json.loads(bad_method.content)['error']['code'], -32601)

    def test_tools_list_covers_all_rest_api_endpoints(self):
        resp = self._call({'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list'})
        self.assertEqual(resp.status_code, 200)
        tools = json.loads(resp.content)['result']['tools']
        self.assertGreaterEqual(len(tools), 70)

        registered_endpoints = {spec.endpoint for spec in registry.TOOLS.values()}
        url_endpoints = set()
        for pattern in mobsf_urls.urlpatterns:
            raw = pattern.pattern.regex.pattern
            if raw.startswith('^api/v1/'):
                url_endpoints.add('/' + raw.lstrip('^').rstrip('$'))
        self.assertEqual(url_endpoints, registered_endpoints)

    def test_destructive_tools_carry_destructive_annotation(self):
        for name in (
            'mobsf_delete_scan',
            'mobsf_android_adb_command',
            'mobsf_frida_get_dependencies',
            'mobsf_ios_ssh_execute',
            'mobsf_ios_device_ssh_execute',
            'mobsf_ios_corellium_destroy_instance',
        ):
            spec = registry.get_tool(name)
            self.assertIsNotNone(spec)
            self.assertTrue(spec.annotations.get('destructiveHint'))

    def test_tools_call_rejects_unknown_tool_and_invalid_params(self):
        unknown = self._call({
            'jsonrpc': '2.0',
            'id': 4,
            'method': 'tools/call',
            'params': {'name': 'no_such_tool', 'arguments': {}},
        })
        self.assertEqual(json.loads(unknown.content)['error']['code'], -32602)

        missing = self._call({
            'jsonrpc': '2.0',
            'id': 5,
            'method': 'tools/call',
            'params': {'name': 'mobsf_scan', 'arguments': {}},
        })
        self.assertEqual(json.loads(missing.content)['error']['code'], -32602)

        extra = self._call({
            'jsonrpc': '2.0',
            'id': 6,
            'method': 'tools/call',
            'params': {
                'name': 'mobsf_scan',
                'arguments': {'hash': 'a' * 32, 'unexpected': '1'},
            },
        })
        self.assertEqual(json.loads(extra.content)['error']['code'], -32602)

        null_param = self._call({
            'jsonrpc': '2.0',
            'id': 7,
            'method': 'tools/call',
            'params': {
                'name': 'mobsf_android_logcat',
                'arguments': {'package': 'com.example.app', 'max_lines': None},
            },
        })
        self.assertEqual(json.loads(null_param.content)['error']['code'], -32602)


class McpDispatcherTests(SimpleTestCase):
    """Tests for internal REST API dispatch, uploads, binary, and streaming."""

    def setUp(self):
        self.factory = RequestFactory()

    def _authed_request(self):
        req = self.factory.post('/mcp')
        req._mobsf_api_authenticated = True
        return req

    def test_dispatch_fails_closed_without_auth_flag(self):
        req = self.factory.post('/mcp')
        req._mobsf_api_authenticated = False
        spec = registry.get_tool('mobsf_recent_scans')
        with self.assertRaises(PermissionError):
            dispatcher.dispatch_tool(req, spec, {})

    def test_dispatch_get_query_params(self):
        captured = {}

        def fake_view(req):
            captured['method'] = req.method
            captured['page'] = req.GET.get('page')
            captured['authed'] = req._mobsf_api_authenticated
            captured['has_session'] = hasattr(req, 'session')
            return JsonResponse({'content': []})

        spec = ToolSpec(
            name='test_get',
            description='test',
            endpoint='/api/v1/scans',
            method='GET',
            view=fake_view,
            input_schema=build_schema({'page': {'type': 'integer'}}),
        )
        res = dispatcher.dispatch_tool(self._authed_request(), spec, {'page': 2})
        self.assertFalse(res['isError'])
        self.assertEqual(captured['method'], 'GET')
        self.assertEqual(captured['page'], '2')
        self.assertTrue(captured['authed'])
        self.assertTrue(captured['has_session'])

    def test_dispatch_list_param_scripts(self):
        captured = {}

        def fake_view(req):
            captured['scripts'] = req.POST.getlist('scripts[]')
            captured['device'] = req.POST.get('device')
            return JsonResponse({'status': 'ok'})

        spec = ToolSpec(
            name='test_list',
            description='test',
            endpoint='/api/v1/frida/get_script',
            method='POST',
            view=fake_view,
            list_params=('scripts',),
            input_schema=build_schema(),
        )
        res = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'device': 'android', 'scripts': ['default', 'root_bypass']},
        )
        self.assertFalse(res['isError'])
        self.assertEqual(captured['scripts'], ['default', 'root_bypass'])
        self.assertEqual(captured['device'], 'android')

    def test_dispatch_binary_pdf_response(self):
        pdf_bytes = b'%PDF-1.4 sample'

        def fake_pdf(req):
            return HttpResponse(pdf_bytes, content_type='application/pdf')

        spec = ToolSpec(
            name='mobsf_download_pdf',
            description='test',
            endpoint='/api/v1/download_pdf',
            method='POST',
            view=fake_pdf,
            input_schema=build_schema(),
        )
        res = dispatcher.dispatch_tool(
            self._authed_request(), spec, {'hash': 'a' * 32})
        self.assertFalse(res['isError'])
        self.assertEqual(len(res['content']), 2)
        resource = res['content'][1]['resource']
        self.assertEqual(resource['mimeType'], 'application/pdf')
        self.assertEqual(base64.b64decode(resource['blob']), pdf_bytes)

    def test_dispatch_file_upload_valid_and_security_guards(self):
        captured = {}

        def fake_upload(req):
            uploaded = req.FILES['file']
            captured['name'] = uploaded.name
            captured['data'] = uploaded.read()
            return JsonResponse({'status': 'success'})

        spec = ToolSpec(
            name='mobsf_upload',
            description='test',
            endpoint='/api/v1/upload',
            method='POST',
            view=fake_upload,
            file_upload=True,
            input_schema=build_schema(),
        )
        payload = base64.b64encode(b'PK\x03\x04test').decode('ascii')
        ok = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'filename': 'app.apk', 'file_base64': payload},
        )
        self.assertFalse(ok['isError'])
        self.assertEqual(captured['name'], 'app.apk')
        self.assertEqual(captured['data'], b'PK\x03\x04test')

        traversal = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'filename': '../secret.apk', 'file_base64': payload},
        )
        self.assertTrue(traversal['isError'])

        bad_b64 = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'filename': 'app.apk', 'file_base64': '!!!not-base64!!!'},
        )
        self.assertTrue(bad_b64['isError'])

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=8)
    def test_dispatch_file_upload_size_limit(self):
        spec = registry.get_tool('mobsf_upload')
        oversized = base64.b64encode(b'0123456789abcdef').decode('ascii')
        res = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'filename': 'big.apk', 'file_base64': oversized},
        )
        self.assertTrue(res['isError'])

    def test_dispatch_streaming_logcat_bounded_and_closed(self):
        closed = {'value': False}

        def generator():
            try:
                for idx in range(50):
                    yield f'data:line-{idx}\n\n'
            finally:
                closed['value'] = True

        def fake_logcat(req):
            return StreamingHttpResponse(
                generator(), content_type='text/event-stream')

        spec = ToolSpec(
            name='mobsf_android_logcat',
            description='test',
            endpoint='/api/v1/android/logcat',
            method='POST',
            view=fake_logcat,
            streaming=True,
            input_schema=build_schema(),
        )
        res = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'package': 'com.example.app', 'max_lines': 3, 'timeout_seconds': 2},
        )
        self.assertFalse(res['isError'])
        self.assertIn('line-0', res['content'][0]['text'])
        self.assertIn('line-2', res['content'][0]['text'])
        self.assertNotIn('line-10', res['content'][0]['text'])
        self.assertTrue(closed['value'])

    def test_dispatch_streaming_logcat_invokes_cancel_on_timeout(self):
        import threading

        unblock = threading.Event()
        cancelled = {'value': False}

        def generator():
            yield ':ok\n\n'
            unblock.wait(timeout=5)

        def cancel_hook():
            cancelled['value'] = True
            unblock.set()

        def fake_logcat(req):
            resp = StreamingHttpResponse(
                generator(), content_type='text/event-stream')
            resp._mobsf_cancel = cancel_hook
            return resp

        spec = ToolSpec(
            name='mobsf_android_logcat',
            description='test',
            endpoint='/api/v1/android/logcat',
            method='POST',
            view=fake_logcat,
            streaming=True,
            input_schema=build_schema(),
        )
        res = dispatcher.dispatch_tool(
            self._authed_request(),
            spec,
            {'package': 'com.example.app', 'max_lines': 10, 'timeout_seconds': 1},
        )
        self.assertFalse(res['isError'])
        self.assertTrue(cancelled['value'])


class McpStdioBridgeTests(SimpleTestCase):
    """Tests for the mobsf-mcp stdio-to-HTTP bridge."""

    def test_build_mcp_endpoint_validation(self):
        self.assertEqual(
            stdio_bridge.build_mcp_endpoint('http://127.0.0.1:8000/'),
            'http://127.0.0.1:8000/mcp',
        )
        with self.assertRaises(ValueError):
            stdio_bridge.build_mcp_endpoint('file:///etc/passwd')

    def test_run_bridge_forwards_bearer_and_skips_202(self):
        fake_session = mock.MagicMock()
        fake_session.headers = {}
        resp_ok = mock.MagicMock(
            status_code=200,
            text='{"jsonrpc":"2.0","id":1,"result":{}}',
        )
        resp_202 = mock.MagicMock(status_code=202, text='')
        fake_session.post.side_effect = [resp_ok, resp_202]

        stdin = io.StringIO(
            '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
        )
        stdout = io.StringIO()
        stdio_bridge.run_bridge(
            'http://127.0.0.1:8000/mcp',
            TEST_KEY,
            stdin=stdin,
            stdout=stdout,
            session=fake_session,
        )
        self.assertEqual(
            fake_session.headers['Authorization'], f'Bearer {TEST_KEY}')
        lines = stdout.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])['id'], 1)

    def test_run_bridge_returns_error_on_empty_502_body(self):
        fake_session = mock.MagicMock()
        fake_session.headers = {}
        fake_session.post.return_value = mock.MagicMock(status_code=502, text='')

        stdin = io.StringIO('{"jsonrpc":"2.0","id":7,"method":"ping"}\n')
        stdout = io.StringIO()
        stdio_bridge.run_bridge(
            'http://127.0.0.1:8000/mcp',
            TEST_KEY,
            stdin=stdin,
            stdout=stdout,
            session=fake_session,
        )
        reply = json.loads(stdout.getvalue().strip())
        self.assertEqual(reply['id'], 7)
        self.assertEqual(reply['error']['code'], -32603)
        self.assertIn('502', reply['error']['message'])
