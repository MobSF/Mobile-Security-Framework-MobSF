"""Unit tests for mitmproxy webproxy helpers and HTTP traffic viewer."""
import json
import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import RequestFactory, SimpleTestCase, override_settings

from mobsf.DynamicAnalyzer.tools import webproxy
from mobsf.DynamicAnalyzer.views.android import (
    operations,
    tests_common,
)
from mobsf.DynamicAnalyzer.views.android.dynamic_analyzer import (
    httptools_start,
)


class WebProxyTests(SimpleTestCase):
    """Test flow file validation and traffic viewer endpoints."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.flows_root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_get_flow_file_validates_project_name(self):
        with mock.patch.object(webproxy, 'flows_dir', return_value=self.flows_root):
            valid_flow = self.flows_root / 'com.example.app.flow'
            valid_flow.write_bytes(b'')
            self.assertEqual(
                webproxy.get_flow_file('com.example.app'),
                valid_flow.resolve(),
            )
            self.assertIsNone(webproxy.get_flow_file('../outside'))
            self.assertIsNone(webproxy.get_flow_file(''))

    def test_httptools_json_returns_sorted_flows(self):
        factory = RequestFactory()
        req = factory.get('/httptools', {'project': 'com.example.app', 'json': '1'})
        req.user = mock.MagicMock(is_authenticated=True, is_staff=True)
        with mock.patch.object(webproxy, 'flows_dir', return_value=self.flows_root):
            resp = httptools_start(req)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'"sorted_flows": {}', resp.content)

    def test_parse_fuzzer_proxy_validation(self):
        self.assertEqual(
            webproxy._parse_fuzzer_proxy('http://127.0.0.1:8080'),
            'http://127.0.0.1:8080',
        )
        self.assertEqual(
            webproxy._parse_fuzzer_proxy('https://localhost:8443/'),
            'https://localhost:8443',
        )
        self.assertEqual(
            webproxy._parse_fuzzer_proxy('http://[::1]:8080'),
            'http://[::1]:8080',
        )
        for invalid in (
            '',
            'ftp://127.0.0.1:8080',
            'http://127.0.0.1',
            'http://user:pass@127.0.0.1:8080',
            'http://127.0.0.1:8080/path',
            'http://127.0.0.1:1337',
            'http://bad;host:8080',
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(webproxy._parse_fuzzer_proxy(invalid))

    def test_replay_flows_rejects_invalid_proxy_or_missing_flow(self):
        with mock.patch.object(webproxy, 'flows_dir', return_value=self.flows_root):
            ok, _ = webproxy.replay_flows('com.example.app', 'http://127.0.0.1:8080')
            self.assertFalse(ok)
            valid_flow = self.flows_root / 'com.example.app.flow'
            valid_flow.write_bytes(b'')
            ok, _ = webproxy.replay_flows('com.example.app', 'ftp://127.0.0.1:8080')
            self.assertFalse(ok)
            fake_flow = mock.MagicMock()
            with (mock.patch.object(webproxy, 'load_flows', return_value=[fake_flow]),
                  mock.patch.object(webproxy.threading, 'Thread') as mock_thread):
                ok, msg = webproxy.replay_flows(
                    'com.example.app', 'http://127.0.0.1:8080')
                self.assertTrue(ok)
                self.assertIn('http://127.0.0.1:8080', msg)
                mock_thread.return_value.start.assert_called_once()


class ExecuteAdbMissingParameterTests(SimpleTestCase):
    """A POST without ``cmd`` must not raise MultiValueDictKeyError."""

    def setUp(self):
        self.factory = RequestFactory()

    def _post(self, data):
        req = self.factory.post('/execute_adb/', data)
        req.user = mock.MagicMock(is_authenticated=True, is_staff=True)
        return operations.execute_adb(req)

    def test_missing_cmd_returns_error_payload(self):
        resp = self._post({'device': 'device-1'})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content),
            {'status': 'failed', 'message': 'Missing Parameters'})

    def test_empty_cmd_is_unchanged(self):
        resp = self._post({'cmd': ''})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content), {'status': 'ok', 'message': ''})


class ExecuteAdbCommandRestrictionTests(SimpleTestCase):
    """Test EXTENDED_ADB_COMMANDS feature flag and timeout handling."""

    def setUp(self):
        self.factory = RequestFactory()

    def _post(self, cmd):
        req = self.factory.post('/execute_adb/', {'cmd': cmd})
        req.user = mock.MagicMock(is_authenticated=True, is_staff=True)
        return operations.execute_adb(req)

    @override_settings(EXTENDED_ADB_COMMANDS=False)
    def test_disallowed_subcommands_rejected_by_default(self):
        disallowed = [
            'push /etc/passwd /data/local/tmp/passwd',
            'pull /data/local/tmp/x /tmp/x',
            'bugreport /tmp/br.zip',
            'connect 127.0.0.1:5555',
            'forward tcp:8080 tcp:8080',
            'reverse tcp:8080 tcp:8080',
            '-H 127.0.0.1 shell id',
            'shell',
        ]
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations.subprocess, 'Popen') as mock_popen):
            for cmd in disallowed:
                resp = self._post(cmd)
                self.assertEqual(resp.status_code, 200)
                body = json.loads(resp.content)
                self.assertEqual(body['status'], 'failed', msg=cmd)
            mock_popen.assert_not_called()

    @override_settings(EXTENDED_ADB_COMMANDS=False)
    def test_shell_command_preserves_quotes(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.return_value = (b'first\nsecond\n', b'')
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(
                  operations.subprocess, 'Popen', return_value=fake_proc) as popen):
            resp = self._post("shell sh -c 'echo first; echo second'")
        self.assertEqual(resp.status_code, 200)
        popen.assert_called_once_with(
            ['/usr/bin/adb', '-s', 'dev-1', 'shell',
             "sh -c 'echo first; echo second'"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)

    @override_settings(EXTENDED_ADB_COMMANDS=False)
    def test_shell_command_allowed_by_default(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.return_value = (b'uid=0(root)\n', b'')
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(
                  operations.subprocess, 'Popen', return_value=fake_proc) as popen):
            resp = self._post('shell id')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content),
            {'status': 'ok', 'message': 'uid=0(root)\n'})
        popen.assert_called_once_with(
            ['/usr/bin/adb', '-s', 'dev-1', 'shell', 'id'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        fake_proc.communicate.assert_called_once_with(timeout=30)

    @override_settings(EXTENDED_ADB_COMMANDS=False)
    def test_timeout_kills_process_and_returns_failed(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd=['adb'], timeout=30),
            (b'', b''),
        ]
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(
                  operations.subprocess, 'Popen', return_value=fake_proc)):
            resp = self._post('shell sleep 60')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content),
            {'status': 'failed', 'message': 'ADB command timed out'})
        fake_proc.kill.assert_called_once()

    @override_settings(EXTENDED_ADB_COMMANDS=True)
    def test_extended_adb_commands_allows_push_and_pull(self):
        fake_proc = mock.MagicMock()
        fake_proc.communicate.return_value = (b'1 file pulled\n', b'')
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(
                  operations.subprocess, 'Popen', return_value=fake_proc) as popen):
            resp = self._post('pull /data/local/tmp/a /tmp/a')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content),
            {'status': 'ok', 'message': '1 file pulled\n'})
        popen.assert_called_once_with(
            ['/usr/bin/adb', '-s', 'dev-1', 'pull', '/data/local/tmp/a', '/tmp/a'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)


class ActivityTesterErrorTests(SimpleTestCase):
    """Device errors must return a failed payload, not an UnboundLocalError."""

    def setUp(self):
        self.factory = RequestFactory()

    def test_device_error_returns_failed_payload(self):
        req = self.factory.post(
            '/activity_tester/',
            {'hash': 'a' * 32, 'test': 'exported'})
        req._mobsf_api_authenticated = True
        with mock.patch.object(
                tests_common,
                'get_device',
                side_effect=ValueError('No Android device selected')):
            data = tests_common.activity_tester(req, api=True)
        self.assertEqual(
            data,
            {'status': 'failed', 'message': 'No Android device selected'})

class AndroidDeviceFileTransferTests(SimpleTestCase):
    """Test host-safe Android device upload and download endpoints."""

    def setUp(self):
        self.factory = RequestFactory()

    def _upload(self, data):
        req = self.factory.post('/android/upload_file/', data)
        req.user = mock.MagicMock(is_authenticated=True, is_staff=True)
        return operations.upload_file(req)

    def _download(self, data):
        req = self.factory.post('/android/download_file/', data)
        req.user = mock.MagicMock(is_authenticated=True, is_staff=True)
        return operations.download_file(req)

    def test_upload_file_pushes_from_ephemeral_temp_path(self):
        uploaded = SimpleUploadedFile('sample.txt', b'hello-device')
        captured_args = {}

        def fake_run(args, **kwargs):
            captured_args['args'] = args
            captured_args['payload'] = Path(args[4]).read_bytes()
            return mock.MagicMock(returncode=0, stdout=b'1 file pushed', stderr=b'')

        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(operations.subprocess, 'run', side_effect=fake_run)):
            resp = self._upload({
                'file': uploaded,
                'dest_dir': '/data/local/tmp',
            })
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            json.loads(resp.content),
            {'status': 'ok', 'remote_path': '/data/local/tmp/sample.txt'})
        self.assertEqual(captured_args['payload'], b'hello-device')
        self.assertEqual(captured_args['args'][:4], [
                         '/usr/bin/adb', '-s', 'dev-1', 'push'])
        self.assertEqual(captured_args['args'][5], '/data/local/tmp/sample.txt')
        # Ephemeral temp file must be removed after the request
        self.assertFalse(Path(captured_args['args'][4]).exists())

    def test_upload_file_rejects_invalid_destination_paths(self):
        bad_dests = [
            'relative/path',
            '/data/local/tmp/../../etc',
            '/data/local/tmp\nid',
        ]
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations.subprocess, 'run') as mock_run):
            for dest in bad_dests:
                uploaded = SimpleUploadedFile('sample.txt', b'data')
                resp = self._upload({'file': uploaded, 'dest_dir': dest})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(json.loads(resp.content)['status'], 'failed', msg=dest)
            mock_run.assert_not_called()

    def test_download_file_streams_attachment_and_cleans_temp_file(self):
        pulled_path = {}

        def fake_run(args, **kwargs):
            pulled_path['local'] = Path(args[5])
            pulled_path['local'].write_bytes(b'secret-from-device')
            return mock.MagicMock(returncode=0, stdout=b'1 file pulled', stderr=b'')

        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(operations.subprocess, 'run', side_effect=fake_run)):
            resp = self._download({'file': '/data/local/tmp/dump.bin'})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp['Content-Type'], 'application/octet-stream')
        self.assertEqual(
            resp['Content-Disposition'],
            'attachment; filename="dump.bin"')
        self.assertEqual(resp['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(resp.content, b'secret-from-device')
        self.assertFalse(pulled_path['local'].exists())

    def test_download_file_rejects_invalid_paths_and_directories(self):
        bad_paths = ['', 'relative.txt', '/', '/data/../etc/passwd', '/tmp/a\nb']
        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations.subprocess, 'run') as mock_run):
            for path in bad_paths:
                resp = self._download({'file': path})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(json.loads(resp.content)['status'], 'failed', msg=path)
            mock_run.assert_not_called()

        def fake_dir_pull(args, **kwargs):
            Path(args[5]).mkdir()
            return mock.MagicMock(returncode=0, stdout=b'', stderr=b'')

        with (mock.patch.object(operations, 'get_device', return_value='dev-1'),
              mock.patch.object(operations, 'get_adb', return_value='/usr/bin/adb'),
              mock.patch.object(
                  operations.subprocess, 'run', side_effect=fake_dir_pull)):
            resp = self._download({'file': '/data/local/tmp'})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)['status'], 'failed')
