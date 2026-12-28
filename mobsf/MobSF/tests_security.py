"""Unit tests for mobsf.MobSF.security."""
import os
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
import warnings
import zipfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, override_settings
from django.urls import Resolver404, resolve

from mobsf.DynamicAnalyzer.views.android.environment import Environment
from mobsf.MobSF import security
from mobsf.MobSF.security import (
    clean_filename,
    cmd_injection_check,
    fixed_endpoint_request,
    is_attack_pattern,
    is_disallowed_ip,
    is_path_traversal,
    is_pipe_or_link,
    is_safe_ios_container_path,
    is_safe_path,
    is_safe_windows_batch_arg,
    safe_request,
    safe_stream_request,
    sanitize_filename,
    sanitize_for_logging,
    sanitize_redirect,
    sanitize_svg,
    subprocess_hook,
    validate_zip_expansion,
)
from mobsf.MobSF.utils import sha256
from mobsf.StaticAnalyzer.views.android import converter, playstore
from mobsf.StaticAnalyzer.views.common.shared_func import (
    _iter_ar_archive,
    ar_os,
    unzip,
)
from mobsf.StaticAnalyzer.views.ios import appstore


class SanitizeRedirectTests(SimpleTestCase):

    def test_relative_paths_allowed(self):
        self.assertEqual(sanitize_redirect('/home'), '/home')
        self.assertEqual(
            sanitize_redirect('/static_analyzer/?name=a'),
            '/static_analyzer/?name=a')

    def test_open_redirect_variants_blocked(self):
        for url in ('//evil.com', '/\\evil.com', '/\t/evil.com',
                    '/\n/evil.com', '/\r/evil.com', 'https://evil.com',
                    '\\\\evil.com', 'evil.com', ' //evil.com',
                    'javascript:alert(1)', '', None):
            with self.subTest(url=url):
                self.assertEqual(sanitize_redirect(url), '/')


class PathTraversalTests(SimpleTestCase):

    def test_traversal_detected(self):
        for path in ('../etc/passwd', 'a/../../b', '..\\windows',
                     '/etc/passwd', '\\\\server\\share\\x', 'C:\\x',
                     'C:foo', '%2e%2e/x', '%252e%252e/x', 'a\x00b',
                     '\uff0e\uff0e\uff0fx', '\uff0e\uff0e\uff3cx',
                     '\uff05\uff12\uff45\uff05\uff12\uff45/x'):
            with self.subTest(path=path):
                self.assertTrue(is_path_traversal(path))

    @mock.patch.object(security, 'IS_WINDOWS', False)
    def test_safe_paths(self):
        for path in ('res/drawable/icon.png', 'com/example/con/Foo.java',
                     'AndroidManifest.xml', 'a/./b.txt', '', None):
            with self.subTest(path=path):
                self.assertFalse(is_path_traversal(path))

    @mock.patch.object(security, 'IS_WINDOWS', True)
    def test_windows_only_checks(self):
        for path in ('file.txt:stream', 'CON', 'nul.txt', 'a/COM1.log',
                     'LPT9', 'conin$', 'a/aux', 'COM\u00b9', 'foo.',
                     'foo ', 'dir./x.txt'):
            with self.subTest(path=path):
                self.assertTrue(is_path_traversal(path))
        for path in ('console.txt', 'a/b.txt', 'com/example/Foo.java'):
            with self.subTest(path=path):
                self.assertFalse(is_path_traversal(path))


class SafePathTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'root'
        self.root.mkdir()
        self.outside = Path(self.tmp.name) / 'outside'
        self.outside.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_contained_path(self):
        self.assertTrue(
            is_safe_path(self.root, self.root / 'a.txt', 'a.txt'))

    def test_traversal_rejected(self):
        self.assertFalse(
            is_safe_path(self.root, self.root / '..' / 'x', '../x'))

    def test_symlink_escape_rejected(self):
        link = self.root / 'link'
        try:
            os.symlink(self.outside, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest('Symlinks not supported')
        self.assertFalse(
            is_safe_path(self.root, link / 'x.txt', 'link/x.txt'))

    def test_different_drives_rejected(self):
        with mock.patch.object(
                security.os.path, 'commonpath', side_effect=ValueError):
            self.assertFalse(
                is_safe_path(self.root, self.root / 'a.txt', 'a.txt'))


class DisallowedIPTests(SimpleTestCase):

    def test_disallowed(self):
        for ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254',
                   '100.64.0.1', '192.168.1.1', '0.0.0.0', '::1',
                   '::ffff:127.0.0.1', '2002:7f00:1::',
                   '2001:0:4136:e378:8000:63bf:80ff:fffe',
                   '64:ff9b::7f00:1', 'fc00::1', 'not-an-ip',
                   '168.63.129.16', '::ffff:168.63.129.16'):
            with self.subTest(ip=ip):
                self.assertTrue(is_disallowed_ip(ip))

    def test_public(self):
        for ip in ('8.8.8.8', '2606:4700:4700::1111'):
            with self.subTest(ip=ip):
                self.assertFalse(is_disallowed_ip(ip))

    def test_validated_host_ports(self):
        self.assertIsNone(security._validated_host('example.com:0'))
        self.assertIsNone(security._validated_host('example.com:8080'))
        self.assertIsNotNone(security._validated_host('example.com'))
        self.assertIsNotNone(security._validated_host('example.com:443'))


class SafeStreamRequestTests(SimpleTestCase):

    @staticmethod
    def _response(status, location=None):
        response = mock.Mock(status_code=status)
        response.headers = {'Location': location} if location else {}
        return mock.Mock(), response

    def test_cross_host_redirect_strips_credentials(self):
        responses = [
            self._response(302, 'https://other.example/x'),
            self._response(200),
        ]
        with mock.patch.object(
                security, '_open_pinned_request',
                side_effect=responses) as opener:
            with safe_stream_request(
                    'GET', 'https://a.example/',
                    max_redirects=1,
                    headers={'Authorization': 'x', 'User-Agent': 'y'}):
                pass
        first, second = opener.call_args_list
        self.assertEqual(first.kwargs['timeout'],
                         security.DEFAULT_REQUEST_TIMEOUT)
        self.assertIn('Authorization', first.kwargs['headers'])
        self.assertEqual(second.args[1], 'https://other.example/x')
        self.assertEqual(second.kwargs['headers'], {'User-Agent': 'y'})

    def test_same_host_redirect_keeps_headers(self):
        responses = [
            self._response(302, '/next'),
            self._response(200),
        ]
        with mock.patch.object(
                security, '_open_pinned_request',
                side_effect=responses) as opener:
            with safe_stream_request(
                    'GET', 'https://a.example/', max_redirects=1,
                    headers={'Authorization': 'x'}, timeout=5):
                pass
        second = opener.call_args_list[1]
        self.assertEqual(second.kwargs['headers'], {'Authorization': 'x'})
        self.assertEqual(second.kwargs['timeout'], 5)

    def test_https_to_http_redirect_blocked(self):
        with mock.patch.object(
                security, '_open_pinned_request',
                side_effect=[self._response(302, 'http://a.example/')]):
            with self.assertRaises(ValueError):
                with safe_stream_request(
                        'GET', 'https://a.example/', max_redirects=1):
                    pass

    def test_303_switches_to_get(self):
        responses = [
            self._response(303, '/done'),
            self._response(200),
        ]
        with mock.patch.object(
                security, '_open_pinned_request',
                side_effect=responses) as opener:
            with safe_stream_request(
                    'POST', 'https://a.example/', max_redirects=1,
                    data={'a': 'b'}):
                pass
        second = opener.call_args_list[1]
        self.assertEqual(second.args[0], 'GET')
        self.assertNotIn('data', second.kwargs)


class SafeRequestLimitTests(SimpleTestCase):

    @staticmethod
    def _opener(chunks):
        response = mock.Mock(status_code=200, headers={})
        response.raw.stream.return_value = iter(chunks)
        return mock.patch.object(
            security, '_open_pinned_request',
            return_value=(mock.Mock(), response))

    def test_body_returned(self):
        with self._opener([b'ab', b'cd']):
            response = safe_request('GET', 'https://a.example/')
        self.assertEqual(response._content, b'abcd')

    def test_size_limit(self):
        with self._opener([b'a' * 6, b'a' * 6]):
            with self.assertRaises(ValueError):
                safe_request('GET', 'https://a.example/',
                             max_response_size=10)


class FixedEndpointRequestTests(SimpleTestCase):

    PROXIES = {'https': 'http://proxy.local:8080'}

    @staticmethod
    def _response(chunks):
        response = mock.MagicMock(status_code=200, headers={})
        response.__enter__.return_value = response
        response.raw.stream.return_value = iter(chunks)
        return response

    def test_without_proxy_uses_safe_request(self):
        with mock.patch.object(security, 'safe_request') as mock_safe:
            fixed_endpoint_request(
                'GET', 'https://a.example/',
                proxies={'https': None}, max_response_size=10)
        mock_safe.assert_called_once()
        self.assertEqual(mock_safe.call_args.kwargs['max_response_size'], 10)

    def test_proxy_is_used_without_redirects(self):
        with mock.patch.object(
                security.requests, 'request',
                return_value=self._response([b'ok'])) as mock_req:
            response = fixed_endpoint_request(
                'GET', 'https://a.example/', proxies=self.PROXIES,
                allow_redirects=True)
        self.assertEqual(response._content, b'ok')
        kwargs = mock_req.call_args.kwargs
        self.assertEqual(kwargs['proxies'], self.PROXIES)
        self.assertFalse(kwargs['allow_redirects'])

    def test_proxy_response_size_limit(self):
        with mock.patch.object(
                security.requests, 'request',
                return_value=self._response([b'a' * 6, b'a' * 6])):
            with self.assertRaises(ValueError):
                fixed_endpoint_request(
                    'GET', 'https://a.example/', proxies=self.PROXIES,
                    max_response_size=10)


class SlowDripTests(SimpleTestCase):
    """A peer sending one byte at a time must not outlast max_total_time."""

    PREFIXES = {
        'content_length': (b'HTTP/1.1 200 OK\r\n'
                           b'Content-Length: 1000000\r\n\r\n', b'x'),
        'until_close': (b'HTTP/1.0 200 OK\r\n\r\n', b'x'),
        'headers': (b'HTTP/1.1 200 OK\r\n', b'X-Slow: x\r\n'),
    }

    def setUp(self):
        self.stop = threading.Event()
        self.closed = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.listener.settimeout(5)
        self.port = self.listener.getsockname()[1]
        self.addCleanup(self.stop.set)
        self.addCleanup(self.listener.close)

    def _serve(self, prefix, drip):
        conn, _ = self.listener.accept()
        with conn:
            conn.recv(65536)
            conn.sendall(prefix)
            while not self.stop.wait(0.1):
                for byte in drip:
                    try:
                        conn.sendall(bytes([byte]))
                    except OSError:
                        self.closed.set()
                        return

    def _request(self, kind):
        threading.Thread(
            target=self._serve, args=self.PREFIXES[kind],
            daemon=True).start()
        start = time.monotonic()
        with mock.patch.object(
                security, 'resolve_public_ips',
                return_value=('127.0.0.1',)):
            with self.assertRaises(TimeoutError):
                safe_request(
                    'GET', f'http://slow.example:{self.port}/',
                    allowed_ports=(self.port,), timeout=5,
                    max_total_time=0.5)
        self.assertLess(time.monotonic() - start, 3)
        # The connection is torn down rather than left to the peer.
        self.assertTrue(self.closed.wait(3))

    def test_content_length_body(self):
        self._request('content_length')

    def test_body_until_close(self):
        self._request('until_close')

    def test_headers(self):
        self._request('headers')


class SubprocessHookTests(SimpleTestCase):

    def setUp(self):
        self.oldfunc = mock.Mock(return_value='ran')
        self.python_key = security._hash_key(sys.executable)
        self.known_map = {
            self.python_key: sha256(sys.executable),
            'signature': 'unused',
        }

    def test_no_hash_map_passes_through(self):
        with mock.patch.object(security, 'EXECUTABLE_HASH_MAP', None):
            self.assertEqual(
                subprocess_hook(self.oldfunc, [sys.executable, '-V']), 'ran')

    def test_missing_executable_passes_through(self):
        with mock.patch.object(
                security, 'EXECUTABLE_HASH_MAP', self.known_map):
            subprocess_hook(self.oldfunc, ['mobsf-no-such-binary-xyz'])
        self.oldfunc.assert_called_once()

    def test_args_keyword_and_pathlike(self):
        with mock.patch.object(
                security, 'EXECUTABLE_HASH_MAP', self.known_map):
            subprocess_hook(self.oldfunc, args=[sys.executable, '-V'])
            subprocess_hook(
                self.oldfunc, [Path(sys.executable), Path('tool.JAR')])
            subprocess_hook(self.oldfunc, Path(sys.executable))
        self.assertEqual(self.oldfunc.call_count, 3)

    def test_tampered_executable_detected(self):
        tampered = {self.python_key: '0' * 64, 'signature': 'unused'}
        with mock.patch.object(security, 'EXECUTABLE_HASH_MAP', tampered):
            with self.assertRaisesRegex(Exception, 'Tampering Detected'):
                subprocess_hook(self.oldfunc, [sys.executable, '-V'])
        self.oldfunc.assert_not_called()

    @mock.patch.object(security, 'IS_WINDOWS', True)
    @mock.patch.object(security, 'EXECUTABLE_HASH_MAP', None)
    def test_windows_batch_arguments(self):
        bat = 'C:/tools/jadx/bin/jadx.BAT'
        subprocess_hook(
            self.oldfunc, [bat, '-d', 'C:/Program Files (x86)/out'])
        self.oldfunc.assert_called_once()
        for arg in ('a&calc', '%PATH%', 'a^b', 'a"b', 'a|b'):
            with self.subTest(arg=arg):
                with self.assertRaises(ValueError):
                    subprocess_hook(self.oldfunc, [bat, arg])

    def test_split_command(self):
        self.assertEqual(
            security._split_command(('ls -la',), {}), ['ls', '-la'])
        with mock.patch.object(security, 'IS_WINDOWS', True):
            self.assertEqual(
                security._split_command(
                    ('"C:\\Program Files\\x.exe" -a',), {}),
                ['C:\\Program Files\\x.exe', '-a'])


class FilenameTests(SimpleTestCase):

    def test_sanitize_filename(self):
        self.assertEqual(sanitize_filename('my app.apk'), 'my_app.apk')
        self.assertEqual(sanitize_filename('../../x.apk'), 'x.apk')
        self.assertEqual(sanitize_filename('.htaccess'), 'htaccess')
        for name in ('', '.', '..', '___', '/'):
            with self.subTest(name=name):
                self.assertEqual(sanitize_filename(name), 'file')

    def test_sanitize_for_logging(self):
        self.assertEqual(sanitize_for_logging('a\nb\rc\td'), 'a_b_c_d')
        self.assertEqual(sanitize_for_logging(None), 'None')
        self.assertEqual(len(sanitize_for_logging('a' * 500)), 255)

    def test_clean_filename_windows(self):
        with mock.patch.object(security, 'system', return_value='Windows'):
            self.assertEqual(clean_filename('my file.apk'), 'my_file.apk')
            self.assertEqual(clean_filename('CON'), '_CON')
            self.assertEqual(clean_filename('nul.txt'), '_nul.txt')
            self.assertEqual(clean_filename('a.txt..'), 'a.txt')
            self.assertEqual(clean_filename('a.txt. ', replace=''), 'a.txt')
            self.assertEqual(clean_filename('***'), '_')

    def test_clean_filename_posix(self):
        with mock.patch.object(security, 'system', return_value='Linux'):
            self.assertEqual(clean_filename('CON'), 'CON')


class CommandInjectionTests(SimpleTestCase):

    def test_cmd_injection_check(self):
        for value in ('emulator-5554', '192.168.56.101:5555',
                      'com.example.app'):
            with self.subTest(value=value):
                self.assertFalse(cmd_injection_check(value))
        for value in ('a;b', 'a&b', 'a|b', 'a`id`', '$(id)', 'a\nb',
                      'a%0Ab', 'a%3bb', 'a>b', 'a<b'):
            with self.subTest(value=value):
                self.assertTrue(cmd_injection_check(value))

    def test_is_attack_pattern(self):
        self.assertIs(
            is_attack_pattern('api_monitor,ssl_pinning_bypass'), False)
        self.assertIs(is_attack_pattern('com.example.Foo$Bar'), False)
        for value in ('a;b', 'a|b', 'a&&b', '$(id)', '`id`', 'a\nb'):
            with self.subTest(value=value):
                self.assertIs(is_attack_pattern(value), True)

    def test_windows_batch_arg(self):
        self.assertTrue(
            is_safe_windows_batch_arg('C:/Program Files (x86)/a.apk'))
        for arg in ('a&b', '%PATH%', 'a^b', 'a"b', 'a!b', 'a\nb'):
            with self.subTest(arg=arg):
                self.assertFalse(is_safe_windows_batch_arg(arg))


class PipeOrLinkTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_regular_file_and_dir(self):
        regular = self.root / 'a.txt'
        regular.write_text('x')
        self.assertFalse(is_pipe_or_link(regular))
        self.assertFalse(is_pipe_or_link(self.root))
        self.assertFalse(is_pipe_or_link(self.root / 'missing'))

    def test_symlink(self):
        target = self.root / 'a.txt'
        target.write_text('x')
        link = self.root / 'link'
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest('Symlinks not supported')
        self.assertTrue(is_pipe_or_link(link))

    def test_fifo(self):
        if not hasattr(os, 'mkfifo'):
            self.skipTest('FIFOs not supported')
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        self.assertTrue(is_pipe_or_link(fifo))

    def test_device_file(self):
        if os.name == 'nt' or not os.path.exists('/dev/null'):
            self.skipTest('No /dev/null')
        self.assertTrue(is_pipe_or_link('/dev/null'))


@override_settings(
    ZIP_MAX_UNCOMPRESSED_FILE_SIZE=100,
    ZIP_MAX_UNCOMPRESSED_TOTAL_SIZE=250)
class ApktoolExpansionLimitTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        (self.tools / 'apktool_3.0.3.jar').write_bytes(b'')
        self.app_dir = self.root / 'scan'
        self.app_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _apk(self, entries):
        apk = self.root / 'app.apk'
        with zipfile.ZipFile(apk, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for name, size in entries:
                zipf.writestr(name, b'\0' * size)
        return apk

    def _run(self, apk, side_effect=None):
        with mock.patch.object(converter, 'java_command',
                               return_value=['java']), \
                mock.patch.object(converter.settings, 'APKTOOL_BINARY', ''), \
                mock.patch.object(converter.subprocess, 'run',
                                  side_effect=side_effect) as run:
            converter.run_apktool(apk, self.app_dir, self.tools)
        return run

    def test_validate_zip_expansion_limits(self):
        validate_zip_expansion(self._apk([('a', 100), ('b', 100)]))
        with self.assertRaises(ValueError):
            validate_zip_expansion(self._apk([('a', 101)]))
        with self.assertRaises(ValueError):
            validate_zip_expansion(
                self._apk([('a', 100), ('b', 100), ('c', 100)]))

    def test_duplicate_names_count_toward_total(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            apk = self._apk([('classes.dex', 100)] * 3)
        with self.assertRaises(ValueError):
            validate_zip_expansion(apk)

    def test_oversized_apk_skips_apktool(self):
        run = self._run(self._apk([('assets/big.bin', 101)]))
        run.assert_not_called()

    def test_apktool_skips_assets(self):
        run = self._run(self._apk([('AndroidManifest.xml', 10)]))
        run.assert_called_once()
        self.assertIn('--no-assets', run.call_args.args[0])

    def test_oversized_apktool_output_removed(self):
        out = self.app_dir / 'apktool_out'

        def decode(*args, **kwargs):
            (out / 'res').mkdir(parents=True)
            (out / 'res' / 'big.bin').write_bytes(b'\0' * 300)

        self._run(self._apk([('AndroidManifest.xml', 10)]), decode)
        self.assertFalse(out.exists())

    def test_oversized_single_apktool_file_removed(self):
        # Single file > 100 B (per-file limit) while total < 250 B
        out = self.app_dir / 'apktool_out'

        def decode(*args, **kwargs):
            out.mkdir(parents=True)
            (out / 'AndroidManifest.xml').write_bytes(b'\0' * 150)

        self._run(self._apk([('AndroidManifest.xml', 10)]), decode)
        self.assertFalse(out.exists())

    def test_normal_apktool_output_kept(self):
        out = self.app_dir / 'apktool_out'

        def decode(*args, **kwargs):
            out.mkdir()
            (out / 'AndroidManifest.xml').write_bytes(b'<manifest/>')

        self._run(self._apk([('AndroidManifest.xml', 10)]), decode)
        self.assertTrue((out / 'AndroidManifest.xml').is_file())


@override_settings(
    ZIP_MAX_UNCOMPRESSED_FILE_SIZE=100,
    ZIP_MAX_UNCOMPRESSED_TOTAL_SIZE=250)
class DecompilerOutputLimitTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        self.app_dir = self.root / 'scan'
        self.app_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _run_jadx(self, write_output):
        jadx = self.root / 'jadx'
        jadx.write_text('#!/bin/sh\n')
        jadx.chmod(0o755)

        def fake_run(args, **kwargs):
            out = Path(args[args.index('-ds') + 1])
            write_output(out)
            return mock.Mock(returncode=0)

        with override_settings(JADX_BINARY=str(jadx)), \
                mock.patch.object(converter, 'append_scan_status'), \
                mock.patch.object(converter.subprocess, 'run',
                                  side_effect=fake_run):
            converter.apk_2_java(
                'a' * 32,
                str(self.root / 'app.apk'),
                str(self.app_dir),
                str(self.tools))

    @staticmethod
    def _write_oversized(out):
        out.mkdir(parents=True)
        (out / 'Big.java').write_bytes(b'\0' * 300)

    @staticmethod
    def _write_oversized_single(out):
        # Single file > 100 B (per-file limit) while total < 250 B
        out.mkdir(parents=True)
        (out / 'Big.java').write_bytes(b'\0' * 150)

    @staticmethod
    def _write_normal(out):
        out.mkdir(parents=True)
        (out / 'Normal.java').write_bytes(b'class Normal {}')

    def test_oversized_jadx_output_removed(self):
        self._run_jadx(self._write_oversized)
        self.assertFalse((self.app_dir / 'java_source').exists())

    def test_oversized_single_jadx_file_removed(self):
        self._run_jadx(self._write_oversized_single)
        self.assertFalse((self.app_dir / 'java_source').exists())

    def test_normal_jadx_output_kept(self):
        self._run_jadx(self._write_normal)
        self.assertTrue(
            (self.app_dir / 'java_source' / 'Normal.java').is_file())

    def _run_smali(self, write_output):
        class ImmediateThread:
            def __init__(self, target=None, args=(), kwargs=None, **extra):
                self.target = target
                self.args = args

            def start(self):
                self.target(*self.args)

        def fake_call(args):
            out = Path(args[args.index('-o') + 1])
            write_output(out)

        with override_settings(
                DEX2SMALI_ENABLED=True,
                BACKSMALI_BINARY=''), \
                mock.patch.object(converter, 'append_scan_status'), \
                mock.patch.object(converter, 'java_command',
                                  return_value=['java']), \
                mock.patch.object(
                    converter,
                    'get_dex_files',
                    return_value=[str(self.root / 'classes.dex')]), \
                mock.patch.object(converter.subprocess, 'call',
                                  side_effect=fake_call), \
                mock.patch.object(
                    converter.threading, 'Thread', ImmediateThread):
            converter.dex_2_smali(
                'a' * 32,
                str(self.app_dir) + '/',
                str(self.tools))

    def test_oversized_baksmali_output_removed(self):
        self._run_smali(self._write_oversized)
        self.assertFalse((self.app_dir / 'smali_source').exists())

    def test_oversized_single_baksmali_file_removed(self):
        self._run_smali(self._write_oversized_single)
        self.assertFalse((self.app_dir / 'smali_source').exists())

    def test_normal_baksmali_output_kept(self):
        self._run_smali(self._write_normal)
        self.assertTrue(
            (self.app_dir / 'smali_source' / 'Normal.java').is_file())


@override_settings(
    ZIP_MAX_UNCOMPRESSED_FILE_SIZE=100,
    ZIP_MAX_UNCOMPRESSED_TOTAL_SIZE=500)
class UnzipDuplicateEntryTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_duplicate_names_do_not_extract_oversized_entry(self):
        # GHSA-v8gx-hcw5-8gf6: small entries + oversized last entry
        # sharing the same name must not extract the oversized member.
        archive = self.root / 'dup.zip'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as zipf:
                zipf.writestr('classes.dex', b'A')
                zipf.writestr('classes.dex', b'B')
                zipf.writestr('classes.dex', b'\0' * 300)
        out = self.root / 'out'
        out.mkdir()
        with mock.patch(
            'mobsf.StaticAnalyzer.views.common.shared_func.append_scan_status',
        ):
            unzip('a' * 32, str(archive), str(out))
        extracted = out / 'classes.dex'
        self.assertTrue(extracted.is_file())
        self.assertEqual(extracted.read_bytes(), b'A')


class LaunchNCaptureValidationTests(SimpleTestCase):

    def _make_env(self):
        env = Environment.__new__(Environment)
        env.adb_command = mock.MagicMock()
        env.wait = mock.MagicMock()
        env.screen_shot = mock.MagicMock()
        return env

    def test_rejects_shell_injection_activity_names(self):
        env = self._make_env()
        for bad in (
            '.X;id>/data/local/tmp/pwn;#',
            '.Main && id',
            '.Main|cat /etc/passwd',
            '$(id)',
            '`id`',
            '.Main\nid',
            '',
            None,
        ):
            with self.subTest(activity=bad):
                env.launch_n_capture('com.example.app', bad, '/tmp/out.png')
        env.adb_command.assert_not_called()

    def test_allows_and_quotes_valid_activity_names(self):
        env = self._make_env()
        env.launch_n_capture('com.example.app', '.MainActivity', '/tmp/1.png')
        env.launch_n_capture('com.example.app', '.Main$Inner', '/tmp/2.png')
        env.launch_n_capture('com.example.app', '.$MainActivity', '/tmp/3.png')
        self.assertEqual(env.adb_command.call_count, 3)
        first_cmd = env.adb_command.call_args_list[0].args[0]
        second_cmd = env.adb_command.call_args_list[1].args[0]
        third_cmd = env.adb_command.call_args_list[2].args[0]
        self.assertEqual(first_cmd[-1], 'com.example.app/.MainActivity')
        self.assertEqual(second_cmd[-1], "'com.example.app/.Main$Inner'")
        self.assertEqual(third_cmd[-1], "'com.example.app/.$MainActivity'")


class SanitizeSvgTests(SimpleTestCase):

    def test_strips_scripts_events_and_unsafe_hrefs(self):
        raw = (
            '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">'
            '<script>alert(1)</script>'
            '<a href="javascript:alert(1)">'
            '<rect width="10" height="10" onclick="evil()"/>'
            '</a>'
            '<image href="&#x6a;avascript:alert(1)" x="1" y="2"/>'
            '</svg>'
        )
        cleaned = sanitize_svg(raw)
        self.assertNotIn('script', cleaned)
        self.assertNotIn('onload', cleaned)
        self.assertNotIn('onclick', cleaned)
        self.assertNotIn('javascript:', cleaned)
        self.assertNotIn('<a', cleaned)
        self.assertIn('<rect', cleaned)

    def test_rejects_non_svg_and_entities(self):
        self.assertEqual(sanitize_svg('<html><body>x</body></html>'), '')
        xxe = (
            '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>'
        )
        self.assertEqual(sanitize_svg(xxe), '')

    def test_allows_fragment_urls_and_blocks_external_urls(self):
        raw = (
            '<svg xmlns="http://www.w3.org/2000/svg">'
            '<defs><clipPath id="c0"><path d="M0 0"/></clipPath></defs>'
            '<g clip-path="url(#c0)">'
            '<path d="M0 0" fill="url(https://evil.example/x#g)"/>'
            '<path d="M0 0" clip-path="u\\72l(https://escaped.example/c#c)"/>'
            '</g></svg>'
        )
        cleaned = sanitize_svg(raw)
        self.assertIn('clip-path="url(#c0)"', cleaned)
        self.assertNotIn('evil.example', cleaned)
        self.assertNotIn('escaped.example', cleaned)


class IOSContainerPathTests(SimpleTestCase):

    def test_valid_ios_container_paths(self):
        uuid = '12345678-9ABC-DEF0-1234-56789ABCDEF0'
        for path in (
            f'/var/mobile/Containers/Data/Application/{uuid}',
            f'/var/mobile/Containers/Data/Application/{uuid}/',
            f'/private/var/mobile/Containers/Data/Application/{uuid}',
            f'/private/var/mobile/Containers/Data/Application/{uuid}/',
        ):
            with self.subTest(path=path):
                self.assertTrue(is_safe_ios_container_path(path))

    def test_unsafe_ios_container_paths(self):
        uuid = '12345678-9ABC-DEF0-1234-56789ABCDEF0'
        for path in (
            '',
            None,
            False,
            '/',
            '/var/root',
            '/var/mobile',
            '/private/var/Keychains',
            '/private/var/mobile/Containers/Data/Application',
            f'/private/var/mobile/Containers/Data/Application/{uuid}/../../x',
            f'/private/var/mobile/Containers/Data/Application/{uuid}/Library',
            '/private/var/mobile/Containers/Data/Application/not-a-uuid',
            f'/private/var/mobile/Containers/Data/Application/{uuid}\n/etc',
        ):
            with self.subTest(path=path):
                self.assertFalse(is_safe_ios_container_path(path))


class ArArchiveSafetyTests(SimpleTestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_inflated_ar_header_does_not_preallocate(self):
        ar_file = self.root / 'bomb.a'
        header = (
            b'evil.o          '
            b'0           '
            b'0     '
            b'0     '
            b'100644  '
            b'9999999999'
            b'\x60\x0a'
        )
        ar_file.write_bytes(b'!<arch>\n' + header)
        tracemalloc.start()
        try:
            with self.assertRaises(ValueError):
                list(_iter_ar_archive(ar_file))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1024 * 1024)

    def test_ar_os_preserves_working_directory(self):
        dst = self.root / 'dst'
        dst.mkdir()
        src = self.root / 'sample.a'
        src.write_bytes(b'!<arch>\n')
        before = os.getcwd()
        ar_os(src.as_posix(), dst.as_posix())
        self.assertEqual(os.getcwd(), before)


class StoreLookupAndRouteSafetyTests(SimpleTestCase):

    def test_tests_route_is_not_exposed(self):
        with self.assertRaises(Resolver404):
            resolve('/tests/')

    def test_appstore_rejects_invalid_bundle_id_and_bounds_request(self):
        with mock.patch.object(appstore, 'fixed_endpoint_request') as mock_req, \
                mock.patch.object(appstore, 'append_scan_status'):
            res = appstore.app_search('0' * 32, '../../evil&country=ru')
            self.assertEqual(res, {'error': True})
            mock_req.assert_not_called()

            mock_resp = mock.MagicMock()
            mock_resp.json.return_value = {'results': []}
            mock_req.return_value = mock_resp
            res = appstore.app_search('0' * 32, 'com.example.app')
            self.assertEqual(res, {'error': True})
            called_url = mock_req.call_args.args[1]
            self.assertIn('bundleId=com.example.app', called_url)

    def test_playstore_rejects_traversal_package_name(self):
        app_dic = {'md5': '0' * 32}
        with mock.patch.object(playstore, 'fixed_endpoint_request') as mock_req:
            playstore.get_app_details(
                app_dic, {'packagename': '../../other/endpoint'})
            mock_req.assert_not_called()
            self.assertTrue(app_dic['playstore']['error'])
            res = playstore.app_search('0' * 32, '../../other/endpoint')
            self.assertTrue(res['error'])
            mock_req.assert_not_called()
