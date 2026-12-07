# -*- coding: utf_8 -*-
"""Upload parity tests for file types restricted by host platform."""
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import RequestFactory, SimpleTestCase

from mobsf.MobSF.views.home import Upload

ZIP_MAGIC = b'PK\x03\x04'


def _request(name, content_type):
    upload = SimpleUploadedFile(
        name, ZIP_MAGIC + b'\x00' * 40, content_type=content_type)
    return RequestFactory().post('/api/v1/upload', {'file': upload})


def _ipa_request():
    return _request('app.ipa', 'application/iphone')


def _apk_request():
    return _request('app.apk', 'application/vnd.android.package-archive')


class UploadApiPlatformTests(SimpleTestCase):
    """The REST API must refuse IPAs where static analysis cannot run."""

    def test_api_rejects_ipa_on_unsupported_platform(self):
        with mock.patch(
                'mobsf.MobSF.views.home.platform.system',
                return_value='Windows'), \
                mock.patch(
                    'mobsf.MobSF.views.scanning.Scanning.scan_ipa') as scan:
            resp, code = Upload(_ipa_request()).upload_api()
        scan.assert_not_called()
        self.assertEqual(code, 400)
        self.assertEqual(resp, {
            'error': 'Static Analysis of iOS IPA requires Mac or Linux'})

    def test_api_accepts_ipa_on_supported_platform(self):
        with mock.patch(
                'mobsf.MobSF.views.home.platform.system',
                return_value='Linux'), \
                mock.patch(
                    'mobsf.MobSF.views.scanning.Scanning.scan_ipa',
                    return_value={'hash': 'f' * 32}) as scan:
            resp, code = Upload(_ipa_request()).upload_api()
        scan.assert_called_once()
        self.assertEqual(code, 200)
        self.assertEqual(resp, {'hash': 'f' * 32})

    def test_api_accepts_apk_on_unsupported_platform(self):
        with mock.patch(
                'mobsf.MobSF.views.home.platform.system',
                return_value='Windows'), \
                mock.patch(
                    'mobsf.MobSF.views.scanning.Scanning.scan_apk',
                    return_value={'hash': 'e' * 32}) as scan:
            resp, code = Upload(_apk_request()).upload_api()
        scan.assert_called_once()
        self.assertEqual(code, 200)
        self.assertEqual(resp, {'hash': 'e' * 32})
