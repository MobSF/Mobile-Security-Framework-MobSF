"""Unit tests for string extraction from APK resources."""
from unittest.mock import patch

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android import strings

PKG = 'com.example.app'
# Built at runtime so secret scanners do not flag this test file
FAKE_API_KEY = 'AIza' + 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'
FAKE_APP_ID = '1:1234567890:android:0a1b2c3d4e5f'


class FakeResources:
    """Stand-in for the androguard resource table."""

    values = {PKG: {'\x00\x00': {'string': [
        ['google_api_key', FAKE_API_KEY],
        ['google_app_id', FAKE_APP_ID],
        ['server_url', 'https://api.example.com/v1'],
    ]}}}

    def get_packages_names(self):
        return [PKG]

    def get_strings_resources(self):
        return b''


class ApkStringsTests(SimpleTestCase):

    def get_metadata(self, **app_dic):
        code_dic = {'urls': [], 'emails': [], 'urls_list': []}
        app_dic = {
            'md5': '0' * 32, 'zipped': 'apk', 'app_dir': '', **app_dic}
        with patch.object(strings, 'append_scan_status'):
            strings.get_strings_metadata(app_dic, [], None, code_dic)
        return code_dic

    def test_resources_used_when_aapt_has_no_strings(self):
        code_dic = self.get_metadata(
            androguard_apk_resources=FakeResources(), apk_strings=[])
        self.assertIn(
            '"server_url" : "https://api.example.com/v1"',
            code_dic['strings']['strings_apk_res'])
        self.assertEqual(
            code_dic['urls_list'], ['https://api.example.com/v1'])
        self.assertEqual(code_dic['firebase_creds'], {
            'google_api_key': FAKE_API_KEY,
            'google_app_id': FAKE_APP_ID,
        })

    def test_aapt_strings_used_without_resources(self):
        code_dic = self.get_metadata(
            androguard_apk_resources=None, apk_strings=['Hello'])
        self.assertEqual(code_dic['strings']['strings_apk_res'], ['Hello'])

    def test_no_strings_without_resources_and_aapt(self):
        code_dic = self.get_metadata(
            androguard_apk_resources=None, apk_strings=[])
        self.assertEqual(code_dic['strings']['strings_apk_res'], {})
