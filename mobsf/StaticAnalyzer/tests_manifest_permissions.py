# -*- coding: utf_8 -*-
"""Unit tests for exported components that are protected by a permission."""
from unittest import mock

from defusedxml.minidom import parseString

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android import manifest_analysis


class ManifestPermissionTests(SimpleTestCase):
    """Protection flags must not hide an exported component."""

    def _analyse(self, level, on_app=False, component='android:exported="true"'):
        guard = 'android:permission="com.x.PERM"'
        manifest = parseString(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/'
            'android"><permission android:name="com.x.PERM" '
            f'android:protectionLevel="{level}"/>'
            f'<application {guard if on_app else ""}>'
            f'<service android:name="com.x.S" {component} '
            f'{"" if on_app else guard}>'
            '<intent-filter/></service></application></manifest>')
        with mock.patch.object(manifest_analysis, 'append_scan_status'):
            result = manifest_analysis.manifest_analysis(
                {'md5': '', 'manifest_parsed_xml': manifest,
                 'manifest_namespace': 'android', 'zipped': 'apk',
                 'app_dir': ''},
                {'min_sdk': '29', 'target_sdk': '34', 'mainactivity': '',
                 'categories': [], 'perm': {}})
        rules = [finding['rule'] for finding in result['manifest_anal']
                 if finding['rule'].startswith('exported_')]
        return rules, result['exported_cnt']['exported_services']

    def test_protection_level_with_flags(self):
        # As written by apktool, and by androguard if apktool fails
        for levels, rule, exported in (
                (('normal', 'instant', '0x00000000', '0x00001000'),
                 'normal', 1),
                (('dangerous', 'dangerous|instant', '0x00000001',
                  '0x00001001'),
                 'dangerous', 1),
                (('signature', 'signature|knownSigner', '0x00000002',
                  '0x08000002'),
                 'signature', 0),
                (('signatureOrSystem', 'signature|privileged',
                  'signature|system', '0x00000003', '0x00000012'),
                 'signatureorsystem', 0)):
            for level in levels:
                with self.subTest(level=level):
                    self.assertEqual(
                        self._analyse(level),
                        ([f'exported_protected_permission_{rule}'], exported))

    def test_permission_of_the_application(self):
        self.assertEqual(
            self._analyse('dangerous|instant', on_app=True),
            (['exported_protected_permission_dangerous_app_level'], 1))

    def test_implicitly_exported(self):
        self.assertEqual(
            self._analyse('dangerous|instant', component=''),
            (['exported_protected_permission_dangerous'], 1))
