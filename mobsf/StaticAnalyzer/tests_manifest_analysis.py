# -*- coding: utf_8 -*-
"""Unit tests for the texts of the manifest findings."""
from unittest import mock
from xml.dom import minidom

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android import manifest_analysis


class ManifestFindingTextTests(SimpleTestCase):
    """A finding must not stop the analysis of the whole manifest."""

    def _rules(self, provider, level='', app='', uri='', min_sdk=16):
        manifest = minidom.parseString(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/'
            f'android">{level}<application {app}><provider '
            f'android:name="com.x.P" {provider}>{uri}</provider>'
            '</application></manifest>')
        with mock.patch.object(manifest_analysis, 'append_scan_status'):
            result = manifest_analysis.manifest_analysis(
                {'md5': '', 'manifest_parsed_xml': manifest,
                 'manifest_namespace': 'android', 'zipped': 'apk',
                 'app_dir': ''},
                {'min_sdk': min_sdk, 'target_sdk': 28, 'mainactivity': '',
                 'categories': [], 'perm': {}})
        self.assertIsNotNone(result, 'the manifest analysis stopped')
        return [finding['rule'] for finding in result['manifest_anal']]

    def test_provider_with_permission_below_api_17(self):
        guard = 'android:permission="com.x.PERM"'
        for level, on_app, rule in (
                ('normal', True, 'normal_app_new'),
                ('dangerous', True, 'danger_app_new'),
                ('signature', True, 'signature_app_new'),
                ('signatureOrSystem', True, 'signatureorsystem_app_new'),
                ('signatureOrSystem', False, 'signatureorsystem_new'),
                (None, True, 'unknown_app_new')):
            declared = (
                '<permission android:name="com.x.PERM" '
                f'android:protectionLevel="{level}"/>') if level else ''
            with self.subTest(rule=rule):
                self.assertIn(
                    f'exported_provider_{rule}',
                    self._rules(
                        '' if on_app else guard, declared,
                        app=guard if on_app else ''))

    def test_grant_uri_permission_for_every_path(self):
        for path in ('pathPrefix="/"', 'path="/"', 'pathPattern="*"'):
            with self.subTest(path=path):
                self.assertIn(
                    'improper_provider_permission',
                    self._rules(
                        'android:exported="false"', min_sdk=29,
                        uri=f'<grant-uri-permission android:{path}/>'))
