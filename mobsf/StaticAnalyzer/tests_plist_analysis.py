# -*- coding: utf_8 -*-
"""Unit tests for plist analysis of iOS source ZIPs."""
import plistlib
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.ios.plist_analysis import plist_analysis

INFO_PLIST = {
    'CFBundleIdentifier': 'com.example.app',
    'CFBundleName': 'Demo',
    'NSCameraUsageDescription': 'Scan codes',
}
EXTRA_PLIST = {
    'NSAppTransportSecurity': {'NSAllowsArbitraryLoads': True},
}


class SourcePlistAnalysisTests(SimpleTestCase):
    """A plist that cannot be parsed must not fail the whole analysis."""

    def _analyze(self, other):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'Demo'
            app.mkdir()
            (app / 'Info.plist').write_bytes(plistlib.dumps(INFO_PLIST))
            (app / 'Extra.plist').write_bytes(plistlib.dumps(EXTRA_PLIST))
            (app / 'Other.plist').write_bytes(other)
            with mock.patch('mobsf.StaticAnalyzer.views.ios.'
                            'plist_analysis.append_scan_status'):
                return plist_analysis('f' * 32, tmp, 'zip')

    def test_unparsable_plist_is_skipped(self):
        for name, other in (
                ('openstep', b'{ Title = "Hello"; }\n'),
                ('empty', b''),
                ('broken xml', b'<?xml version="1.0"?><plist><dict>')):
            with self.subTest(name):
                res = self._analyze(other)
                self.assertIsNotNone(res)
                self.assertEqual(res['id'], 'com.example.app')
                self.assertEqual(
                    list(res['permissions']), ['NSCameraUsageDescription'])
                self.assertEqual(res['inseccon']['ats_summary']['high'], 1)
