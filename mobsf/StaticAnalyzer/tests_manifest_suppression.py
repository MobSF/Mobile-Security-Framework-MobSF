# -*- coding: utf_8 -*-
"""Unit tests for the manifest finding suppression summary."""
from django.test import TestCase

from mobsf.StaticAnalyzer.views.common.suppression import (
    process_suppression_manifest,
)


class TestManifestSuppressionSummary(TestCase):
    """The manifest summary must count the findings it returns."""

    def _findings(self):
        return [
            {'rule': 'debuggable', 'title': 'App is debuggable',
             'severity': 'high'},
            {'rule': 'cleartext', 'title': 'Cleartext traffic',
             'severity': 'warning'},
            {'rule': 'allow_backup', 'title': 'Backup allowed',
             'severity': 'info'},
            {'rule': 'permission', 'title': 'Custom permission',
             'severity': 'info'},
        ]

    def test_info_findings_are_counted(self):
        res = process_suppression_manifest(
            self._findings(), 'com.example.nosuppression')
        self.assertEqual(len(res['manifest_findings']), 4)
        self.assertEqual(
            res['manifest_summary'],
            {'high': 1, 'warning': 1, 'info': 2, 'suppressed': 0})

    def test_summary_total_matches_returned_findings(self):
        res = process_suppression_manifest(
            self._findings(), 'com.example.nosuppression')
        summary = res['manifest_summary']
        counted = (summary['high'] + summary['warning']
                   + summary['info'] + summary['suppressed'])
        self.assertEqual(counted, len(res['manifest_findings']))
