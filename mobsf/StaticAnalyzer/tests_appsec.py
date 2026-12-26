"""Unit tests for the AppSec scorecard."""
from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.common.appsec import common_fields


def scorecard(secrets):
    findings = {
        'high': [], 'warning': [], 'info': [],
        'secure': [], 'hotspot': [],
    }
    common_fields(findings, {
        'md5': '0' * 32,
        'code_analysis': {'findings': {}},
        'permissions': {},
        'domains': {},
        'firebase_urls': [],
        'trackers': {},
        'secrets': secrets,
    })
    return [
        finding
        for severity in ('high', 'warning', 'hotspot')
        for finding in findings[severity]
        if finding['section'] == 'secrets'
    ]


class ScorecardSecretsTests(SimpleTestCase):

    def test_single_secret_is_reported(self):
        secret = 'api_key : not-a-real-key'
        found = scorecard([secret])
        self.assertEqual(len(found), 1)
        self.assertIn(secret, found[0]['description'])

    def test_no_secrets_adds_no_finding(self):
        self.assertEqual(scorecard([]), [])
