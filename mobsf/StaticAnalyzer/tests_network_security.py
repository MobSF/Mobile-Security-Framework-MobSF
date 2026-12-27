# -*- coding: utf_8 -*-
"""Unit tests for the Android network security config analysis."""
from unittest import mock

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android import network_security

CLEARTEXT = 'permit clear text traffic'
NO_CLEARTEXT = 'disallow clear text traffic'
PINNING = 'Certificate pinning'
USER_CERTS = 'user installed certificates'


class NestedDomainConfigTests(SimpleTestCase):
    """A nested domain-config inherits only the settings it does not set."""

    def analyze(self, config):
        xml = f'<network-security-config>{config}</network-security-config>'
        with (mock.patch.object(
                network_security, 'read_netsec_config', return_value=xml),
                mock.patch.object(network_security, 'append_scan_status')):
            return network_security.analysis(
                'checksum', 'app_dir', 'config', False, 'apk')

    def scopes(self, result, text):
        return [
            finding['scope'] for finding in result['network_findings']
            if text in finding['description']]

    def test_nested_settings_are_not_reported_for_the_parent(self):
        res = self.analyze("""
            <domain-config cleartextTrafficPermitted="true">
              <domain includeSubdomains="true">example.com</domain>
              <domain-config cleartextTrafficPermitted="false">
                <domain>secure.example.com</domain>
                <trust-anchors><certificates src="user"/></trust-anchors>
                <pin-set><pin digest="SHA-256">AAAA</pin></pin-set>
              </domain-config>
            </domain-config>""")
        nested = [['secure.example.com']]
        self.assertEqual(self.scopes(res, CLEARTEXT), [['example.com']])
        self.assertEqual(self.scopes(res, NO_CLEARTEXT), nested)
        self.assertEqual(self.scopes(res, USER_CERTS), nested)
        self.assertEqual(self.scopes(res, PINNING), nested)
        self.assertEqual(
            res['network_summary'],
            {'high': 2, 'warning': 0, 'info': 0, 'secure': 2})

    def test_nested_domains_inherit_unset_settings(self):
        res = self.analyze("""
            <domain-config cleartextTrafficPermitted="true">
              <domain>example.com</domain>
              <trust-anchors><certificates src="user"/></trust-anchors>
              <pin-set><pin digest="SHA-256">AAAA</pin></pin-set>
              <domain-config>
                <domain>a.example.com</domain>
                <domain-config cleartextTrafficPermitted="false">
                  <domain>b.a.example.com</domain>
                </domain-config>
              </domain-config>
            </domain-config>""")
        everything = [['example.com', 'a.example.com', 'b.a.example.com']]
        self.assertEqual(
            self.scopes(res, CLEARTEXT), [['example.com', 'a.example.com']])
        self.assertEqual(
            self.scopes(res, NO_CLEARTEXT), [['b.a.example.com']])
        self.assertEqual(self.scopes(res, USER_CERTS), everything)
        self.assertEqual(self.scopes(res, PINNING), everything)

    def test_separate_domain_configs(self):
        res = self.analyze("""
            <domain-config cleartextTrafficPermitted="true">
              <domain>a.example.com</domain>
              <domain>b.example.com</domain>
            </domain-config>
            <domain-config cleartextTrafficPermitted="false">
              <domain>c.example.com</domain>
            </domain-config>""")
        self.assertEqual(
            self.scopes(res, CLEARTEXT), [['a.example.com', 'b.example.com']])
        self.assertEqual(self.scopes(res, NO_CLEARTEXT), [['c.example.com']])
