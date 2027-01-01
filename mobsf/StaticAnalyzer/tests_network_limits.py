"""Limits on outbound requests driven by scanned app content."""
import threading
import time
from unittest import mock
from xml.dom import minidom

import requests

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android import manifest_analysis
from mobsf.StaticAnalyzer.views.android.manifest_analysis import (
    ASSETLINKS_MAX_URLS,
    assetlinks_check,
    assetlinks_detail,
    get_browsable_activities,
    new_assetlinks_budget,
)
from mobsf.StaticAnalyzer.views.common import firebase


def well_knowns(count, prefix='h'):
    return {
        f'https://{prefix}{i}.example.com/.well-known/assetlinks.json':
            f'https://{prefix}{i}.example.com'
        for i in range(count)}


def ok_result(host, w_url, deadline=None):
    return {'url': w_url, 'host': host, 'status_code': 404, 'status': False}


class AssetlinksLimitTests(SimpleTestCase):

    def test_host_cap_shared_across_activities(self):
        budget = new_assetlinks_budget()
        with mock.patch.object(
                manifest_analysis, '_check_url',
                side_effect=ok_result) as check:
            first = assetlinks_check('A', well_knowns(15, 'a'), budget)
            second = assetlinks_check('B', well_knowns(15, 'b'), budget)
        self.assertEqual(len(first), 15)
        self.assertEqual(len(second), ASSETLINKS_MAX_URLS - 15)
        self.assertEqual(check.call_count, ASSETLINKS_MAX_URLS)

    def test_repeated_url_fetched_once(self):
        budget = new_assetlinks_budget()
        urls = well_knowns(2)
        with mock.patch.object(
                manifest_analysis, '_check_url',
                side_effect=ok_result) as check:
            assetlinks_check('A', urls, budget)
            again = assetlinks_check('B', urls, budget)
        self.assertEqual(check.call_count, 2)
        self.assertEqual(len(again), 2)

    def test_total_time_limit(self):
        release = threading.Event()

        def stalled(host, w_url, deadline=None):
            release.wait(10)
            return ok_result(host, w_url)

        budget = new_assetlinks_budget()
        budget['deadline'] = time.monotonic() + 0.2
        start = time.monotonic()
        try:
            with mock.patch.object(
                    manifest_analysis, '_check_url', side_effect=stalled):
                findings = assetlinks_check('A', well_knowns(2), budget)
        finally:
            release.set()
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(
            f['status'] is False and f['status_code'] is None
            for f in findings))

    def test_expired_budget_starts_no_requests(self):
        budget = new_assetlinks_budget()
        budget['deadline'] = time.monotonic() - 1
        with mock.patch.object(manifest_analysis, '_check_url') as check:
            findings = assetlinks_check('A', well_knowns(3), budget)
        check.assert_not_called()
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f['status_code'] is None for f in findings))

    def test_dns_runs_only_for_capped_urls(self):
        hosts = ''.join(
            f'<data android:scheme="https" android:host="h{i}.example.com"/>'
            for i in range(ASSETLINKS_MAX_URLS + 10))
        node = minidom.parseString(
            '<activity xmlns:android="http://schemas.android.com/apk/res/'
            'android"><intent-filter><category android:name="android.'
            f'intent.category.BROWSABLE"/>{hosts}</intent-filter>'
            '</activity>').documentElement
        with mock.patch.object(
                manifest_analysis, 'valid_host',
                return_value=False) as valid_host:
            browse_dic = get_browsable_activities(node, 'android')
            valid_host.assert_not_called()
            findings = assetlinks_check(
                'A', browse_dic['well_known'], new_assetlinks_budget())
        self.assertEqual(valid_host.call_count, ASSETLINKS_MAX_URLS)
        # Hosts that aren't publicly routable produce no finding.
        self.assertEqual(findings, [])

    def test_request_limited_to_remaining_budget(self):
        budget = new_assetlinks_budget()
        budget['deadline'] = time.monotonic() + 5
        with mock.patch.object(
                manifest_analysis, 'valid_host', return_value=True), \
                mock.patch.object(
                    manifest_analysis, 'safe_request',
                    side_effect=TimeoutError) as request:
            findings = assetlinks_check('A', well_knowns(1), budget)
        self.assertLessEqual(request.call_args.kwargs['max_total_time'], 5)
        self.assertIsNone(findings[0]['status_code'])


class AssetlinksUrlTests(SimpleTestCase):
    """App Link hosts are read the way Android reads an intent filter."""

    def manifest(self, *filters, category='BROWSABLE'):
        body = ''.join(
            '<intent-filter><category android:name="android.intent.category.'
            f'{category}"/>{data}</intent-filter>' for data in filters)
        return minidom.parseString(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/'
            'android"><application><activity android:name="com.x.A">'
            f'{body}</activity></application></manifest>')

    def hosts(self, *filters, **kwargs):
        node = self.manifest(
            *filters, **kwargs).getElementsByTagName('activity')[0]
        well_known = get_browsable_activities(node, 'android')['well_known']
        for w_url, host in well_known.items():
            self.assertEqual(w_url, f'{host}/.well-known/assetlinks.json')
        return list(well_known.values())

    def test_scheme_and_host_in_separate_tags(self):
        self.assertEqual(
            self.hosts('<data android:scheme="https"/>'
                       '<data android:host="a.example.com"/>'
                       '<data android:host="*.b.example.com"/>'
                       '<data android:pathPrefix="/x"/>'),
            ['https://a.example.com', 'https://b.example.com'])

    def test_host_before_scheme(self):
        self.assertEqual(
            self.hosts('<data android:host="a.example.com"/>'
                       '<data android:scheme="http"/>'),
            ['http://a.example.com'])

    def test_scheme_applies_to_every_host(self):
        self.assertEqual(
            self.hosts('<data android:scheme="https"'
                       ' android:host="a.example.com"/>'
                       '<data android:host="b.example.com"/>'),
            ['https://a.example.com', 'https://b.example.com'])

    def test_http_and_https_need_one_check(self):
        for data in (
                '<data android:scheme="http"/><data android:scheme="https"/>'
                '<data android:host="a.example.com"/>',
                '<data android:scheme="http" android:host="a.example.com"/>'
                '<data android:scheme="https" android:host="a.example.com"/>'):
            with self.subTest(data=data):
                self.assertEqual(self.hosts(data), ['https://a.example.com'])

    def test_intent_filters_are_not_merged(self):
        self.assertEqual(
            self.hosts('<data android:scheme="https"/>'
                       '<data android:host="a.example.com"/>',
                       '<data android:scheme="myapp"/>'
                       '<data android:host="b.example.com"/>'),
            ['https://a.example.com'])

    def test_filters_without_app_links(self):
        https = '<data android:scheme="https"/>'
        self.assertEqual(self.hosts(https), [])
        self.assertEqual(self.hosts(f'{https}<data android:host="*"/>'), [])
        self.assertEqual(
            self.hosts('<data android:host="a.example.com"/>'), [])
        self.assertEqual(
            self.hosts(f'{https}<data android:host="a.example.com"/>',
                       category='DEFAULT'), [])

    def test_port_belongs_to_the_host_in_the_same_tag(self):
        with self.assertLogs(manifest_analysis.logger, 'WARNING') as logs:
            hosts = self.hosts(
                '<data android:scheme="http"/><data android:scheme="https"/>'
                '<data android:host="a.example.com" android:port="8443"/>'
                '<data android:host="b.example.com" android:port="80"/>'
                '<data android:host="c.example.com" android:port="443"/>'
                '<data android:host="d.example.com"/>'
                '<data android:port="9000"/>')
        self.assertEqual(
            hosts, ['https://b.example.com', 'https://c.example.com',
                    'https://d.example.com'])
        self.assertEqual(len(logs.output), 1)

    def test_missing_file_is_reported(self):
        manifest = self.manifest(
            '<data android:scheme="https"/>'
            '<data android:host="a.example.com"/>')
        with mock.patch.object(manifest_analysis, 'append_scan_status'), \
                mock.patch.object(
                    manifest_analysis, '_check_url',
                    side_effect=ok_result) as check:
            result = manifest_analysis.manifest_analysis(
                {'md5': '', 'manifest_parsed_xml': manifest,
                 'manifest_namespace': 'android', 'zipped': 'apk',
                 'app_dir': ''},
                {'min_sdk': '29', 'target_sdk': '34', 'mainactivity': '',
                 'categories': [], 'perm': {}})
        self.assertEqual(check.call_count, 1)
        self.assertEqual(
            [finding['component'] for finding in result['manifest_anal']
             if finding['rule'] == 'well_known_assetlinks'],
            [('com.x.A', 'https://a.example.com')])


class AssetlinksResultTests(SimpleTestCase):

    def check(self, *responses, w_url=None):
        w_url = w_url or 'https://a.example.com/.well-known/assetlinks.json'
        with mock.patch.object(
                manifest_analysis, 'valid_host', return_value=True), \
                mock.patch.object(
                    manifest_analysis, 'safe_request',
                    side_effect=responses) as request:
            result = manifest_analysis._check_url(
                'https://a.example.com', w_url)
        return result, request

    def response(self, status_code, body):
        resp = requests.Response()
        resp.status_code = status_code
        resp._content = body.encode()
        return resp

    def test_valid_file(self):
        result, _ = self.check(self.response(
            200, '[{"target": {"sha256_cert_fingerprints": ["AA"]}}]'))
        self.assertTrue(result['status'])
        self.assertEqual(result['reason'], '')

    def test_invalid_json(self):
        result, _ = self.check(self.response(
            200, '[{"target": {"sha256_cert_fingerprints": ["AA"]}},},]'))
        self.assertFalse(result['status'])
        self.assertEqual(result['status_code'], 200)
        self.assertEqual(
            assetlinks_detail(result),
            'Status Code: 200, the file is not valid JSON')

    def test_html_page(self):
        result, _ = self.check(self.response(200, '<!DOCTYPE html><html>'))
        self.assertEqual(result['reason'], 'the file is not valid JSON')

    def test_missing_fingerprints(self):
        result, _ = self.check(self.response(200, '[]'))
        self.assertFalse(result['status'])
        self.assertEqual(
            result['reason'],
            'the file does not contain sha256_cert_fingerprints')

    def test_redirect(self):
        result, _ = self.check(self.response(301, ''))
        self.assertEqual(
            assetlinks_detail(result),
            'Status Code: 301, the URL redirects, which Android does not '
            'follow')

    def test_not_found(self):
        result, _ = self.check(self.response(404, ''))
        self.assertEqual(assetlinks_detail(result), 'Status Code: 404')

    def test_request_error(self):
        with self.assertLogs(manifest_analysis.logger, 'ERROR') as logs:
            result, _ = self.check(TimeoutError('slow'))
        self.assertEqual(
            assetlinks_detail(result), 'The file could not be checked')
        self.assertIn('TimeoutError: slow', logs.output[0])

    def test_https_answer_takes_precedence(self):
        valid = self.response(
            200, '[{"target": {"sha256_cert_fingerprints": ["AA"]}}]')
        http_url = 'http://a.example.com/.well-known/assetlinks.json'

        result, request = self.check(
            self.response(200, '<html>'), valid, w_url=http_url)
        self.assertEqual(request.call_count, 1)
        self.assertTrue(request.call_args.args[1].startswith('https://'))
        self.assertFalse(result['status'])
        self.assertEqual(result['reason'], 'the file is not valid JSON')

        for code in (301, 404):
            with self.subTest(code=code):
                result, request = self.check(
                    self.response(code, ''), valid, w_url=http_url)
                self.assertEqual(request.call_count, 1)
                self.assertFalse(result['status'])
                self.assertEqual(result['status_code'], code)

        result, request = self.check(
            valid,
            w_url='http://a.example.com:80/.well-known/assetlinks.json')
        self.assertEqual(
            request.call_args.args[1],
            'https://a.example.com/.well-known/assetlinks.json')
        self.assertTrue(result['status'])


class FirebaseDbLimitTests(SimpleTestCase):

    def test_one_https_origin_per_host(self):
        urls = ['http://p.firebaseio.com/path', 'https://p.firebaseio.com',
                'https://P.firebaseio.com:443/other']
        with mock.patch.object(
                firebase, 'open_firebase',
                side_effect=lambda checksum, url: (url, False)) as opener:
            firebase.firebase_db_check('x', {'urls_list': urls})
        self.assertEqual(
            [call.args[1] for call in opener.call_args_list],
            ['https://p.firebaseio.com'])

    def test_hosts_deduplicated_and_capped(self):
        urls = [f'https://p{i}.firebaseio.com/path{j}'
                for i in range(firebase.MAX_FIREBASE_DB_HOSTS + 5)
                for j in range(3)]
        with mock.patch.object(
                firebase, 'open_firebase',
                side_effect=lambda checksum, url: (url, False)) as opener:
            firebase.firebase_db_check('x', {'urls_list': urls})
        hosts = {call.args[1].split('/')[2] for call in opener.call_args_list}
        self.assertEqual(opener.call_count, firebase.MAX_FIREBASE_DB_HOSTS)
        self.assertEqual(len(hosts), firebase.MAX_FIREBASE_DB_HOSTS)
