# -*- coding: utf_8 -*-
"""Tests for iOS Info.plist permission analysis."""
from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.ios.kb.permission_analysis import (
    check_permissions,
)


class IOSPermissionTests(SimpleTestCase):

    def test_current_permission_keys_are_reported(self):
        keys = (
            'NSBluetoothAlwaysUsageDescription',
            'NSCalendarsFullAccessUsageDescription',
            'NSCalendarsWriteOnlyAccessUsageDescription',
            'NSFallDetectionUsageDescription',
            'NSFocusStatusUsageDescription',
            'NSGKFriendListUsageDescription',
            'NSIdentityUsageDescription',
            'NSLocationAlwaysAndWhenInUseUsageDescription',
            'NSNearbyInteractionUsageDescription',
            'NSPhotoLibraryAddUsageDescription',
            'NSRemindersFullAccessUsageDescription',
            'NSSensorKitUsageDescription',
            'NSUserTrackingUsageDescription',
        )
        for key in keys:
            with self.subTest(key=key):
                perms = check_permissions({key: 'Purpose'})
                self.assertEqual(list(perms), [key])
                self.assertEqual(perms[key]['description'], 'Purpose')
                self.assertIn(perms[key]['status'], ('dangerous', 'normal'))
                self.assertTrue(perms[key]['info'])

    def test_other_plist_keys_are_not_permissions(self):
        plist = {'CFBundleName': 'App', 'NSAppTransportSecurity': {}}
        self.assertEqual(check_permissions(plist), {})
