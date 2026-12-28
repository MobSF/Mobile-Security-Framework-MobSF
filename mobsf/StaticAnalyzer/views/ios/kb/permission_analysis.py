import logging

logger = logging.getLogger(__name__)

# List taken from
# https://developer.apple.com/library/archive/documentation/
# General/Reference/InfoPlistKeyReference/Articles/CocoaKeys.html

COCOA_KEYS = {
    'NETestAppMapping': (
        ('Enables testing of per-app VPN app extensions '
         'without using an MDM server.'),
        'normal'),
    'NFCReaderUsageDescription': (
        'Access device\'s NFC reader.',
        'dangerous'),
    'NSAppleMusicUsageDescription': (
        'Access Apple Media Library.',
        'dangerous'),
    'NSBluetoothAlwaysUsageDescription': (
        'Access Bluetooth Interface (iOS 13+).',
        'dangerous'),
    'NSBluetoothPeripheralUsageDescription': (
        'Access Bluetooth Interface.',
        'dangerous'),
    'NSCalendarsFullAccessUsageDescription': (
        'Read and write calendar data.',
        'dangerous'),
    'NSCalendarsUsageDescription': (
        'Access Calendars.',
        'dangerous'),
    'NSCalendarsWriteOnlyAccessUsageDescription': (
        'Create calendar events.',
        'dangerous'),
    'NSCameraUsageDescription': (
        'Access the Camera.',
        'dangerous'),
    'NSContactsUsageDescription': (
        'Access Contacts.',
        'dangerous'),
    'NSFaceIDUsageDescription': (
        'Access the ability to authenticate with Face ID.',
        'normal'),
    'NSFallDetectionUsageDescription': (
        'Access fall detection event data.',
        'dangerous'),
    'NSFocusStatusUsageDescription': (
        'Access the user\'s Focus status.',
        'normal'),
    'NSGKFriendListUsageDescription': (
        'Access the user\'s Game Center friends list.',
        'dangerous'),
    'NSHealthClinicalHealthRecordsShareUsageDescription': (
        'Access user\'s clinical health records.',
        'dangerous'),
    'NSHealthShareUsageDescription': (
        'Read Health Data.',
        'dangerous'),
    'NSHealthUpdateUsageDescription': (
        'Write Health Data.',
        'dangerous'),
    'NSHomeKitUsageDescription': (
        'Access HomeKit configuration data.',
        'dangerous'),
    'NSIdentityUsageDescription': (
        'Request identity information from the user\'s Wallet.',
        'dangerous'),
    'NSLocationAlwaysAndWhenInUseUsageDescription': (
        'Access location information at all times (iOS 11+).',
        'dangerous'),
    'NSLocationAlwaysUsageDescription': (
        'Access location information at all times.',
        'dangerous'),
    'NSLocationUsageDescription': (
        'Access location information at all times (< iOS 8).',
        'dangerous'),
    'NSLocationWhenInUseUsageDescription': (
        'Access location information when app is in the foreground.',
        'dangerous'),
    'NSMicrophoneUsageDescription': (
        'Access microphone.',
        'dangerous'),
    'NSMotionUsageDescription': (
        'Access the device\'s accelerometer.',
        'dangerous'),
    'NSNearbyInteractionUsageDescription': (
        'Interact with nearby devices and read their relative position.',
        'dangerous'),
    'NSPhotoLibraryAddUsageDescription': (
        'Add items to the user\'s photo library.',
        'dangerous'),
    'NSPhotoLibraryUsageDescription': (
        'Access the user\'s photo library.',
        'dangerous'),
    'NSRemindersUsageDescription': (
        'Access the user\'s reminders.',
        'dangerous'),
    'NSRemindersFullAccessUsageDescription': (
        'Read and write the user\'s reminders.',
        'dangerous'),
    'NSSensorKitUsageDescription': (
        'Access SensorKit data for a research study.',
        'dangerous'),
    'NSSiriUsageDescription': (
        'Allow app to send user data to Siri',
        'dangerous'),
    'NSSpeechRecognitionUsageDescription': (
        'Allow app to send user data to Apple\'s speech recognition servers.',
        'normal'),
    'NSUserTrackingUsageDescription': (
        'Track the user or the device across apps and websites.',
        'dangerous'),
    'NSVideoSubscriberAccountUsageDescription': (
        'Access the user\'s TV provider account.',
        'normal'),
    'NSLocalNetworkUsageDescription': (
        'Allow app to request access to the local network.',
        'normal'),
}


def check_permissions(p_list):
    """Check the permissions the app requests."""
    permissions = {}
    if not isinstance(p_list, dict):
        return permissions
    for perm, desc in COCOA_KEYS.items():
        if perm in p_list:
            permissions[perm] = {
                'info': desc[0],
                'status': desc[1],
                'description': p_list.get(perm, ''),
            }
    return permissions
