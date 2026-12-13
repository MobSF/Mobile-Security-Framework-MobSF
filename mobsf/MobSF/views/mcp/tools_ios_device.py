# -*- coding: utf_8 -*-
"""MCP tool definitions for MobSF iOS Jailbroken Device REST APIs."""
from mobsf.MobSF.views.api import api_ios_device_analysis as api_iddz
from mobsf.MobSF.views.mcp.spec import (
    ToolSpec,
    build_schema,
    destructive_annotations,
    read_only_annotations,
    write_annotations,
)

_DEVICE_PROP = {
    'type': 'string',
    'description': 'iOS jailbroken device identifier (e.g. IP:PORT or UDID).',
}
_BUNDLE_PROP = {
    'type': 'string',
    'description': 'iOS application bundle identifier (e.g. com.example.app).',
}


def get_ios_device_tools():
    """Return ToolSpec list for iOS Jailbroken Device REST API endpoints."""
    return [
        ToolSpec(
            name='mobsf_ios_device_dynamic_analysis',
            description=(
                'List iOS apps and device info for jailbroken iOS dynamic '
                'analysis (/api/v1/ios/device_dynamic_analysis).'
            ),
            endpoint='/api/v1/ios/device_dynamic_analysis',
            method='POST',
            view=api_iddz.api_device_dynamic_analysis,
            input_schema=build_schema(
                properties={'device_id': _DEVICE_PROP},
                required=('device_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_get',
            description=(
                'Get jailbroken iOS device details and installed apps '
                '(/api/v1/ios/device_get).'
            ),
            endpoint='/api/v1/ios/device_get',
            method='POST',
            view=api_iddz.api_device_get,
            input_schema=build_schema(
                properties={'device_id': _DEVICE_PROP},
                required=('device_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_install_ipa',
            description=(
                'Install an uploaded IPA onto a jailbroken iOS device '
                '(/api/v1/ios/device_install_ipa).'
            ),
            endpoint='/api/v1/ios/device_install_ipa',
            method='POST',
            view=api_iddz.api_device_install_ipa,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'checksum': {
                        'type': 'string',
                        'description': 'MD5 hash of the uploaded IPA.',
                    },
                },
                required=('device_id', 'checksum'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_dynamic_analyzer',
            description=(
                'Start jailbroken iOS device dynamic analyzer session '
                '(/api/v1/ios/device_dynamic_analyzer).'
            ),
            endpoint='/api/v1/ios/device_dynamic_analyzer',
            method='POST',
            view=api_iddz.api_device_dynamic_analyzer,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('device_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_file_upload',
            description=(
                'Upload a file to a jailbroken iOS device '
                '(/api/v1/ios/device_file_upload).'
            ),
            endpoint='/api/v1/ios/device_file_upload',
            method='POST',
            view=api_iddz.api_device_file_upload,
            file_upload=True,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'filename': {'type': 'string', 'description': 'Basename of file.'},
                    'file_base64': {
                        'type': 'string',
                        'description': 'Base64-encoded file bytes.',
                    },
                    'content_type': {
                        'type': 'string',
                        'description': 'Optional MIME type.',
                    },
                },
                required=('device_id', 'filename', 'file_base64'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_ssh_execute',
            description=(
                'Execute an SSH command on a jailbroken iOS device '
                '(/api/v1/ios/device_ssh_execute).'
            ),
            endpoint='/api/v1/ios/device_ssh_execute',
            method='POST',
            view=api_iddz.api_device_ssh_execute,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'cmd': {
                        'type': 'string',
                        'description': 'Shell command to execute.',
                    },
                },
                required=('device_id', 'cmd'),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_instrument',
            description=(
                'Instrument an iOS app on a jailbroken device with Frida '
                '(/api/v1/ios/device_instrument).'
            ),
            endpoint='/api/v1/ios/device_instrument',
            method='POST',
            view=api_iddz.api_device_instrument,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                    'default_hooks': {
                        'type': 'string', 'description': 'Default hooks.',
                    },
                    'dump_hooks': {
                        'type': 'string', 'description': 'Dump hooks.',
                    },
                    'auxiliary_hooks': {
                        'type': 'string', 'description': 'Auxiliary hooks.',
                    },
                    'frida_code': {
                        'type': 'string', 'description': 'Custom Frida JS code.',
                    },
                    'class_name': {
                        'type': 'string', 'description': 'Optional class name.',
                    },
                    'class_search': {
                        'type': 'string', 'description': 'Optional class search.',
                    },
                    'method_search': {
                        'type': 'string', 'description': 'Optional method search.',
                    },
                    'class_trace': {
                        'type': 'string', 'description': 'Optional class trace.',
                    },
                    'frida_action': {
                        'type': 'string', 'description': 'Optional action.',
                    },
                    'pid': {'type': 'string', 'description': 'Optional process ID.'},
                    'new_bundle_id': {
                        'type': 'string',
                        'description': (
                            'Target bundle ID (required when attaching to a PID).'
                        ),
                    },
                },
                required=(
                    'device_id',
                    'bundle_id',
                    'default_hooks',
                    'dump_hooks',
                    'auxiliary_hooks',
                    'frida_code',
                ),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_system_logs',
            description=(
                'Retrieve system logs from a jailbroken iOS device '
                '(/api/v1/ios/device_system_logs).'
            ),
            endpoint='/api/v1/ios/device_system_logs',
            method='POST',
            view=api_iddz.api_device_system_logs,
            input_schema=build_schema(
                properties={'device_id': _DEVICE_PROP},
                required=('device_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_ps',
            description=(
                'List running processes on a jailbroken iOS device '
                '(/api/v1/ios/device_ps).'
            ),
            endpoint='/api/v1/ios/device_ps',
            method='POST',
            view=api_iddz.api_device_ps,
            input_schema=build_schema(
                properties={'device_id': _DEVICE_PROP},
                required=('device_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_file_download',
            description=(
                'Download a file from a jailbroken iOS device as base64 resource '
                '(/api/v1/ios/device_file_download).'
            ),
            endpoint='/api/v1/ios/device_file_download',
            method='POST',
            view=api_iddz.api_device_file_download,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'file': {
                        'type': 'string',
                        'description': 'Remote file path on device.',
                    },
                },
                required=('device_id', 'file'),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_api_monitor',
            description=(
                'Retrieve Frida API monitor logs from a jailbroken iOS device '
                '(/api/v1/ios/device_api_monitor).'
            ),
            endpoint='/api/v1/ios/device_api_monitor',
            method='POST',
            view=api_iddz.api_device_api_monitor,
            input_schema=build_schema(
                properties={
                    'checksum': {
                        'type': 'string',
                        'description': 'MD5 hash of the bundle/app.',
                    },
                },
                required=('checksum',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_device_download_app_data',
            description=(
                'Download application data container from a jailbroken iOS '
                'device (/api/v1/ios/device_download_app_data).'
            ),
            endpoint='/api/v1/ios/device_download_app_data',
            method='POST',
            view=api_iddz.api_device_download_app_data,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('device_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_device_report_json',
            description=(
                'Retrieve jailbroken iOS device dynamic analysis JSON report '
                '(/api/v1/ios/device_report_json).'
            ),
            endpoint='/api/v1/ios/device_report_json',
            method='POST',
            view=api_iddz.api_device_report_json,
            input_schema=build_schema(
                properties={
                    'device_id': _DEVICE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('device_id', 'bundle_id'),
            ),
            annotations=read_only_annotations(),
        ),
    ]
