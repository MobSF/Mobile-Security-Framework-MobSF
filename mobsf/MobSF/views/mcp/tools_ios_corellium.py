# -*- coding: utf_8 -*-
"""MCP tool definitions for MobSF iOS Corellium Dynamic Analysis REST APIs."""
from mobsf.MobSF.views.api import api_ios_dynamic_analysis as api_idz
from mobsf.MobSF.views.mcp.spec import (
    ToolSpec,
    build_schema,
    destructive_annotations,
    read_only_annotations,
    write_annotations,
)

_INSTANCE_PROP = {
    'type': 'string',
    'description': 'Corellium iOS VM instance ID.',
}
_BUNDLE_PROP = {
    'type': 'string',
    'description': 'iOS application bundle identifier (e.g. com.example.app).',
}
_HASH_PROP = {
    'type': 'string',
    'description': 'MD5 hash of the uploaded IPA.',
}


def _instance_tools():
    """Corellium VM lifecycle and discovery tools."""
    return [
        ToolSpec(
            name='mobsf_ios_corellium_supported_models',
            description=(
                'List Corellium supported iOS device models '
                '(/api/v1/ios/corellium_supported_models).'
            ),
            endpoint='/api/v1/ios/corellium_supported_models',
            method='POST',
            view=api_idz.api_corellium_get_supported_models,
            input_schema=build_schema(),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_ios_versions',
            description=(
                'List supported iOS versions for a Corellium device model '
                '(/api/v1/ios/corellium_ios_versions).'
            ),
            endpoint='/api/v1/ios/corellium_ios_versions',
            method='POST',
            view=api_idz.api_corellium_get_supported_ios_versions,
            input_schema=build_schema(
                properties={
                    'model': {
                        'type': 'string',
                        'description': 'Corellium device flavor/model.',
                    },
                },
                required=('model',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_create_instance',
            description=(
                'Create a new Corellium iOS VM instance '
                '(/api/v1/ios/corellium_create_ios_instance).'
            ),
            endpoint='/api/v1/ios/corellium_create_ios_instance',
            method='POST',
            view=api_idz.api_corellium_create_ios_instance,
            input_schema=build_schema(
                properties={
                    'name': {'type': 'string', 'description': 'Instance name.'},
                    'project_id': {
                        'type': 'string',
                        'description': 'Corellium project ID.',
                    },
                    'flavor': {'type': 'string', 'description': 'Device flavor/model.'},
                    'version': {'type': 'string', 'description': 'iOS version string.'},
                },
                required=('name', 'project_id', 'flavor', 'version'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_dynamic_analysis',
            description=(
                'List Corellium instances and iOS apps for dynamic analysis '
                '(/api/v1/ios/dynamic_analysis).'
            ),
            endpoint='/api/v1/ios/dynamic_analysis',
            method='POST',
            view=api_idz.api_ios_dynamic_analysis,
            input_schema=build_schema(),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_start_instance',
            description=(
                'Start a Corellium iOS VM instance '
                '(/api/v1/ios/corellium_start_instance).'
            ),
            endpoint='/api/v1/ios/corellium_start_instance',
            method='POST',
            view=api_idz.api_corellium_start_instance,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_stop_instance',
            description=(
                'Stop a Corellium iOS VM instance '
                '(/api/v1/ios/corellium_stop_instance).'
            ),
            endpoint='/api/v1/ios/corellium_stop_instance',
            method='POST',
            view=api_idz.api_corellium_stop_instance,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_unpause_instance',
            description=(
                'Unpause a Corellium iOS VM instance '
                '(/api/v1/ios/corellium_unpause_instance).'
            ),
            endpoint='/api/v1/ios/corellium_unpause_instance',
            method='POST',
            view=api_idz.api_corellium_unpause_instance,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_reboot_instance',
            description=(
                'Reboot a Corellium iOS VM instance '
                '(/api/v1/ios/corellium_reboot_instance).'
            ),
            endpoint='/api/v1/ios/corellium_reboot_instance',
            method='POST',
            view=api_idz.api_corellium_reboot_instance,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_destroy_instance',
            description=(
                'Permanently destroy a Corellium iOS VM instance '
                '(/api/v1/ios/corellium_destroy_instance).'
            ),
            endpoint='/api/v1/ios/corellium_destroy_instance',
            method='POST',
            view=api_idz.api_corellium_destroy_instance,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_corellium_list_apps',
            description=(
                'List installed apps on a Corellium iOS instance '
                '(/api/v1/ios/corellium_list_apps).'
            ),
            endpoint='/api/v1/ios/corellium_list_apps',
            method='POST',
            view=api_idz.api_corellium_instance_list_apps,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=read_only_annotations(),
        ),
    ]


def _app_and_device_tools():
    """Corellium app management, network, SSH, file, and Frida tools."""
    return [
        ToolSpec(
            name='mobsf_ios_setup_environment',
            description=(
                'Setup Corellium dynamic analysis environment and install IPA '
                '(/api/v1/ios/setup_environment).'
            ),
            endpoint='/api/v1/ios/setup_environment',
            method='POST',
            view=api_idz.api_setup_environment,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'hash': _HASH_PROP,
                },
                required=('instance_id', 'hash'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_dynamic_analyzer',
            description=(
                'Initialize Corellium iOS dynamic analyzer session '
                '(/api/v1/ios/dynamic_analyzer).'
            ),
            endpoint='/api/v1/ios/dynamic_analyzer',
            method='POST',
            view=api_idz.api_ios_dynamic_analyzer,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_run_app',
            description='Launch an iOS app on Corellium (/api/v1/ios/run_app).',
            endpoint='/api/v1/ios/run_app',
            method='POST',
            view=api_idz.api_run_app,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_stop_app',
            description='Stop a running iOS app on Corellium (/api/v1/ios/stop_app).',
            endpoint='/api/v1/ios/stop_app',
            method='POST',
            view=api_idz.api_stop_app,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_remove_app',
            description=(
                'Uninstall an iOS app from Corellium (/api/v1/ios/remove_app).'
            ),
            endpoint='/api/v1/ios/remove_app',
            method='POST',
            view=api_idz.api_remove_app,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_take_screenshot',
            description=(
                'Capture a screenshot of the Corellium iOS VM '
                '(/api/v1/ios/take_screenshot).'
            ),
            endpoint='/api/v1/ios/take_screenshot',
            method='POST',
            view=api_idz.api_take_screenshot,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_get_app_container_path',
            description=(
                'Get iOS app data container path on Corellium '
                '(/api/v1/ios/get_app_container_path).'
            ),
            endpoint='/api/v1/ios/get_app_container_path',
            method='POST',
            view=api_idz.api_get_app_container_path,
            input_schema=build_schema(
                properties={
                    'bundle_id': _BUNDLE_PROP,
                    'instance_id': _INSTANCE_PROP,
                },
                required=('bundle_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_network_capture',
            description=(
                'Start or stop network packet capture on Corellium '
                '(/api/v1/ios/network_capture).'
            ),
            endpoint='/api/v1/ios/network_capture',
            method='POST',
            view=api_idz.api_network_capture,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'state': {
                        'type': 'string',
                        'enum': ['on', 'off'],
                        'description': 'Network capture state ("on" or "off").',
                    },
                },
                required=('instance_id', 'state'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_live_pcap_download',
            description=(
                'Download captured PCAP from Corellium as base64 resource '
                '(/api/v1/ios/live_pcap_download).'
            ),
            endpoint='/api/v1/ios/live_pcap_download',
            method='POST',
            view=api_idz.api_live_pcap_download,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_ssh_execute',
            description=(
                'Execute an SSH command on the Corellium iOS VM '
                '(/api/v1/ios/ssh_execute).'
            ),
            endpoint='/api/v1/ios/ssh_execute',
            method='POST',
            view=api_idz.api_ssh_execute,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'cmd': {
                        'type': 'string',
                        'description': 'Shell command to execute.',
                    },
                },
                required=('instance_id', 'cmd'),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_download_app_data',
            description=(
                'Download iOS app data container from Corellium '
                '(/api/v1/ios/download_app_data).'
            ),
            endpoint='/api/v1/ios/download_app_data',
            method='POST',
            view=api_idz.api_download_app_data,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_instance_input',
            description=(
                'Send touch, swipe, or text input events to Corellium VM '
                '(/api/v1/ios/instance_input).'
            ),
            endpoint='/api/v1/ios/instance_input',
            method='POST',
            view=api_idz.api_instance_input,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'event': {'type': 'string', 'description': 'Input event type.'},
                    'x': {'type': 'string', 'description': 'X coordinate.'},
                    'y': {'type': 'string', 'description': 'Y coordinate.'},
                    'max_x': {'type': 'string', 'description': 'Screen max X.'},
                    'max_y': {'type': 'string', 'description': 'Screen max Y.'},
                },
                required=('instance_id',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_system_logs',
            description=(
                'Retrieve system logs from Corellium iOS VM '
                '(/api/v1/ios/system_logs).'
            ),
            endpoint='/api/v1/ios/system_logs',
            method='POST',
            view=api_idz.api_system_logs,
            input_schema=build_schema(
                properties={'instance_id': _INSTANCE_PROP},
                required=('instance_id',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_ios_file_upload',
            description=(
                'Upload a file to the Corellium iOS VM '
                '(/api/v1/ios/file_upload).'
            ),
            endpoint='/api/v1/ios/file_upload',
            method='POST',
            view=api_idz.api_device_file_upload,
            file_upload=True,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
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
                required=('instance_id', 'filename', 'file_base64'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_ios_file_download',
            description=(
                'Download a file from the Corellium iOS VM as base64 resource '
                '(/api/v1/ios/file_download).'
            ),
            endpoint='/api/v1/ios/file_download',
            method='POST',
            view=api_idz.api_device_file_download,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'file': {
                        'type': 'string',
                        'description': 'Remote file path on VM.',
                    },
                },
                required=('instance_id', 'file'),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_frida_ios_instrument',
            description=(
                'Instrument an iOS app on Corellium with Frida '
                '(/api/v1/frida/ios_instrument).'
            ),
            endpoint='/api/v1/frida/ios_instrument',
            method='POST',
            view=api_idz.api_ios_instrument,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                    'hash': _HASH_PROP,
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
                    'instance_id',
                    'bundle_id',
                    'hash',
                    'default_hooks',
                    'dump_hooks',
                    'auxiliary_hooks',
                    'frida_code',
                ),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_dynamic_ios_report_json',
            description=(
                'Retrieve Corellium iOS dynamic analysis JSON report '
                '(/api/v1/dynamic/ios_report_json).'
            ),
            endpoint='/api/v1/dynamic/ios_report_json',
            method='POST',
            view=api_idz.api_ios_view_report,
            input_schema=build_schema(
                properties={
                    'instance_id': _INSTANCE_PROP,
                    'bundle_id': _BUNDLE_PROP,
                },
                required=('instance_id', 'bundle_id'),
            ),
            annotations=read_only_annotations(),
        ),
    ]


def get_ios_corellium_tools():
    """Return ToolSpec list for iOS Corellium REST API endpoints."""
    return _instance_tools() + _app_and_device_tools()
