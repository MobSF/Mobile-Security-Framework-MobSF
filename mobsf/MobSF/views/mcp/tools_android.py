# -*- coding: utf_8 -*-
"""MCP tool definitions for MobSF Android Dynamic Analysis & Frida REST APIs."""
from mobsf.MobSF.views.api import api_android_dynamic_analysis as api_dz
from mobsf.MobSF.views.mcp.spec import (
    ToolSpec,
    build_schema,
    destructive_annotations,
    read_only_annotations,
    write_annotations,
)

_HASH_PROP = {
    'type': 'string',
    'description': 'MD5 hash of the analyzed Android app.',
}
_IDENTIFIER_PROP = {
    'type': 'string',
    'description': 'Optional Android ADB device identifier (e.g. 127.0.0.1:5555).',
}


def get_android_tools():
    """Return ToolSpec list for Android Dynamic Analysis & Frida endpoints."""
    return [
        ToolSpec(
            name='mobsf_dynamic_get_apps',
            description=(
                'List Android apps available for dynamic analysis '
                '(/api/v1/dynamic/get_apps).'
            ),
            endpoint='/api/v1/dynamic/get_apps',
            method='GET',
            view=api_dz.api_get_apps,
            input_schema=build_schema(
                properties={'identifier': _IDENTIFIER_PROP},
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_dynamic_start_analysis',
            description=(
                'Start Android dynamic analysis for an uploaded APK '
                '(/api/v1/dynamic/start_analysis).'
            ),
            endpoint='/api/v1/dynamic/start_analysis',
            method='POST',
            view=api_dz.api_start_analysis,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    're_install': {
                        'type': 'string',
                        'enum': ['0', '1'],
                        'description': 'Reinstall app ("1") or keep existing ("0").',
                    },
                    'install': {
                        'type': 'string',
                        'enum': ['0', '1'],
                        'description': 'Install APK ("1") or skip install ("0").',
                    },
                    'device_mode': {
                        'type': 'string',
                        'enum': ['auto', 'rooted', 'gadget'],
                        'description': (
                            'Device mode ("auto", "rooted", or "gadget").'
                        ),
                    },
                    'uninstall_existing': {
                        'type': 'string',
                        'enum': ['0', '1'],
                        'description': (
                            'Set to "1" to confirm uninstalling an existing '
                            'app before installing a re-signed Gadget APK.'
                        ),
                    },
                    'replace_existing_gadget': {
                        'type': 'string',
                        'enum': ['0', '1'],
                        'description': (
                            'Set to "1" to confirm replacing an existing '
                            'third-party Frida Gadget injection.'
                        ),
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_dynamic_stop_analysis',
            description=(
                'Stop Android dynamic analysis, collect logs and app data '
                '(/api/v1/dynamic/stop_analysis).'
            ),
            endpoint='/api/v1/dynamic/stop_analysis',
            method='POST',
            view=api_dz.api_stop_analysis,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_dynamic_report_json',
            description=(
                'Fetch Android dynamic analysis JSON report '
                '(/api/v1/dynamic/report_json).'
            ),
            endpoint='/api/v1/dynamic/report_json',
            method='POST',
            view=api_dz.api_dynamic_report,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_android_logcat',
            description=(
                'Capture bounded Android logcat output for a package '
                '(/api/v1/android/logcat).'
            ),
            endpoint='/api/v1/android/logcat',
            method='POST',
            view=api_dz.api_logcat,
            streaming=True,
            input_schema=build_schema(
                properties={
                    'package': {
                        'type': 'string',
                        'description': 'Android package name (e.g. com.example.app).',
                    },
                    'identifier': _IDENTIFIER_PROP,
                    'max_lines': {
                        'type': 'integer',
                        'description': (
                            'Maximum log chunks to capture (1-1000, default 200).'
                        ),
                    },
                    'timeout_seconds': {
                        'type': 'integer',
                        'description': 'Maximum seconds to wait (1-30, default 5).',
                    },
                },
                required=('package',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_android_mobsfy',
            description='MobSFy an Android device/emulator (/api/v1/android/mobsfy).',
            endpoint='/api/v1/android/mobsfy',
            method='POST',
            view=api_dz.api_mobsfy,
            input_schema=build_schema(
                properties={
                    'identifier': {
                        'type': 'string',
                        'description': 'Android ADB device identifier.',
                    },
                },
                required=('identifier',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_adb_command',
            description=(
                'Execute an ADB command on the connected Android device '
                '(/api/v1/android/adb_command).'
            ),
            endpoint='/api/v1/android/adb_command',
            method='POST',
            view=api_dz.api_adb_execute,
            input_schema=build_schema(
                properties={
                    'cmd': {
                        'type': 'string',
                        'description': 'ADB command to execute (e.g. "shell ls").',
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('cmd',),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_root_ca',
            description=(
                'Install or remove MobSF root CA on Android device '
                '(/api/v1/android/root_ca).'
            ),
            endpoint='/api/v1/android/root_ca',
            method='POST',
            view=api_dz.api_root_ca,
            input_schema=build_schema(
                properties={
                    'action': {
                        'type': 'string',
                        'enum': ['install', 'remove'],
                        'description': 'CA action ("install" or "remove").',
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('action',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_global_proxy',
            description=(
                'Set or unset MobSF global HTTPS proxy on Android device '
                '(/api/v1/android/global_proxy).'
            ),
            endpoint='/api/v1/android/global_proxy',
            method='POST',
            view=api_dz.api_global_proxy,
            input_schema=build_schema(
                properties={
                    'action': {
                        'type': 'string',
                        'enum': ['set', 'unset'],
                        'description': 'Proxy action ("set" or "unset").',
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('action',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_activity_tester',
            description=(
                'Run exported or non-exported Android activity tester '
                '(/api/v1/android/activity).'
            ),
            endpoint='/api/v1/android/activity',
            method='POST',
            view=api_dz.api_act_tester,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'test': {
                        'type': 'string',
                        'enum': ['exported', 'activity'],
                        'description': 'Activity test type ("exported" or "activity").',
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash', 'test'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_start_activity',
            description=(
                'Launch a specific Android activity on the device '
                '(/api/v1/android/start_activity).'
            ),
            endpoint='/api/v1/android/start_activity',
            method='POST',
            view=api_dz.api_start_activity,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'activity': {
                        'type': 'string',
                        'description': 'Fully qualified activity class name.',
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash', 'activity'),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_android_tls_tests',
            description=(
                'Run TLS/SSL security tests against the Android app '
                '(/api/v1/android/tls_tests).'
            ),
            endpoint='/api/v1/android/tls_tests',
            method='POST',
            view=api_dz.api_tls_tester,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash',),
            ),
            annotations=write_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_frida_instrument',
            description=(
                'Instrument an Android app with Frida hooks and custom code '
                '(/api/v1/frida/instrument).'
            ),
            endpoint='/api/v1/frida/instrument',
            method='POST',
            view=api_dz.api_instrument,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'default_hooks': {
                        'type': 'string',
                        'description': (
                            'Comma-separated default hooks (e.g. '
                            'api_monitor,ssl_pinning_bypass,root_bypass).'
                        ),
                    },
                    'auxiliary_hooks': {
                        'type': 'string',
                        'description': 'Comma-separated auxiliary hooks.',
                    },
                    'frida_code': {
                        'type': 'string',
                        'description': 'Custom Frida JavaScript code.',
                    },
                    'class_name': {
                        'type': 'string',
                        'description': 'Optional class name for enum_methods.',
                    },
                    'class_search': {
                        'type': 'string',
                        'description': 'Optional pattern for search_class.',
                    },
                    'class_trace': {
                        'type': 'string',
                        'description': 'Optional class list for trace_class.',
                    },
                    'frida_action': {
                        'type': 'string',
                        'enum': ['spawn', 'session', 'ps', 'get'],
                        'description': (
                            'Optional Frida action ("spawn", "session", '
                            '"ps", "get").'
                        ),
                    },
                    'pid': {
                        'type': 'string',
                        'description': 'Optional process ID for session attach.',
                    },
                    'new_package': {
                        'type': 'string',
                        'description': (
                            'Target package name (required when attaching '
                            'to a PID).'
                        ),
                    },
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash', 'default_hooks', 'auxiliary_hooks', 'frida_code'),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_frida_api_monitor',
            description=(
                'Retrieve Frida live API monitor logs for Android '
                '(/api/v1/frida/api_monitor).'
            ),
            endpoint='/api/v1/frida/api_monitor',
            method='POST',
            view=api_dz.api_api_monitor,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_frida_get_dependencies',
            description=(
                'Enumerate runtime dependencies using Frida '
                '(/api/v1/frida/get_dependencies).'
            ),
            endpoint='/api/v1/frida/get_dependencies',
            method='POST',
            view=api_dz.api_get_dependencies,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'identifier': _IDENTIFIER_PROP,
                },
                required=('hash',),
            ),
            annotations=destructive_annotations(open_world=True),
        ),
        ToolSpec(
            name='mobsf_frida_logs',
            description='Retrieve Frida instrumentation logs (/api/v1/frida/logs).',
            endpoint='/api/v1/frida/logs',
            method='POST',
            view=api_dz.api_frida_logs,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_frida_list_scripts',
            description=(
                'List built-in Frida scripts for Android or iOS '
                '(/api/v1/frida/list_scripts).'
            ),
            endpoint='/api/v1/frida/list_scripts',
            method='POST',
            view=api_dz.api_list_frida_scripts,
            input_schema=build_schema(
                properties={
                    'device': {
                        'type': 'string',
                        'enum': ['android', 'ios'],
                        'description': 'Target platform ("android" or "ios").',
                    },
                },
                required=('device',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_frida_get_script',
            description=(
                'Fetch content of one or more built-in Frida scripts '
                '(/api/v1/frida/get_script).'
            ),
            endpoint='/api/v1/frida/get_script',
            method='POST',
            view=api_dz.api_get_script_content,
            list_params=('scripts',),
            input_schema=build_schema(
                properties={
                    'device': {
                        'type': 'string',
                        'enum': ['android', 'ios'],
                        'description': 'Target platform ("android" or "ios").',
                    },
                    'scripts': {
                        'type': 'array',
                        'items': {'type': 'string'},
                        'description': 'List of Frida script names.',
                    },
                },
                required=('device', 'scripts'),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_dynamic_view_source',
            description=(
                'View a collected dynamic analysis file (XML, SQLite, plist, '
                'JSON, etc.) (/api/v1/dynamic/view_source).'
            ),
            endpoint='/api/v1/dynamic/view_source',
            method='POST',
            view=api_dz.api_dynamic_view_file,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'file': {
                        'type': 'string',
                        'description': 'Filename inside dynamic analysis artifacts.',
                    },
                    'type': {
                        'type': 'string',
                        'description': 'File type (e.g. xml, db, plist, json, others).',
                    },
                },
                required=('hash', 'file', 'type'),
            ),
            annotations=read_only_annotations(),
        ),
    ]
