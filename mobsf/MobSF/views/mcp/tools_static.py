# -*- coding: utf_8 -*-
"""MCP tool definitions for MobSF Static Analysis & Suppression REST APIs."""
from mobsf.MobSF.views.api import api_static_analysis as api_sz
from mobsf.MobSF.views.mcp.spec import (
    ToolSpec,
    build_schema,
    destructive_annotations,
    read_only_annotations,
    write_annotations,
)

_HASH_PROP = {
    'type': 'string',
    'description': 'MD5 hash of the uploaded scan.',
}


def get_static_tools():
    """Return ToolSpec list for Static Analysis REST API endpoints."""
    return [
        ToolSpec(
            name='mobsf_upload',
            description=(
                'Upload an APK, XAPK, APKS, AAB, IPA, APPX, MSIX, JAR, AAR, '
                'SO, DEX, DYLIB, or source ZIP to MobSF (/api/v1/upload).'
            ),
            endpoint='/api/v1/upload',
            method='POST',
            view=api_sz.api_upload,
            file_upload=True,
            input_schema=build_schema(
                properties={
                    'filename': {
                        'type': 'string',
                        'description': 'Basename of the file (e.g. app.apk).',
                    },
                    'file_base64': {
                        'type': 'string',
                        'description': 'Base64-encoded file bytes.',
                    },
                    'content_type': {
                        'type': 'string',
                        'description': 'Optional MIME type of the file.',
                    },
                },
                required=('filename', 'file_base64'),
            ),
            annotations=write_annotations(),
        ),
        ToolSpec(
            name='mobsf_scan',
            description='Run static analysis on an uploaded file (/api/v1/scan).',
            endpoint='/api/v1/scan',
            method='POST',
            view=api_sz.api_scan,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    're_scan': {
                        'type': 'string',
                        'enum': ['0', '1'],
                        'description': 'Set to "1" to force a rescan.',
                    },
                },
                required=('hash',),
            ),
            annotations=write_annotations(idempotent=True),
        ),
        ToolSpec(
            name='mobsf_recent_scans',
            description='List recent scans with pagination (/api/v1/scans).',
            endpoint='/api/v1/scans',
            method='GET',
            view=api_sz.api_recent_scans,
            input_schema=build_schema(
                properties={
                    'page': {
                        'type': 'integer',
                        'description': 'Page number (1-indexed).',
                    },
                    'page_size': {
                        'type': 'integer',
                        'description': 'Number of scans per page.',
                    },
                },
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_search',
            description=(
                'Search scans by MD5 hash, package name, app name, or filename '
                '(/api/v1/search).'
            ),
            endpoint='/api/v1/search',
            method='POST',
            view=api_sz.api_search,
            input_schema=build_schema(
                properties={
                    'query': {
                        'type': 'string',
                        'description': 'MD5 hash or text query.',
                    },
                },
                required=('query',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_scan_logs',
            description='Fetch static analysis logs for a scan (/api/v1/scan_logs).',
            endpoint='/api/v1/scan_logs',
            method='POST',
            view=api_sz.api_scan_logs,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_tasks',
            description='List asynchronous scan queue tasks (/api/v1/tasks).',
            endpoint='/api/v1/tasks',
            method='POST',
            view=api_sz.api_tasks,
            input_schema=build_schema(),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_delete_scan',
            description='Delete a scan and its artifacts (/api/v1/delete_scan).',
            endpoint='/api/v1/delete_scan',
            method='POST',
            view=api_sz.api_delete_scan,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=destructive_annotations(),
        ),
        ToolSpec(
            name='mobsf_download_pdf',
            description=(
                'Generate and download PDF report as base64 resource '
                '(/api/v1/download_pdf).'
            ),
            endpoint='/api/v1/download_pdf',
            method='POST',
            view=api_sz.api_pdf_report,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_report_json',
            description=(
                'Retrieve full static analysis JSON report (/api/v1/report_json).'
            ),
            endpoint='/api/v1/report_json',
            method='POST',
            view=api_sz.api_json_report,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_view_source',
            description='View decompiled or source file content (/api/v1/view_source).',
            endpoint='/api/v1/view_source',
            method='POST',
            view=api_sz.api_view_source,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'file': {
                        'type': 'string',
                        'description': 'Relative path of the source file.',
                    },
                    'type': {
                        'type': 'string',
                        'description': (
                            'Scan or file type (e.g. apk, java, smali, xml, '
                            'studio, eclipse, flutter, ipa, ios).'
                        ),
                    },
                },
                required=('hash', 'file', 'type'),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_compare',
            description=(
                'Compare static analysis results of two apps (/api/v1/compare).'
            ),
            endpoint='/api/v1/compare',
            method='POST',
            view=api_sz.api_compare,
            input_schema=build_schema(
                properties={
                    'hash1': {
                        'type': 'string',
                        'description': 'MD5 hash of the first scan.',
                    },
                    'hash2': {
                        'type': 'string',
                        'description': 'MD5 hash of the second scan.',
                    },
                },
                required=('hash1', 'hash2'),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_scorecard',
            description='Retrieve AppSec security scorecard (/api/v1/scorecard).',
            endpoint='/api/v1/scorecard',
            method='POST',
            view=api_sz.api_scorecard,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_suppress_by_rule',
            description=(
                'Suppress a finding by rule ID across the app '
                '(/api/v1/suppress_by_rule).'
            ),
            endpoint='/api/v1/suppress_by_rule',
            method='POST',
            view=api_sz.api_suppress_by_rule_id,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'type': {
                        'type': 'string',
                        'enum': ['code', 'manifest'],
                        'description': 'Finding category ("code" or "manifest").',
                    },
                    'rule': {
                        'type': 'string',
                        'description': 'Rule identifier to suppress.',
                    },
                },
                required=('hash', 'type', 'rule'),
            ),
            annotations=write_annotations(idempotent=True),
        ),
        ToolSpec(
            name='mobsf_suppress_by_files',
            description=(
                'Suppress a code finding by affected files '
                '(/api/v1/suppress_by_files).'
            ),
            endpoint='/api/v1/suppress_by_files',
            method='POST',
            view=api_sz.api_suppress_by_files,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'rule': {
                        'type': 'string',
                        'description': 'Rule identifier to suppress.',
                    },
                    'type': {
                        'type': 'string',
                        'enum': ['code'],
                        'description': 'Finding category (defaults to "code").',
                    },
                },
                required=('hash', 'rule'),
            ),
            annotations=write_annotations(idempotent=True),
        ),
        ToolSpec(
            name='mobsf_list_suppressions',
            description=(
                'List active suppressions for a scan (/api/v1/list_suppressions).'
            ),
            endpoint='/api/v1/list_suppressions',
            method='POST',
            view=api_sz.api_list_suppressions,
            input_schema=build_schema(
                properties={'hash': _HASH_PROP},
                required=('hash',),
            ),
            annotations=read_only_annotations(),
        ),
        ToolSpec(
            name='mobsf_delete_suppression',
            description='Delete an existing suppression (/api/v1/delete_suppression).',
            endpoint='/api/v1/delete_suppression',
            method='POST',
            view=api_sz.api_delete_suppression,
            input_schema=build_schema(
                properties={
                    'hash': _HASH_PROP,
                    'kind': {
                        'type': 'string',
                        'enum': ['rule', 'file'],
                        'description': 'Suppression kind ("rule" or "file").',
                    },
                    'type': {
                        'type': 'string',
                        'enum': ['code', 'manifest'],
                        'description': 'Finding category ("code" or "manifest").',
                    },
                    'rule': {
                        'type': 'string',
                        'description': 'Rule identifier to unsuppress.',
                    },
                },
                required=('hash', 'kind', 'type', 'rule'),
            ),
            annotations=destructive_annotations(),
        ),
    ]
