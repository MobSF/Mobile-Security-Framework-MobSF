"""Module holding the functions for the db."""
import logging

from django.conf import settings

from mobsf.MobSF.utils import (
    append_scan_status,
    get_scan_logs,
    python_dict,
    python_list,
)
from mobsf.MobSF.views.home import update_scan_timestamp
from mobsf.StaticAnalyzer.models import StaticAnalyzerIOS
from mobsf.StaticAnalyzer.models import RecentScansDB
from mobsf.StaticAnalyzer.views.common.secret_detection import (
    sort_secrets,
)
from mobsf.StaticAnalyzer.views.common.suppression import (
    process_suppression,
    process_suppression_js,
)

logger = logging.getLogger(__name__)


def get_context_from_db_entry(db_entry):
    """Return the context for IPA/ZIP from DB."""
    try:
        msg = 'Analysis is already Done. Fetching data from the DB...'
        logger.info(msg)
        entry = db_entry[0]
        bundle_id = entry.BUNDLE_ID
        code = process_suppression(
            python_dict(entry.CODE_ANALYSIS),
            bundle_id)
        binary = process_suppression(
            python_dict(entry.BINARY_ANALYSIS),
            bundle_id)
        js_analysis = process_suppression_js(
            python_dict(entry.JS_ANALYSIS),
            bundle_id)
        context = {
            'version': settings.MOBSF_VER,
            'title': 'Static Analysis',
            'file_name': entry.FILE_NAME,
            'app_name': entry.APP_NAME,
            'app_type': entry.APP_TYPE,
            'size': entry.SIZE,
            'md5': entry.MD5,
            'sha1': entry.SHA1,
            'sha256': entry.SHA256,
            'build': entry.BUILD,
            'app_version': entry.APP_VERSION,
            'sdk_name': entry.SDK_NAME,
            'platform': entry.PLATFORM,
            'min_os_version': entry.MIN_OS_VERSION,
            'bundle_id': bundle_id,
            'bundle_url_types': python_list(entry.BUNDLE_URL_TYPES),
            'bundle_supported_platforms':
                python_list(entry.BUNDLE_SUPPORTED_PLATFORMS),
            'icon_path': entry.ICON_PATH,
            'info_plist': entry.INFO_PLIST,
            'binary_info': python_dict(entry.BINARY_INFO),
            'permissions': python_dict(entry.PERMISSIONS),
            'ats_analysis': python_dict(entry.ATS_ANALYSIS),
            'binary_analysis': binary,
            'macho_analysis': python_dict(entry.MACHO_ANALYSIS),
            'dylib_analysis': python_list(entry.DYLIB_ANALYSIS),
            'framework_analysis': python_list(entry.FRAMEWORK_ANALYSIS),
            'ios_api': python_dict(entry.IOS_API),
            'code_analysis': code,
            'file_analysis': python_list(entry.FILE_ANALYSIS),
            'libraries': python_list(entry.LIBRARIES),
            'files': python_list(entry.FILES),
            'urls': python_list(entry.URLS),
            'domains': python_dict(entry.DOMAINS),
            'emails': python_list(entry.EMAILS),
            'strings': python_list(entry.STRINGS),
            'firebase_urls': python_list(entry.FIREBASE_URLS),
            'appstore_details': python_dict(entry.APPSTORE_DETAILS),
            'secrets': sort_secrets(
                python_list(entry.SECRETS)),
            'trackers': python_dict(entry.TRACKERS),
            'sbom': python_dict(entry.SBOM),
            'js_analysis': js_analysis,
            'logs': get_scan_logs(entry.MD5),
        }
        return context
    except Exception:
        msg = 'Fetching data from the DB failed.'
        logger.exception(msg)
        return None


def get_context_from_analysis(app_dict,
                              code_dict,
                              bin_dict):
    """Get the context for IPA/ZIP from analysis results."""
    try:
        info_dict = app_dict['infoplist']
        all_files = app_dict['all_files']
        bundle_id = info_dict['id']
        code = process_suppression(
            code_dict['code_anal'],
            bundle_id)
        binary = process_suppression(
            bin_dict['bin_code_analysis'],
            bundle_id)
        js_analysis = process_suppression_js(
            code_dict.get('js_analysis', {}),
            bundle_id)
        context = {
            'version': settings.MOBSF_VER,
            'title': 'Static Analysis',
            'file_name': app_dict['file_name'],
            'app_name': info_dict['bin_name'],
            'app_type': bin_dict['bin_type'],
            'size': app_dict['size'],
            'md5': app_dict['md5_hash'],
            'sha1': app_dict['sha1'],
            'sha256': app_dict['sha256'],
            'build': info_dict['build'],
            'app_version': info_dict['bundle_version_name'],
            'sdk_name': info_dict['sdk'],
            'platform': info_dict['pltfm'],
            'min_os_version': info_dict['min'],
            'bundle_id': bundle_id,
            'bundle_url_types': info_dict['bundle_url_types'],
            'bundle_supported_platforms':
                info_dict['bundle_supported_platforms'],
            'icon_path': app_dict['icon_path'],
            'info_plist': info_dict['plist_xml'],
            'binary_info': bin_dict['bin_info'],
            'permissions': info_dict['permissions'],
            'ats_analysis': info_dict['inseccon'],
            'binary_analysis': binary,
            'macho_analysis': bin_dict['checksec'],
            'dylib_analysis': bin_dict['dylib_analysis'],
            'framework_analysis': bin_dict['framework_analysis'],
            'ios_api': code_dict['api'],
            'code_analysis': code,
            'file_analysis': all_files['special_files'],
            'libraries': bin_dict['libraries'],
            'files': all_files['files_short'],
            'urls': code_dict['urlnfile'],
            'domains': code_dict['domains'],
            'emails': code_dict['emailnfile'],
            'strings': bin_dict['strings'],
            'firebase_urls': code_dict['firebase'],
            'appstore_details': app_dict['appstore'],
            'secrets': sort_secrets(app_dict['secrets']),
            'trackers': code_dict['trackers'],
            'sbom': code_dict.get('sbom', {}),
            'js_analysis': js_analysis,
            'logs': get_scan_logs(app_dict['md5_hash']),
        }
        return context
    except Exception as exp:
        msg = 'Rendering to Template'
        logger.exception(msg)
        append_scan_status(app_dict['md5_hash'], msg, repr(exp))


def save_or_update(update_type,
                   app_dict,
                   code_dict,
                   bin_dict):
    """Save/Update an IPA/ZIP DB entry."""
    try:
        info_dict = app_dict['infoplist']
        all_files = app_dict['all_files']
        values = {
            'FILE_NAME': app_dict['file_name'],
            'APP_NAME': info_dict['bin_name'],
            'APP_TYPE': bin_dict['bin_type'],
            'SIZE': app_dict['size'],
            'MD5': app_dict['md5_hash'],
            'SHA1': app_dict['sha1'],
            'SHA256': app_dict['sha256'],
            'BUILD': info_dict['build'],
            'APP_VERSION': info_dict['bundle_version_name'],
            'SDK_NAME': info_dict['sdk'],
            'PLATFORM': info_dict['pltfm'],
            'MIN_OS_VERSION': info_dict['min'],
            'BUNDLE_ID': info_dict['id'],
            'BUNDLE_URL_TYPES': info_dict['bundle_url_types'],
            'BUNDLE_SUPPORTED_PLATFORMS':
                info_dict['bundle_supported_platforms'],
            'ICON_PATH': app_dict['icon_path'],
            'INFO_PLIST': info_dict['plist_xml'],
            'BINARY_INFO': bin_dict['bin_info'],
            'PERMISSIONS': info_dict['permissions'],
            'ATS_ANALYSIS': info_dict['inseccon'],
            'BINARY_ANALYSIS': bin_dict['bin_code_analysis'],
            'MACHO_ANALYSIS': bin_dict['checksec'],
            'DYLIB_ANALYSIS': bin_dict['dylib_analysis'],
            'FRAMEWORK_ANALYSIS': bin_dict['framework_analysis'],
            'IOS_API': code_dict['api'],
            'CODE_ANALYSIS': code_dict['code_anal'],
            'FILE_ANALYSIS': all_files['special_files'],
            'LIBRARIES': bin_dict['libraries'],
            'FILES': all_files['files_short'],
            'URLS': code_dict['urlnfile'],
            'DOMAINS': code_dict['domains'],
            'EMAILS': code_dict['emailnfile'],
            'STRINGS': bin_dict['strings'],
            'FIREBASE_URLS': code_dict['firebase'],
            'APPSTORE_DETAILS': app_dict['appstore'],
            'SECRETS': app_dict['secrets'],
            'TRACKERS': code_dict['trackers'],
            'SBOM': code_dict.get('sbom', {}),
            'JS_ANALYSIS': code_dict.get('js_analysis', {}),
        }
        if update_type == 'save':
            db_entry = StaticAnalyzerIOS.objects.filter(
                MD5=app_dict['md5_hash'])
            if not db_entry.exists():
                StaticAnalyzerIOS.objects.create(**values)
        else:
            StaticAnalyzerIOS.objects.update_or_create(
                MD5=app_dict['md5_hash'], defaults=values)
    except Exception as exp:
        msg = 'Failed to Save/Update Database'
        logger.exception(msg)
        append_scan_status(app_dict['md5_hash'], msg, repr(exp))
    try:
        values = {
            'APP_NAME': info_dict['bin_name'],
            'PACKAGE_NAME': info_dict['id'],
            'VERSION_NAME': info_dict['bundle_version_name'],
        }
        RecentScansDB.objects.filter(
            MD5=app_dict['md5_hash']).update(**values)
    except Exception as exp:
        msg = 'Updating RecentScansDB table failed'
        logger.exception(msg)
        append_scan_status(app_dict['md5_hash'], msg, repr(exp))


def save_get_ctx(app_dict, code_dict, bin_dict, rescan):
    # Saving to DB
    logger.info('Connecting to DB')
    if rescan:
        msg = 'Updating Database...'
        logger.info(msg)
        append_scan_status(app_dict['md5_hash'], msg)
        action = 'update'
    else:
        msg = 'Saving to Database'
        logger.info(msg)
        append_scan_status(app_dict['md5_hash'], msg)
        action = 'save'
    save_or_update(
        action,
        app_dict,
        code_dict,
        bin_dict)
    if rescan:
        update_scan_timestamp(app_dict['md5_hash'])
    return get_context_from_analysis(
        app_dict,
        code_dict,
        bin_dict)
