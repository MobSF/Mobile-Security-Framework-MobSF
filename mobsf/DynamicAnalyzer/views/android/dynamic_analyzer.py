# -*- coding: utf_8 -*-
"""Android Dynamic Analysis."""
import logging
import re
import subprocess
from pathlib import Path
from urllib.parse import quote


from django.http import (
    HttpResponse,
    JsonResponse,
    StreamingHttpResponse,
)
from django.conf import settings
from django.shortcuts import redirect, render
from django.db.models import ObjectDoesNotExist
from django.views.decorators.http import require_http_methods

from mobsf.DynamicAnalyzer.forms import (
    AndroidDeviceSelectionForm,
    AndroidDeviceTargetForm,
    AndroidDynamicAnalysisForm,
    AndroidPullScanForm,
)
from mobsf.DynamicAnalyzer.tools.apk_patcher import GadgetPatcher
from mobsf.DynamicAnalyzer.views.android.device_icon import (
    device_package_icon,
)
from mobsf.DynamicAnalyzer.views.android.environment import (
    ANDROID_API_SUPPORTED,
    Environment,
    android_device_is_uninstallable,
    android_package_is_uninstallable,
)
from mobsf.DynamicAnalyzer.views.android.frida_core import Frida
from mobsf.DynamicAnalyzer.views.android.operations import (
    get_package_name,
    save_device_packages,
    supersede_android_analyses,
)
from mobsf.DynamicAnalyzer.views.android.progress import (
    progress_response,
)
from mobsf.DynamicAnalyzer.tools.webproxy import (
    get_flow_file,
    get_flow_meta,
    get_sorted_flows,
    list_flow_projects,
    load_flows,
    replay_flows,
)
from mobsf.MobSF.security import is_path_traversal
from mobsf.MobSF.utils import (
    clear_analysis_state,
    docker_translate_localhost,
    get_adb,
    get_android_devices,
    get_android_dm_exception_msg,
    get_config_loc,
    get_device,
    get_proxy_ip,
    is_md5,
    print_n_send_error_response,
    python_dict,
    python_list,
    set_gadget_analysis,
    strict_package_check,
    write_analysis_state,
)
from mobsf.MobSF.forms import FormUtil
from mobsf.MobSF.views.scanning import add_to_recent_scan
from mobsf.StaticAnalyzer.models import StaticAnalyzerAndroid
from mobsf.MobSF.views.authentication import (
    login_required,
)
from mobsf.MobSF.views.authorization import (
    Permissions,
    permission_required,
)

logger = logging.getLogger(__name__)
_SAFE_PKG_CHARS = {
    ch: ch
    for ch in (
        'abcdefghijklmnopqrstuvwxyz'
        'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        '0123456789_.-'
    )
}


def _get_form_device(request, form):
    """Resolve only the connected device validated by the form."""
    requested = form.cleaned_data['identifier']
    identifier = get_device(request)
    if identifier in (
            requested,
            docker_translate_localhost(requested)):
        return identifier
    return None


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET', 'POST'])
def android_dynamic_analysis(request, api=False):
    """Android Dynamic Analysis Entry point."""
    try:
        scan_apps = []
        device_packages = {}
        and_ver = None
        and_sdk = None
        runtime = None
        devices = get_android_devices()
        online_devices = [
            device for device in devices
            if device['state'] == 'device'
        ]
        device_form = AndroidDeviceSelectionForm(
            devices,
            request.POST if request.method == 'POST' else None,
        )
        if request.method == 'POST' and device_form.is_valid():
            request.session['android_device_identifier'] = (
                device_form.cleaned_data['identifier'])
            return redirect('dynamic_android')
        apks = StaticAnalyzerAndroid.objects.filter(
            APP_TYPE='apk').only(
                'MD5', 'ICON_PATH', 'APP_NAME', 'VERSION_NAME',
                'FILE_NAME', 'PACKAGE_NAME')

        for apk in reversed(apks):

            logcat = Path(settings.UPLD_DIR) / apk.MD5 / 'logcat.txt'
            temp_dict = {
                'ICON_PATH': apk.ICON_PATH,
                'MD5': apk.MD5,
                'APP_NAME': apk.APP_NAME,
                'VERSION_NAME': apk.VERSION_NAME,
                'FILE_NAME': apk.FILE_NAME,
                'PACKAGE_NAME': apk.PACKAGE_NAME,
                'DYNAMIC_REPORT_EXISTS': logcat.exists(),
            }
            scan_apps.append(temp_dict)
        try:
            identifier = get_device(request)
        except Exception:
            return print_n_send_error_response(
                request, get_android_dm_exception_msg(), api)
        try:
            if identifier:
                logger.info('Using Android device %s', identifier)
                env = Environment(identifier)
                env.connect()
                if api:
                    device_packages = env.get_device_packages()
                    if device_packages:
                        save_device_packages(
                            identifier, device_packages)
                and_ver = env.get_android_version()
                and_sdk = env.get_android_sdk()
                runtime = env.get_environment()
        except Exception:
            pass
        context = {'apps': scan_apps,
                   'identifier': identifier,
                   'android_version': and_ver,
                   'android_sdk': and_sdk,
                   'runtime': runtime,
                   'devices': devices,
                   'online_devices': online_devices,
                   'android_supported': ANDROID_API_SUPPORTED,
                   'proxy_ip': get_proxy_ip(identifier),
                   'proxy_port': settings.PROXY_PORT,
                   'settings_loc': get_config_loc(),
                   'device_packages': device_packages,
                   'title': 'MobSF Dynamic Analysis',
                   'version': settings.MOBSF_VER}
        if api:
            return context
        context['device_form'] = device_form
        template = 'dynamic_analysis/android/dynamic_analysis.html'
        return render(request, template, context)
    except Exception as exp:
        logger.exception('Dynamic Analysis')
        return print_n_send_error_response(request, exp, api)


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET'])
def android_device_details(request):
    """Return display details for one connected Android device."""
    try:
        identifier = get_device(request)
        if not identifier:
            return JsonResponse({
                'status': 'failed',
                'message': 'No Android device selected',
            }, status=400)
        env = Environment(identifier)
        if not env.connect():
            return JsonResponse({
                'status': 'failed',
                'message': 'Selected Android device is unavailable',
            }, status=503)
        runtime = env.get_environment()
        profile = env.get_device_profile(
            probe_root=runtime == 'physical')
        root_available = (
            profile.has_root
            if runtime == 'physical'
            else env.supports_root_adbd()
        )
        properties = env.get_android_properties()

        def product_property(name):
            value = properties.get(name, '')
            if not isinstance(value, str):
                return ''
            return ' '.join(value.split())[:80]

        manufacturer = product_property('ro.product.manufacturer')
        brand = product_property('ro.product.brand')
        model = (
            product_property('ro.product.marketname')
            or product_property('ro.product.model')
        )
        maker = manufacturer or brand
        if (maker and model
                and model.casefold().startswith(maker.casefold())):
            device_name = model
        else:
            device_name = ' '.join(
                value for value in (maker, model) if value)
        return JsonResponse({
            'status': 'ok',
            'identifier': identifier,
            'device_name': device_name,
            'manufacturer': manufacturer,
            'brand': brand,
            'android_version': f'{profile.android_version:g}',
            'android_sdk': profile.sdk,
            'android_abi': profile.abi,
            'root_status': (
                'Rooted' if root_available else 'Non-Root'),
            'runtime': runtime.title(),
        })
    except Exception:
        logger.exception('Loading Android device details')
        return JsonResponse({
            'status': 'failed',
            'message': 'Failed to load Android device details',
        }, status=500)


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET'])
def android_device_apps(request):
    """Load installed device apps without blocking the main page."""
    try:
        target_form = AndroidDeviceTargetForm(request.GET)
        if not target_form.is_valid():
            return JsonResponse({
                'status': 'failed',
                'message': 'Invalid Android device',
            }, status=400)
        identifier = _get_form_device(request, target_form)
        if not identifier:
            return JsonResponse({
                'status': 'failed',
                'message': 'No Android device selected',
            }, status=400)
        refresh = request.GET.get('refresh', '0')
        if refresh not in ('0', '1'):
            return JsonResponse({
                'status': 'failed',
                'message': 'Invalid refresh option',
            }, status=400)
        env = Environment(identifier)
        if not env.connect():
            return JsonResponse({
                'status': 'failed',
                'message': 'Selected Android device is unavailable',
            }, status=503)
        logger.info('Loading applications installed on the selected device')
        device_packages = env.get_device_packages(refresh=refresh == '1')
        save_device_packages(identifier, device_packages)
        return JsonResponse({
            'status': 'ok',
            'identifier': identifier,
            'packages': device_packages,
        })
    except Exception:
        logger.exception('Loading Android device apps')
        return JsonResponse({
            'status': 'failed',
            'message': 'Failed to load installed applications',
        }, status=500)


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET'])
def android_device_app_icon(request):
    """Return the launcher icon for one installed package."""
    form = AndroidPullScanForm(request.GET)
    if not form.is_valid():
        return HttpResponse(status=204)
    package = form.cleaned_data['package']
    try:
        identifier = _get_form_device(request, form)
        if not identifier:
            return HttpResponse(status=204)
        env = Environment(identifier)
        if not env.connect():
            return HttpResponse(status=204)
        result = device_package_icon(env, package)
    except Exception:
        logger.exception('Loading an Android launcher icon')
        return HttpResponse(status=204)
    if not result:
        return HttpResponse(status=204)
    data, content_type, label = result
    if data and content_type:
        response = HttpResponse(data, content_type=content_type)
    else:
        response = HttpResponse(status=204)
    if label:
        response['X-App-Label'] = quote(label, safe='')
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, max-age=86400'
    return response


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['POST'])
def android_package_status(request):
    """Check whether Gadget installation needs user confirmation."""
    analysis_form = AndroidDynamicAnalysisForm(request.POST)
    checksum = request.POST.get('hash')
    if not analysis_form.is_valid() or not is_md5(checksum):
        return JsonResponse({
            'status': 'failed',
            'message': 'Invalid parameters',
        }, status=400)
    identifier = get_device(request)
    package = get_package_name(checksum, identifier)
    if not package or not identifier:
        return JsonResponse({
            'status': 'failed',
            'message': 'App or Android device is unavailable',
        }, status=400)
    try:
        env = Environment(identifier)
        if not env.connect():
            raise RuntimeError('Selected Android device is unavailable')
        mode = (
            analysis_form.cleaned_data.get('device_mode')
            or 'auto'
        )
        runtime = env.get_environment()
        selected_mode = mode
        if runtime != 'physical':
            if mode == 'auto':
                if int(env.get_android_sdk()) > ANDROID_API_SUPPORTED:
                    selected_mode = 'gadget'
                else:
                    selected_mode = (
                        'legacy'
                        if env.supports_root_adbd() else 'gadget')
            elif mode == 'rooted':
                selected_mode = 'legacy'
        elif mode == 'auto':
            profile = env.get_device_profile(probe_root=True)
            selected_mode = 'rooted' if profile.has_root else 'gadget'
        if (mode == 'auto'
                and selected_mode != 'gadget'
                and env.get_android_version() >= 5
                and env.is_mobsfyied(env.get_android_version())
                and not env.run_frida_server()):
            selected_mode = 'gadget'
        installed = env.has_package(package)
        gadget_state = 'none'
        gadget_fallback_possible = (
            selected_mode == 'gadget'
            or (mode == 'auto' and env.get_android_version() >= 5)
        )
        if gadget_fallback_possible:
            apk_path = (
                Path(settings.UPLD_DIR) / checksum / f'{checksum}.apk')
            gadget_state, _ = GadgetPatcher.inspect(apk_path)
        return JsonResponse({
            'status': 'ok',
            'installed': installed,
            'selected_mode': selected_mode,
            'gadget_fallback_possible': gadget_fallback_possible,
            'gadget_state': gadget_state,
            'confirmation_required': (
                installed and gadget_fallback_possible
            ),
            'gadget_replacement_required': (
                gadget_state == 'third_party'
            ),
        })
    except Exception:
        logger.exception('Checking Android package status')
        return JsonResponse({
            'status': 'failed',
            'message': 'Failed to check the installed application',
        }, status=500)


def _dynamic_analyzer_page(request, checksum):
    """Run setup and return the rendered analyzer page."""
    response = dynamic_analyzer(
        request, checksum, api=False, stream=True)
    status = getattr(response, 'status_code', None)
    target = getattr(response, 'url', None)
    if target and status in {301, 302, 303, 307, 308}:
        return {'redirect': target}
    content = getattr(response, 'content', b'') or b''
    if isinstance(content, bytes):
        content = content.decode('utf-8', 'replace')
    return {'html': content}


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['POST'])
def dynamic_analyzer(request, checksum, api=False, stream=False):
    """Android Dynamic Analyzer Environment."""
    if (not api and not stream
            and request.headers.get('X-MobSF-Progress') == '1'):
        return progress_response(
            lambda: _dynamic_analyzer_page(request, checksum))
    try:
        logger.info('Preparing Android dynamic analysis')
        identifier = None
        activities = None
        deeplinks = None
        exported_activities = None
        static_android_db = None
        env = None
        physical = False
        proxy_configured = False
        analysis_state = False
        analysis_form = AndroidDynamicAnalysisForm(request.POST)
        if not analysis_form.is_valid():
            return print_n_send_error_response(
                request,
                FormUtil.errors_message(analysis_form),
                api,
            )
        options = analysis_form.cleaned_data
        device_mode = options.get('device_mode') or 'auto'
        reinstall = options.get('re_install') or '1'
        install = options.get('install') or '1'
        uninstall_existing = options.get('uninstall_existing') or '0'
        replace_existing_gadget = (
            options.get('replace_existing_gadget') or '0')
        if not is_md5(checksum):
            # We need this check since checksum is not validated
            # in REST API
            return print_n_send_error_response(
                request,
                'Invalid Hash',
                api)
        try:
            identifier = get_device(request)
        except Exception:
            identifier = None
        if not identifier:
            if api:
                return print_n_send_error_response(
                    request, get_android_dm_exception_msg(), api)
            return redirect('dynamic_android')
        package = get_package_name(checksum, identifier)
        if not package:
            return print_n_send_error_response(
                request,
                'Cannot get package name from checksum',
                api)
        logger.info('Creating Dynamic Analysis Environment for %s', package)
        logger.info('Using Android device %s', identifier)

        # Get activities from the static analyzer results
        try:
            static_android_db = StaticAnalyzerAndroid.objects.get(
                MD5=checksum)
            exported_activities = python_list(
                static_android_db.EXPORTED_ACTIVITIES)
            activities = python_list(
                static_android_db.ACTIVITIES)
            deeplinks = python_dict(
                static_android_db.BROWSABLE_ACTIVITIES)
        except ObjectDoesNotExist:
            logger.warning(
                'Failed to get Activities/Deeplinks. '
                'Static Analysis not completed for the app.')
        env = Environment(identifier)
        if not env.connect():
            msg = f'Cannot connect to {identifier}'
            return print_n_send_error_response(request, msg, api)
        runtime = env.get_environment()
        physical = runtime == 'physical'
        profile = env.get_device_profile(
            probe_root=physical and device_mode != 'gadget')
        version = profile.android_version
        selected_mode = device_mode
        runtime_prepared = False
        if selected_mode == 'gadget' and version < 5:
            return print_n_send_error_response(
                request,
                'Frida Gadget mode requires Android 5 or later',
                api,
            )
        if physical:
            if device_mode == 'auto':
                selected_mode = (
                    'rooted' if profile.has_root else 'gadget')
            if selected_mode == 'rooted' and not profile.has_root:
                return print_n_send_error_response(
                    request,
                    f'Android root is {profile.root_status}. For a stock '
                    'device, select Pull & Static Analysis for the installed '
                    'app, wait for the scan to complete, then start it from '
                    'Apps Available using Frida Gadget.',
                    api,
                )
        elif selected_mode != 'gadget':
            selected_mode = 'legacy'
            if (device_mode == 'auto'
                    and profile.sdk > ANDROID_API_SUPPORTED):
                logger.info(
                    'Android API %s exceeds the legacy VM limit; '
                    'using Frida Gadget',
                    profile.sdk,
                )
                selected_mode = 'gadget'
            else:
                runtime_prepared = env.connect_n_mount()
            if (not runtime_prepared
                    and selected_mode != 'gadget'
                    and device_mode == 'auto'
                    and version >= 5):
                logger.warning(
                    'Rooted VM preparation is unavailable; '
                    'falling back to Frida Gadget')
                selected_mode = 'gadget'
            elif (not runtime_prepared
                  and selected_mode != 'gadget'):
                msg = f'Cannot prepare {identifier} for dynamic analysis'
                return print_n_send_error_response(request, msg, api)
        logger.info(
            'Selected Android dynamic analysis mode: %s',
            selected_mode,
        )
        if (selected_mode != 'gadget'
                and not runtime_prepared
                and not env.connect_n_mount()):
            if device_mode == 'auto' and version >= 5:
                logger.warning(
                    'Android runtime preparation is unavailable; '
                    'falling back to Frida Gadget')
                selected_mode = 'gadget'
            else:
                msg = f'Cannot prepare {identifier} for dynamic analysis'
                return print_n_send_error_response(request, msg, api)
        logger.info('Android Version identified as %s', version)
        xposed_first_run = False
        if selected_mode != 'gadget' and not env.is_mobsfyied(version):
            msg = ('This Android instance is not MobSFyed/Outdated.\n'
                   'MobSFying the android runtime environment')
            logger.warning(msg)
            if not env.mobsfy_init():
                if device_mode == 'auto' and version >= 5:
                    logger.warning(
                        'MobSFy preparation failed; '
                        'falling back to Frida Gadget')
                    selected_mode = 'gadget'
                else:
                    return print_n_send_error_response(
                        request,
                        'Failed to MobSFy the instance',
                        api)
            if version < 5:
                # Start Clipboard monitor
                env.start_clipmon()
                xposed_first_run = True
        if xposed_first_run:
            msg = ('Have you MobSFyed the instance before'
                   ' attempting Dynamic Analysis?'
                   ' Install Framework for Xposed.'
                   ' Restart the device and enable'
                   ' all Xposed modules. And finally'
                   ' restart the device once again.')
            return print_n_send_error_response(request, msg, api)
        if (selected_mode != 'gadget'
                and version >= 5
                and not env.run_frida_server()):
            if device_mode == 'auto':
                logger.warning(
                    'Frida Server is unavailable; '
                    'falling back to Frida Gadget')
                selected_mode = 'gadget'
            else:
                return print_n_send_error_response(
                    request,
                    'Frida Server cannot run on this Android runtime. '
                    'Select Frida Gadget mode.',
                    api,
                )
        app_dir = Path(settings.UPLD_DIR) / checksum
        analysis_state = True
        # A new analysis supersedes any previous one
        supersede_android_analyses()
        env.adb_command(['am', 'force-stop', package], True, True)
        Frida.close_active(checksum, identifier, package)
        env.remove_frida_forward()
        env.dz_cleanup(checksum)
        apk_path = app_dir / f'{checksum}.apk'
        install_apks = None
        root_ca_embedded = True
        if selected_mode == 'gadget':
            if install != '1':
                return print_n_send_error_response(
                    request,
                    'Frida Gadget mode must install the patched APK',
                    api,
                )
            try:
                split_apks = GadgetPatcher.find_split_apks(
                    app_dir,
                    apk_path,
                )
            except ValueError as exp:
                return print_n_send_error_response(request, str(exp), api)
            scan_suffix = (
                Path(static_android_db.FILE_NAME).suffix.lower()
                if static_android_db else '.apk'
            )
            if scan_suffix in ('.apks', '.xapk') and not split_apks:
                return print_n_send_error_response(
                    request,
                    'Split APK metadata is unavailable; pull and scan '
                    'the installed app again',
                    api,
                )
            package_installed = env.has_package(package)
            if package_installed and uninstall_existing != '1':
                return print_n_send_error_response(
                    request,
                    'Confirmation is required before uninstalling the '
                    'existing app and installing a re-signed Gadget APK.',
                    api,
                )
            gadget_state, _ = GadgetPatcher.inspect(apk_path)
            if (gadget_state == 'third_party'
                    and replace_existing_gadget != '1'):
                return print_n_send_error_response(
                    request,
                    'Confirmation is required before replacing an '
                    'unknown Frida Gadget injection.',
                    api,
                )
            selected_abi = GadgetPatcher.select_abi(
                apk_path,
                profile.abis,
                split_apks,
            )
            split_apks = GadgetPatcher.compatible_splits(
                split_apks,
                selected_abi,
            )
            logger.info(
                'Selected Frida Gadget ABI: %s',
                selected_abi,
            )
            patcher = GadgetPatcher(
                app_dir,
                apk_path,
                selected_abi,
                replace_existing_gadget=replace_existing_gadget == '1',
                split_apks=split_apks,
            )
            apk_path = patcher.patch()
            install_apks = patcher.install_apks
            root_ca_embedded = patcher.root_ca_embedded
            if package_installed and not env.uninstall_package(package):
                return print_n_send_error_response(
                    request,
                    'Failed to uninstall the existing application',
                    api,
                )
        else:
            set_gadget_analysis(checksum)
        env.clear_proxy()
        # Configure Web Proxy
        env.configure_proxy(
            package,
            request,
            install_ca=selected_mode != 'gadget',
        )
        # Supported in Android 5+
        if (version >= 5
                and not env.has_adb_reverse_tcp()
                and not env.enable_adb_reverse_tcp(version)):
            raise RuntimeError('Failed to configure Android proxy forwarding')
        write_analysis_state(checksum, {'identifier': identifier})
        # Apply Global Proxy to device
        env.set_global_proxy(version)
        proxy_configured = True
        if (version >= 4.4
                and env.get_global_proxy() != env.get_mobsf_proxy(version)):
            raise RuntimeError('Failed to configure the Android proxy')
        if install == '1':
            if install_apks and len(install_apks) > 1:
                status, output = env.install_apks(
                    install_apks,
                    package,
                    '0',
                    modify_verifier=False,
                )
            else:
                status, output = env.install_apk(
                    apk_path.as_posix(),
                    package,
                    (
                        '0'
                        if physical or selected_mode == 'gadget'
                        else reinstall
                    ),
                    modify_verifier=selected_mode != 'gadget',
                )
            if not status:
                env.clear_proxy()
                clear_analysis_state(checksum)
                msg = 'This APK cannot be installed on the Android device.'
                if selected_mode != 'gadget':
                    msg = f'{msg}\n{output}'
                return print_n_send_error_response(
                    request,
                    msg,
                    api)
        if selected_mode == 'gadget':
            set_gadget_analysis(checksum, identifier)
        logger.info('Testing Environment is Ready!')
        device_model = env.get_android_properties().get(
            'ro.product.model', '')
        context = {'package': package,
                   'hash': checksum,
                   'android_version': version,
                   'device_mode': selected_mode,
                   'root_ca_embedded': root_ca_embedded,
                   'device_identifier': identifier,
                   'device_model': device_model,
                   'tls_tests_available': (
                       not physical and selected_mode != 'gadget'),
                   'extended_adb_commands': getattr(
                       settings, 'EXTENDED_ADB_COMMANDS', False),
                   'version': settings.MOBSF_VER,
                   'activities': activities,
                   'exported_activities': exported_activities,
                   'deeplinks': deeplinks,
                   'title': 'Dynamic Analyzer'}
        template = 'dynamic_analysis/android/dynamic_analyzer.html'
        if api:
            return context
        return render(request, template, context)
    except Exception:
        if env and proxy_configured:
            env.clear_proxy()
        if analysis_state:
            clear_analysis_state(checksum)
        logger.exception('Dynamic Analyzer')
        return print_n_send_error_response(
            request,
            'Dynamic Analysis Failed.',
            api)


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET', 'POST'])
def httptools_start(request):
    """Render or stream captured HTTP(S) traffic in MobSF."""
    logger.info('Opening Web Traffic Viewer')
    try:
        project = (
            request.POST.get('project')
            or request.GET.get('project')
            or ''
        ).strip()
        if (project
                and (not strict_package_check(project)
                     or is_path_traversal(project))):
            return print_n_send_error_response(
                request, 'Invalid project name')
        if request.method == 'POST' and request.POST.get('action') == 'repeat':
            proxy_url = request.POST.get('proxy', '')
            ok, message = replay_flows(project, proxy_url)
            return JsonResponse(
                {'status': 'ok' if ok else 'failed', 'message': message},
                status=200 if ok else 400,
            )
        flow_id = request.GET.get('flow_id', '').strip()
        as_json = request.GET.get('json') == '1'
        flow_file = get_flow_file(project) if project else None
        flows = load_flows(flow_file) if flow_file else []
        if as_json:
            if flow_id:
                for flow in flows:
                    if flow.id == flow_id:
                        return JsonResponse(get_flow_meta(flow))
                return JsonResponse({'id': ''})
            return JsonResponse({
                'project': project,
                'sorted_flows': get_sorted_flows(flows),
            })
        projects = list_flow_projects()
        if not project and projects:
            project = projects[0]
        title = f'Web Traffic - {project}' if project else 'Web Traffic'
        context = {
            'title': title,
            'project': project,
            'projects': projects,
            'version': settings.MOBSF_VER,
        }
        return render(
            request,
            'dynamic_analysis/android/httptools.html',
            context,
        )
    except Exception:
        logger.exception('Opening Web Traffic Viewer')
        return print_n_send_error_response(
            request, 'Error opening Web Traffic Viewer')


def _get_package_uid(identifier, safe_pkg):
    """Resolve the numeric Android UID(s) if logcat --uid is supported."""
    try:
        env = Environment(identifier)
        out = env.adb_command(
            ['dumpsys', 'package', safe_pkg],
            shell=True,
            silent=True,
            timeout=5,
        )
        if not out:
            return None
        match = re.search(
            r'\buserId=(\d+)\b',
            out.decode('utf-8', 'ignore'),
        )
        if not match:
            return None
        app_id = int(match.group(1))
        user_ids = env.android_user_ids() or (0,)
        uids = ','.join(str(int(u) * 100000 + app_id) for u in user_ids)
        probe = env.adb_command(
            ['logcat', '-d', '-t', '1', f'--uid={uids}'],
            shell=True,
            silent=True,
            timeout=5,
        )
        if probe is not None:
            return uids
    except Exception:
        pass
    return None


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['GET', 'POST'])
def logcat(request, api=False):
    logger.info('Starting Logcat streaming')
    try:
        if request.method == 'GET':
            pkg = request.GET.get('package')
            if pkg and strict_package_check(pkg):
                identifier = get_device(request)
                if not identifier:
                    return print_n_send_error_response(
                        request,
                        'Selected Android device is unavailable',
                        api,
                    )
                template = 'dynamic_analysis/android/logcat.html'
                return render(request, template, {
                    'title': f'Logcat - {pkg}',
                    'version': settings.MOBSF_VER,
                    'package': pkg,
                    'identifier': identifier,
                })
            return print_n_send_error_response(
                request,
                'Invalid package name',
                api)
        if api:
            app_pkg = request.POST['package']
        else:
            app_pkg = request.POST.get('app_package')
        if app_pkg:
            if not strict_package_check(app_pkg):
                return print_n_send_error_response(
                    request,
                    'Invalid package name',
                    api)
            safe_pkg = ''.join(
                _SAFE_PKG_CHARS[ch]
                for ch in app_pkg
                if ch in _SAFE_PKG_CHARS
            )
            identifier = get_device(request)
            if not identifier:
                return print_n_send_error_response(
                    request,
                    'Selected Android device is unavailable',
                    api)
            scope = request.POST.get('scope', 'app')
            all_logs = (scope == 'all' and not api)
            uid = None if all_logs else _get_package_uid(identifier, safe_pkg)
            adb_args = [
                get_adb(),
                '-s',
                identifier,
                'logcat',
                '-v',
                'threadtime',
                '-T',
                '300',
            ]
            if not all_logs:
                filter_arg = f'--uid={uid}' if uid else f'{safe_pkg}:V'
                adb_args.append(filter_arg)
            adb_args.append('*:V')
            logcat_proc = subprocess.Popen(
                adb_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                errors='replace',
            )
            short_pkg = safe_pkg[-15:]

            def _stop_logcat():
                if logcat_proc.poll() is None:
                    logcat_proc.terminate()
                    try:
                        logcat_proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        logcat_proc.kill()
                        logcat_proc.wait()
                if logcat_proc.stdout and not logcat_proc.stdout.closed:
                    logcat_proc.stdout.close()

            def read_process():
                try:
                    yield ':ok\n\n'
                    for line in iter(logcat_proc.stdout.readline, ''):
                        if (all_logs or uid
                                or safe_pkg in line
                                or short_pkg in line):
                            yield f'data:{line.rstrip()}\n\n'
                except ValueError:
                    pass
                finally:
                    _stop_logcat()
            resp = StreamingHttpResponse(
                read_process(),
                content_type='text/event-stream',
            )
            resp._mobsf_cancel = _stop_logcat
            return resp
        return print_n_send_error_response(
            request,
            'Invalid parameters',
            api)
    except Exception:
        logger.exception('Logcat Streaming')
        err = 'Error in Logcat streaming'
        return print_n_send_error_response(request, err, api)


def _uninstall_error(message, status):
    """JSON error for the device uninstall action."""
    return JsonResponse({
        'status': 'failed',
        'message': message,
    }, status=status)


def _validated_uninstall_target(request):
    """Return the selected device and package, or an error response."""
    form = AndroidPullScanForm(request.POST)
    if not form.is_valid():
        return None, _uninstall_error(
            'Invalid package name or Android device', 400)
    package = form.cleaned_data['package']
    try:
        identifier = _get_form_device(request, form)
    except Exception:
        return None, _uninstall_error(
            'Cannot connect to Android Runtime', 400)
    if not identifier:
        return None, _uninstall_error('No Android device selected', 400)
    if not android_package_is_uninstallable(package):
        return None, _uninstall_error('Invalid package name', 400)
    if not android_device_is_uninstallable(identifier):
        return None, _uninstall_error('Invalid Android device', 400)
    return (package, identifier), None


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['POST'])
def android_uninstall_app(request):
    """Uninstall one installed app from the selected Android device."""
    target, error = _validated_uninstall_target(request)
    if error:
        return error
    package, identifier = target
    try:
        env = Environment(identifier)
        if not env.connect():
            return _uninstall_error(
                'Selected Android device is unavailable', 503)
        removed = env.uninstall_package(package)
    except Exception:
        logger.exception('Uninstalling an Android application')
        return _uninstall_error(
            'Failed to uninstall the application', 500)
    if not removed:
        return _uninstall_error(
            'Failed to uninstall the application', 500)
    return JsonResponse({
        'status': 'ok',
        'message': 'Application uninstalled',
    })


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['POST'])
def pull_and_scan(request):
    """Hash, pull, and scan one installed app."""
    try:
        form = AndroidPullScanForm(request.POST)
        if not form.is_valid():
            return print_n_send_error_response(
                request,
                'Invalid package name or Android device')
        package = form.cleaned_data['package']
        try:
            identifier = _get_form_device(request, form)
        except Exception:
            return print_n_send_error_response(
                request,
                'Cannot connect to Android Runtime')
        if not identifier:
            return print_n_send_error_response(
                request,
                'No Android device selected')
        env = Environment(identifier)
        if not env.connect():
            return print_n_send_error_response(
                request,
                'Selected Android device is unavailable')
        apk_paths = env.get_apk_paths(package)
        if not apk_paths:
            return print_n_send_error_response(
                request,
                'Cannot find the installed APK')
        checksum = env.md5_device_file(Environment.base_apk(apk_paths))
        if not isinstance(checksum, str) or not is_md5(checksum):
            return print_n_send_error_response(
                request,
                'Cannot hash the installed APK')
        scan_type = env.get_apk(checksum, package)
        if not scan_type:
            return print_n_send_error_response(
                request,
                'Failed to download APK file')
        file_name = f'{package}.apk'
        if scan_type == 'apks':
            file_name = f'{file_name}s'
        add_to_recent_scan({
            'analyzer': 'static_analyzer',
            'status': 'success',
            'hash': checksum,
            'scan_type': scan_type,
            'file_name': file_name,
        })
        return redirect('static_analyzer', checksum)
    except Exception:
        logger.exception('Pull and scan')
        return print_n_send_error_response(
            request, 'Pull and scan failed')


@login_required
@permission_required(Permissions.SCAN)
@require_http_methods(['POST'])
def trigger_static_analysis(request, checksum):
    """On device APK Static Analysis."""
    try:
        identifier = None
        if not is_md5(checksum):
            return print_n_send_error_response(
                request,
                'Invalid MD5')
        try:
            identifier = get_device(request)
        except Exception:
            err = 'Cannot connect to Android Runtime'
            return print_n_send_error_response(request, err)
        package = get_package_name(checksum, identifier)
        if not package:
            return print_n_send_error_response(
                request,
                'Cannot get package name from checksum')
        env = Environment(identifier)
        scan_type = env.get_apk(checksum, package)
        if not scan_type:
            err = 'Failed to download APK file'
            return print_n_send_error_response(request, err)
        file_name = f'{package}.apk'
        if scan_type == 'apks':
            file_name = f'{file_name}s'
        data = {
            'analyzer': 'static_analyzer',
            'status': 'success',
            'hash': checksum,
            'scan_type': scan_type,
            'file_name': file_name,
        }
        add_to_recent_scan(data)
        return redirect('static_analyzer', checksum)
    except Exception:
        msg = 'On device APK Static Analysis'
        logger.exception(msg)
        return print_n_send_error_response(request, msg)
