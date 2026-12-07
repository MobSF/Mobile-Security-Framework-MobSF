# Security Policy

Keeping MobSF updated to the latest version is essential for ensuring security and stability.

## Reporting a Vulnerability

Please report all security issues [here](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/new). We believe in coordinated and responsible disclosure.

## Past Security Issues

| Vulnerability | Affected Versions |
| ------- | ------------------ |
| [REST API authentication bypass via SCRIPT_NAME HTTP header in default Gunicorn setup](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-f68m-hf2x-98m8) | `<=4.6.9` |
| [REST API authentication bypass when MobSF is served under a WSGI URL prefix (SCRIPT_NAME)](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-6mhq-7cc6-h63j) | `<=4.6.9` |
| [Per-file size limit bypass and unbounded decompression in unzip() via duplicate ZIP entry names](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-v8gx-hcw5-8gf6) | `<=4.6.9` |
| [apktool decompile path has no archive size cap — zip-bomb bypass of the CVE-2026-68924 fix](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-4xvm-frr6-5g2v) | `<=4.6.9` |
| [Stored XSS from manifest activity names / deeplink schemes in the Android dynamic analyzer](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-2pfr-pfcp-pv44) | `<=4.6.5` |
| [Stored XSS from the analyzed iOS app in the iOS API Monitor (marker injection)](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-6p6x-gx77-3gv3) | `<=4.6.5` |
| [Stored XSS from the analyzed Android app in the Live API Monitor](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-q882-9g6p-v5f2) | `<=4.6.5` |
| [Pre-extraction symlink mode stripping bypass in OS unzip fallback](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-j7g2-gm7j-mfvm) | `<=4.6.4` |
| [Arbitrary file read via symlink entries in the OS unzip fallback](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-mc92-j6mp-x9cp) | `<4.6.1` |
| [Cross-Site Request Forgery via GET-based dynamic analysis actions](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-hh7q-v28p-p55m) | `<=4.5.3` |
| [SSRF via attacker-controlled Host header in HTTPTools shutdown](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-3fr8-jfgg-fm3x) | `<=4.5.3` |
| [Path traversal in iOS IPA icon extraction via unvalidated CFBundleExecutable](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-m83p-3cgp-6p8c) | `<=4.5.3` |
| [Denial of service via APK decompression bomb in the bundled apkinspector ZIP reader](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-cvhc-xjjc-c4p3) | `<=4.5.3` |
| [Windows-only path traversal via root-relative paths bypasses is_path_traversal()](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-c8g7-42qj-frj3) | `<=4.5.3` |
| [SSRF port restriction bypass in assetlinks_check](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-95px-34x5-p37h) | `<=4.5.0` |
| [Zip Bomb Denial of Service via Per-File Size Limit Bypass in ZIP/APK](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-x768-8642-mmq9) | `<=4.5.0` |
| [Regression: CSRF checks not enforced after Django migration](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-3p54-567p-2wpr) | `<=4.5.0` |
| [Arbitrary File Read via Path Traversal in ZIP Uploads](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-8j49-mmcx-4mp5) | `<=4.5.0` |
| [SQL Injection in SQLite Database Viewer utils](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-hqjr-43r5-9q58) | `<=4.4.5` |
| [Stored XSS via Manifest Analysis - Dialer Code Host Field](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-8hf7-h89p-3pqj) | `<=4.4.4` |
| [Arbitrary File Write (AR-Slip) via Absolute Path in .a Extraction](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-9gh8-9r95-3fc3) | `<=4.4.0` |
| [Path Traversal in GET /download/`<filename>` using absolute filenames in MobSF data directory)](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-ccc3-fvfx-mw3v) | `<=4.4.0` |
| [Zip bomb Denial of Service (DoS) via Resource Exhaustion (Disk Space)](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-c5vg-26p8-q8cr) | `<=4.3.2` |
| [Stored Cross Site Scripting (XSS) via malicious SVG app icon](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-mwfg-948f-2cc5) | `<=4.3.2` |
| [SSRF on assetlinks_check with DNS Rebinding](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-fcfq-m8p6-gw56) | `<=4.3.1` |
| [Partial Denial of Service due to strict regex check in iOS report view URL](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-jrm8-xgf3-fwqr) | `<=4.3.0` |
| [Local Privilege escalation due to leaked REST API key in web UI](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-79f6-p65j-3m2m) | `<=4.3.0` |
| [Stored Cross-Site Scripting in iOS dynamic_analysis view via `bundle` id](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-cxqq-w3x5-7ph3) | `<=4.3.0` |
| [Stored Cross-Site Scripting Vulnerability in Recent Scans "Diff or Compare"](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-5jc6-h9w7-jm3p) | `<=4.2.8` |
| [Zip Slip Vulnerability in .a extraction](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-4hh3-vj32-gr6j) | `<=4.0.6` |
| [Open Redirect in Login redirect](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-8m9j-2f32-2vx4) | `<=4.0.4` |
| [SSRF in firebase database check](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-wpff-wm84-x5cx) | `<=3.9.7` |
| [SSRF in AppLink check via abusing url redirect](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-m435-9v6r-v5f6) | `<=3.9.6` |
| [SSRF in AppLink check via crafted android:host](https://github.com/MobSF/Mobile-Security-Framework-MobSF/security/advisories/GHSA-wfgj-wrgh-h3r3) | `<=3.9.5`|
| [Arbitrary Local file read in APK icon resource](https://github.com/MobSF/Mobile-Security-Framework-MobSF/commit/a58f8a8c0aa49e1581d97e19e8e2255ca96cd838)  | `>=1.0.4, <=3.9.2` |
| [Remote Code Execution via arbitrary file overwrite vulnerability in apktool <2.9.2](https://github.com/MobSF/Mobile-Security-Framework-MobSF/commit/19c1b55c2c59596f2d43439926c9dc976cbeaec4),  [[CVE-2024-21633]](https://github.com/0x33c0unt/CVE-2024-21633) | `<=3.9.1` |
| [Arbitrary Local file read regression](https://github.com/MobSF/Mobile-Security-Framework-MobSF/issues/1197)  | `<3.0.0` |
| [Upload a malicious zip file can overwrite arbitrary files](https://github.com/MobSF/Mobile-Security-Framework-MobSF/issues/358)  | `>=0.9.3.2, <=0.9.4.1` |
| [Arbitrary Local file read](https://github.com/MobSF/Mobile-Security-Framework-MobSF/pull/166) | `<=0.9.2` |

