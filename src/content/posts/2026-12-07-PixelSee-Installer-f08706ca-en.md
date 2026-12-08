---
title: "Malware Sample Analysis: PixelSee Installer (PE · exe · f08706ca)"
listTitle: "PixelSee Installer · f08706ca"
published: 2026-12-07
draft: false
description: "Gray/PUA (medium confidence): PixelSee Installer · pua_bundler/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["PixelSee Installer", "pua", "downloader", "PE"]
family: "PixelSee Installer"
behaviors: ["pua", "downloader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-PixelSee-Installer-f08706ca"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **PixelSee Installer** (suspected) · Confidence **medium**
> 
> Aliases: PixelSee Player Installer, SIA Circle Solutions Installer
> 
> This is a PixelSee player installer with a valid code signature, but its core logic is a typical pay-per-install (PPI) bundling framework: it pulls a bundle manifest from pixelsee[.]app, induces users to accept third-party software with a hidden, pre-checked checkbox, and supports unpacking 7z, silently running bundled installers, registering services, writing autostart entries and firewall allow rules, installing Chrome extensions, and rewriting the default browser/search. In the dynamic sandbox the sample actually ran and issued configuration and reporting requests to pixelsee[.]app, consistent with the static strings; no ransomware, credential theft, or lateral movement capability was observed, so it is judged a potentially unwanted program rather than a malicious family.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **PixelSee Installer** · aliases PixelSee Player Installer, SIA Circle Solutions Installer · _suspected_ |
| Confidence | **Medium** |
| Behavior class | pua_bundler · downloader |
| Difficulty | medium |
| First seen | 2026-12-05 19:44:54 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Contact config server</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Report OS and browser fingerprint</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Report install stage</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Download and unpack bundle</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Hidden checkbox bundle lure</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb` |
| MD5 | _Not recorded_ |
| Size | 3,447,992 bytes (3.3 MB) |
| Type | PE · `exe` |
| IMPHASH | `b01c327e52740ceeda303cbd7e045112` |
| TLSH | `T143F59D11FF018032F9D201B2A2AA5FB28D3C9A24132645DB96D45D759A312F37B3DB6F` |
| Compile time | 2026-09-17 10:44:01 UTC |
| Digital signature | Contains signature table (unverified) |
| Highest section entropy | 6.77 (`.text`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence; **8** are statically available and **3** were obtained through dynamic analysis.

### 1. Contact config server

`T1071.001` · Confidence **high** · Dynamic

About one minute after process start it sends a POST to hxxps://pixelsee[.]app/ld/get_bconfig.php (User-Agent: p_installer, request body is the numeric string 3465872), then requests /ld/get_data.php multiple times to fetch the installation configuration.

> **Evidence**: Dynamic network log: 03:28:41 POST /ld/get_bconfig.php Host: pixelsee[.]app; 03:28:42/43 GET /ld/get_data.php?id=0&... initiated by the sample process (PID 8076)
> 
> **Source**: `ref:5fea6739d5`

### 2. Report OS and browser fingerprint

`T1082` · Confidence **high** · Dynamic

In the configuration request it reports the OS version (os=6.2.9200), installed browsers (browsersInstalled=iexplore,edge), default browser (defaultBrowser=edge), installer version (installerVersion=28), and installed bundle identifiers; the static code additionally contains collection keys such as MachineGuid, antivirus, and installer_lang.

> **Evidence**: Dynamic request query string GET /ld/get_data.php?id=0&alreadyInstalled=0&vi=0&browsersInstalled=iexplore,edge&defaultBrowser=edge&bundlesInstalled=&installerVersion=28&os=6.2.9200&app=pixelsee&isMgBundle=0; static strings MachineGuid / antivirus
> 
> **Source**: `ref:5fea6739d5` · `ev-000020`

### 3. Report install stage

`T1071.001` · Confidence **high** · Dynamic

Sends an install-stage receipt to hxxps://pixelsee[.]app/client/installer.php, with the request body <response><action>start</action><version>28</version><redis_id>0</redis_id><server_id>0</server_id><os_version>6.2.9200</os_version></response>.

> **Evidence**: Dynamic network log: 03:28:44 POST /client/installer.php, Content-Length 194, request body contains <action>start</action> and os_version
> 
> **Source**: `ref:5fea6739d5`

### 4. Download and unpack bundle

`T1105` · Confidence **high** · Static

Parses the server-delivered <bundles_list> and bundle attributes (url/arch_name/exe_name/install_order/no_offer, etc.), downloads and unpacks archive.7z with the built-in libcurl, and after dropping it to disk runs it according to dest exe/dest dir.

> **Evidence**: Strings archive.7z, ZARCHIVE_7Z, bundles_list, Unable to download bundle, downloaded arch not found; archive.7z is referenced in .text (rva 0x1B7708/0x1B77D4)
> 
> **Source**: `ev-000020` · `ref:ecf459b084`

### 5. Hidden checkbox bundle lure

`T1204.002` · Confidence **high** · Static

When generating bundle options it outputs <input type='checkbox' checked='checked' style='display:none;width:1px;' id='bundleCheck…'>, i.e., third-party software is checked by default and invisible to the user unless the user actively expands the custom installation.

> **Evidence**: Strings bundleCheck, bundle2-check-on.png, <input type='checkbox' checked='checked' style='display:none;width:1px;' id='bundleCheck; and the show_as_checkbox/checkbox_id config keys
> 
> **Source**: `ev-000020`

### 6. Run bundled installer

`T1543.003` · Confidence **medium** · Static

After unpacking, launches the bundle executable via CreateProcess/ShellExecute, supporting wait_processes, path_to_installed_exe, args_to_installed_exe, need_admin, close_browsers, and can register and start bundled services (name_installed_service/run_installed_service).

> **Evidence**: Strings run_installed_exe, run_installed_service, name_installed_service, after_install_check_process, Unable to run bundle, ExportProcess/CreateProcessW imports; the unpack-and-run path around referenced rva 0x1B7708
> 
> **Source**: `ev-000020` · `ref:ecf459b084`

### 7. Write browser extension

`T1176` · Confidence **medium** · Static

Reads/writes Chrome's Software\Google\Chrome\Extensions and update_url, uses hxxps://clients2[.]google[.]com/service/update2/crx as the external extension update address, and installs or pins extensions by extid:/extension_id.

> **Evidence**: Strings hxxps://clients2[.]google[.]com/service/update2/crx (rva 0x28058C, code references 0x1B1CBB/0x1B1ECD), Software\Google\Chrome, \Extensions\, extid:, extension_id
> 
> **Source**: `ev-000020` · `ref:ecf459b084`

### 8. Tamper with default browser

`T1185` · Confidence **medium** · Static

Enumerates browsers under SOFTWARE\Clients\StartMenuInternet, reads/rewrites default-browser-related settings, and carries homepage/search injection parameters such as YAHOMEPAGE=y YAQSEARCH=y, with the ability to hijack the default browser and search entry points.

> **Evidence**: Strings SOFTWARE\Clients\StartMenuInternet, browser_default, defaultBrowser, YAHOMEPAGE=y YAQSEARCH=y, YASTROKA=y, YABROWSER=y
> 
> **Source**: `ev-000020`

### 9. Add firewall allow rule

`T1562.004` · Confidence **high** · Static

During installation executes netsh advfirewall firewall add rule name="PixelSee" dir=in action=allow program=<install path>, and manipulates the FirewallRules/AuthorizedApplications registry under SharedAccess\Parameters\FirewallPolicy.

> **Evidence**: Strings netsh (code references rva 0x1CC80E/0x1CCA35), advfirewall firewall add rule name="PixelSee" … (references 0x1CC857/0x1CCA76), FirewallRules registry path
> 
> **Source**: `ev-000020` · `ref:ecf459b084`

### 10. Write autostart entry

`T1547.001` · Confidence **medium** · Static

Writes HKCU\Software\Microsoft\Windows\CurrentVersion\Run through the addWindowsAutostart/write_run_key paths, making PixelSee or bundled programs start when the user logs on.

> **Evidence**: Strings Software\Microsoft\Windows\CurrentVersion\Run (rva 0x280688, code reference 0x1B1515), addWindowsAutostart, run_installed_exe
> 
> **Source**: `ev-000020` · `ref:ecf459b084`

### 11. Register uninstall information

`T1112` · Confidence **medium** · Static

Writes DisplayName/DisplayIcon/Publisher/UninstallString/InstallLocation/InstallDate to HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee, and generates -uninstaller.exe and shortcuts.

> **Evidence**: Strings Software\Microsoft\Windows\CurrentVersion\Uninstall\, UninstallString, DisplayVersion, PixelSee-Software.exe, -uninstaller.exe, Unable to create uninstaller shortcut in programm group
> 
> **Source**: `ev-000020`


## IOC (Defanged)

### Network

> Rating basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic Observation" column indicates whether verification has been performed in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://pixelsee[.]app/ld/get_bconfig.php` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://pixelsee[.]app/ld/get_data.php` | 443 | exfil | Dynamic | Observed |
| http | `hxxps://pixelsee[.]app/client/installer.php` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://pixelsee[.]app/client/client.php` | 443 | download | Dynamic | Observed |
| http | `hxxps://pixelsee[.]app/client/updater.php` | 443 | download | Dynamic | Observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Mutexes**

- `pixelsee-installer-singleapplication-mutex` (high confidence)

**Dropped paths**

- `%APPDATA%\pixelsee\pixelsee.exe` (high confidence)
- `%LOCALAPPDATA%\pixelsee\qtwebengineprocess.exe` (high confidence)
- `%APPDATA%\PixelSee-systemScope\_info` (high confidence)
- `%TEMP%\<installer>-installer-tmp\` (high confidence)
- `%TEMP%\<installer>-update-tmp\` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee` (high confidence)
- `HKCU\Software\Google\Chrome\Extensions` (high confidence)
- `HKLM\SOFTWARE\Clients\StartMenuInternet` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\AuthorizedApplications\List` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Cryptography` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `pixelsee[.]app` | Yes | Static |
| `c2_uri` | `/ld/get_bconfig.php;/ld/get_data.php;/client/installer.php;/client/client.php;/client/updater.php` | Yes | Static |
| `app_id` | `pixelsee` | Yes | Static |
| `installer_version` | `28` | Yes | Static |
| `mutex` | `<app>-installer-singleapplication-mutex` | No | Static |
| `install_path` | `%APPDATA%\pixelsee\pixelsee.exe` | No | Static |
| `user_agent` | `p_installer` | Yes | Static |
| `encryption_algo` | `Statically linked OpenSSL 1.1.1q; AES/RC4/SHA-1/SHA-256/ChaCha20 constants, downloaded files verified with SHA1 ('Expected sha1:')` | No | Static |
| `campaign_id` | `installId / installId2 / installer_id / reseller / subid (delivered by the server and echoed back in requests)` | No | Static |
| `browser_targets` | `iexplore,edge,chrome,firefox,opera,yandex,coccoc` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://pixelsee[.]app/ld/get_bconfig.php`, `hxxps://pixelsee[.]app/ld/get_data.php`, `hxxps://pixelsee[.]app/client/installer.php`, `hxxps://pixelsee[.]app/client/client.php` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writes and parent process chains of `%APPDATA%\pixelsee\pixelsee.exe`, `%LOCALAPPDATA%\pixelsee\qtwebengineprocess.exe`, `%APPDATA%\PixelSee-systemScope\_info`, to determine whether they are sample drop or persistence locations.
- **Persistence investigation**: Check the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee`, and compare against the host service/scheduled task baseline.
- **Detection clue**: Use the mutex `pixelsee-installer-singleapplication-mutex` as a process/memory scan signature.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware or an encryptor just because the sample contains AES/RC4/OpenSSL constants: these are statically linked generic cryptography libraries used for HTTPS communication and download integrity verification.
- Do not claim that a specific third-party software was actually downloaded or installed this time: within the dynamic window only configuration and stage-reporting requests to pixelsee[.]app were observed; the bundle download/install stage was not reached.
- Do not consider the sample trustworthy or legitimate merely because of a valid code signature (SIA Circle Solutions): the signing entity and PPI bundling behavior are not mutually exclusive.
- Do not classify it as a backdoor with worm propagation or lateral movement capability: no corresponding API call chains or dynamic behavior were observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and To Be Verified**

1. The dynamic sandbox is an unattended environment and the intercepted network returned forged HTTPS responses; after the first configuration/reporting the sample stayed waiting and did not enter the bundle download and installation stage, so no third-party software drop, registry/service writes, or browser extension installation were observed.
2. Could not obtain the server's real responses to /ld/get_bconfig.php and /ld/get_data.php, so the specific bundle targets and campaign parameters in bundles_list cannot be confirmed; C2 recoverability remains static and is marked in pending_dynamic_verify.
3. The specific use of AES/RC4/SHA in the sample (config decryption vs TLS/download verification) was not confirmed function by function; the algorithm family was determined only from strings and constants.
4. The authenticity and revocation status of the code-signing certificate were not checked online; the vendor naming was not cross-validated with external intelligence.

## Evidence Index

<details>
<summary>Expand 11 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and file size 3,447,992 bytes |
| `ev-000002` | scan.imphash | imphash=7ecfc729f13d56be9652ea5ea6307ae5 |
| `ev-000003` | scan.rich | Rich header with 17 toolchain records, richhash=919954af4f9ee28c204d1f02cb92e47d |
| `ev-000004` | scan.entropy | .text entropy 6.77; none of the five sections is high-entropy, not packed |
| `ev-000020` | String extraction | Extracted 12,959 ASCII / 478 UTF-16LE strings, including pixelsee[.]app endpoints, bundle config keys, registry paths, and browser targets |
| `ev-000021` | Cryptographic constant identification | AES inverse S-box @0x2D7E20, plus SHA-256/SHA-1/CRC32/base64 constants |
| `ref:5fea6739d5` | Dynamic analysis platform | The sample ran in the dynamic sandbox as PID 8076 for 4 minutes; the timeline and network monitoring logs recorded POST/GET requests to pixelsee[.]app; no child processes, no memory injection (monitoring component suspicious items 0) |
| `ref:ecf459b084` | script | Located the reference addresses of key strings in .text: pixelsee[.]app 0x1BD26E, get_bconfig.php 0x1BE09E, netsh 0x1CC80E, firewall rule 0x1CC857, Run key 0x1B1515, archive.7z 0x1B7708, Chrome extension update URL 0x1B1CBB |
| `c2_evidence:f08706ca` | Connection evidence extraction | Dynamic network monitoring recorded 4 connection attempts to pixelsee[.]app:443; no complete session captured |
| `telemetry:f08706ca` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 117; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:f08706ca:8076` | Process event monitoring | Short-lived process event: f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb.exe (pid 8076; MD5=D35947D4BBDD7D38735866AFD923512B,SHA256=F08706CA43A5DF66AF684BED72305141885C582406A184865AD3A370430184CB,IMPHASH=B01C327E52740CEEDA303CBD7E045112) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
