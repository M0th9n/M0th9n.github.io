---
title: "Malware Sample Analysis: GoogleSheets-GmailForwarder (PE · exe · 03bdc714)"
listTitle: "GoogleSheets-GmailForwarder · 03bdc714"
published: 2026-12-17
draft: false
description: "Malicious (medium confidence): GoogleSheets-GmailForwarder · dropper/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["GoogleSheets-GmailForwarder", "dropper", "stealer", "PE"]
family: "GoogleSheets-GmailForwarder"
behaviors: ["dropper", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-GoogleSheets-GmailForwarder-03bdc714"
---

> [!WARNING]
> **Verdict: Malicious** · Family **GoogleSheets-GmailForwarder** (uncertain) · Confidence **medium**
> 
> Aliases: Google Sheets malicious extension, mail-forwarding Chrome extension, s0ap[.]wiki mail-forwarding stealer extension
> 
> Static decompilation and string recovery confirm that at load time this DLL drops an embedded Chrome extension archive, invokes PowerShell to extract it, and rewrites browser preferences so that an extension disguised as Google Sheets starts with the browser; the embedded extension actually reads unread Gmail messages and exfiltrates them to an external C2 endpoint. In the dynamic sandbox, after DLL load a child PowerShell process was observed executing Expand-Archive to unpack the extension package in a temporary directory.

## Overview

| Item | Content |
|:--|:--|
| Family | **GoogleSheets-GmailForwarder** · aliases Google Sheets malicious extension, mail-forwarding Chrome extension, s0ap[.]wiki mail-forwarding stealer extension · _uncertain_ |
| Confidence | **medium** |
| Behavior class | dropper · stealer |
| Difficulty | medium |
| First seen | 2026-12-16 16:58:16 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drop and unpack embedded extension</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Wait synchronously for extractor</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drop fake Sheets extension</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1176</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Tamper browser preferences</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1176</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Forge preference MAC signature</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42` |
| MD5 | _not recorded_ |
| Size | 144,896 bytes (141.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `a3f3563587776431c794e3699edd5bdd` |
| TLSH | `T15EE3CF4DF6A7B878C903717481BA2F12F82A7A8C07652CF703E7997439A17D43839D95` |
| Compile time | 2026-11-08 00:38:10 UTC |
| Digital signature | No signature table |
| Section max entropy | 6.35 (`.text`) |
| PDB path | _not recorded_ |

## Behavior analysis

**9** behaviors in total, each backed by evidence; **7** are statically recoverable and **2** were obtained through dynamic analysis.

### 1. Drop and unpack embedded extension

`T1059.001` · Confidence **high** · dynamic

At DLL load time it writes the 63936-byte embedded ZIP at RVA 0xb2c4 to %TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip and launches powershell -command "Expand-Archive -Path '<temp>\<id>.zip' -DestinationPath '<temp>\<id>' -Force" to extract it to a temporary directory.

> **Evidence**: dynamic system telemetry records powershell.exe (PID 3352) created at 23:47:50 with a command line containing Expand-Archive -Path 'C:\Users\analyst\AppData\Local\Temp\cfmepkojg...; static entry 0x180003c8e CreateFileA/0x180003cc6 WriteFile, 0x18000410d CreateProcessW, ZIP located at RVA 0xb2c4.
> 
> **Source**: `ref:20b8c3163d` · `ref:6a45f10e1a` · `ref:0057269913` · `ref:1c8a077006`

### 2. Wait synchronously for the extractor child process

`T1059.001` · Confidence **high** · dynamic

After DllMain starts the extraction PowerShell, it calls WaitForSingleObject to wait synchronously for the child process to finish, blocking the host load call for about 13 seconds during extraction.

> **Evidence**: dynamic observation: DLL load started 23:47:50.848 and returned 23:48:04.238, system process-creation telemetry shows PID 3352 Expand-Archive started at 23:47:50.899; static entry 0x18000410d CreateProcessW is immediately followed by 0x180004128 WaitForSingleObject(handle, 0x7530).
> 
> **Source**: `ref:20b8c3163d` · `ref:f2f402a0ef`

### 3. Drop fake Sheets extension

`T1176` · Confidence **high** · static

The embedded ZIP's manifest.json disguises the extension as Google Sheets (version 0.5.4), declares storage, alarms and <all_urls> permissions, and registers background service worker extension.js; the extension ID is cfmepkojgnkahbmgablgdahdomjdppgf.

> **Evidence**: embedded ZIP RVA 0xb2c4; manifest.json 970 bytes, SHA256 ea675807f70561bda06d3ef7fd307d78c499f2fcec7ad1195552ea569321b7f2; extension.js 210567 bytes, SHA256 24cceca3ee419075909a73443d50e0a040865c9dc6d813c7a8e4c05c5ad65a9c.
> 
> **Source**: `ref:6dcc2e091c` · `ref:1c8a077006`

### 4. Tamper with browser preferences

`T1176` · Confidence **high** · static

It parses and rewrites Chrome's Preferences or Secure Preferences: creating extensions.settings.<id> entries, setting extensions.ui.developer_mode=true, and writing fields such as active_permissions/granted_permissions, first_install_time, last_update_time, newAllowFileAccess, was_installed_by_default, was_installed_by_oem and withholding_permissions.

> **Evidence**: FUN_180005560 (0x180005560) reads the JSON and decrypts the key names extensions, settings, ui, developer_mode, active_permissions, granted_permissions, first_install_time, last_update_time, newAllowFileAccess, was_installed_by_default, was_installed_by_oem, withholding_permissions; confirmed by decryption blocks 0x180005c42, 0x180005ca0, 0x180005d70, 0x180006532 and the JSON-writing call 0x180002840.
> 
> **Source**: `ref:1c8a077006` · `ev-000008`

### 5. Forge preference validation signature

`T1553` · Confidence **high** · static

It dynamically loads bcrypt.dll, resolves BCryptOpenAlgorithmProvider, BCryptCreateHash, BCryptHashData, BCryptFinishHash, BCryptDestroyHash and other APIs, opens the algorithm with BCRYPT_ALG_HANDLE_HMAC_FLAG, computes HMAC-SHA256 with an embedded 64-byte key, and writes protection.macs (e.g. extensions.ui.developer_mode) and super_mac to bypass Chrome's protected preference validation.

> **Evidence**: FUN_180008fd0 (0x180008fd0) calls LoadLibraryA("bcrypt.dll") at 0x180009224 and resolves BCrypt functions at 0x180009419/0x1800095e8/0x18000966e/0x180009703/0x180009778/0x180009c28; 0x18000ac43/0x18000ad79 use the algorithm handle and BCryptCreateHash; 0x18000ade8 closes the algorithm.
> 
> **Source**: `ref:1c8a077006` · `ev-000009`

### 6. Choose preference file by domain

`T1083` · Confidence **high** · static

It reads the User SID of the current process token and compares USERDOMAIN with the computer name to choose Chrome's Preferences or Secure Preferences; it then enumerates each user profile directory from Chrome Local State's profile.info_cache and processes them one by one.

> **Evidence**: entry 0x180004899 GetCurrentProcess, 0x1800048ac OpenProcessToken, 0x18000491f GetTokenInformation, 0x180004944 calls the ConvertSidToStringSidA thunk; 0x180004bf2 GetEnvironmentVariableA('USERDOMAIN'), 0x180004ca9 GetComputerNameA; 0x180004cf9/0x180004d43 FUN_1800026c0 reads profile and info_cache; 0x180004dad calls FUN_180005560.
> 
> **Source**: `ref:0057269913` · `ref:f2f402a0ef`

### 7. End the browser and restart it

`T1057` · Confidence **high** · static

It enumerates processes through CreateToolhelp32Snapshot/Process32FirstW/Process32NextW, backs up browser configuration with CopyFileA, ends chrome.exe with OpenProcess/TerminateProcess, and finally decrypts the parameter " --restore-last-session" and restarts the browser with CreateProcessW so the extension loads.

> **Evidence**: in FUN_180005560, 0x180008bb2 CopyFileA, 0x180008bd8 calls 0x18000af50 (CreateToolhelp32Snapshot), 0x180008e96 TerminateProcess; entry 0x1800050c4-0x180005426 decrypts the UTF-16 string " --restore-last-session", 0x1800054d8 CreateProcessW.
> 
> **Source**: `ref:1c8a077006` · `ref:f2f402a0ef`

### 8. Read unread Gmail messages

`T1114.002` · Confidence **high** · static

The extension background script periodically accesses hxxps://mail[.]google[.]com/mail/u/<account>/feed/atom, parses the Gmail unread message list, subjects, snippets, times and message bodies/attachments, and enumerates account_id to determine accessible mailbox accounts.

> **Evidence**: deobfuscated extension.js contains hxxps://mail[.]google[.]com/mail/u/, /feed/atom, /mail/u/, account_id, scope:'unread', messages/attachments parsing logic; the manifest declares <all_urls> and alarms.
> 
> **Source**: `ref:6dcc2e091c`

### 9. Exfiltrate mail data to C2

`T1041` · Confidence **high** · static

The extension encodes the collected mail data as a form and sends an application/x-www-form-urlencoded POST request to hxxps://s0ap[.]wiki/m, carrying Idempotency-Key and storing pending tasks and acknowledgement state in chrome.storage for retry; the embedded task ID is ac3e6b223d6c86f7629e5f20e3e4a5fa.

> **Evidence**: deobfuscated extension.js constants DOMAIN=hxxps://s0ap[.]wiki, ID=ac3e6b223d6c86f7629e5f20e3e4a5fa; config default path '/m'; the sending code uses method:'POST', credentials:'omit', Content-Type application/x-www-form-urlencoded, Idempotency-Key and URLSearchParams.
> 
> **Source**: `ref:6dcc2e091c`


## IOC (defanged)

### Network

> Grading policy: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://s0ap[.]wiki/m` | 443 | exfil | static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for triage reference only.

**Dropped paths**

- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip` (high confidence)
- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\manifest.json` (high confidence)
- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\extension.js` (high confidence)
- `%LOCALAPPDATA%\Google\Chrome\User Data\Local State` (high confidence)
- `%LOCALAPPDATA%\Google\Chrome\User Data\Last Browser` (high confidence)
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Preferences` (high confidence)
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Secure Preferences` (high confidence)

### Config

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxps://s0ap[.]wiki` | yes | static |
| `c2_endpoint` | `hxxps://s0ap[.]wiki/m` | yes | static |
| `extension_id` | `cfmepkojgnkahbmgablgdahdomjdppgf` | yes | static |
| `extension_internal_id` | `ac3e6b223d6c86f7629e5f20e3e4a5fa` | yes | static |
| `install_path` | `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf` | yes | static |
| `chrome_pref_files` | `Preferences or Secure Preferences (selected by whether USERDOMAIN equals COMPUTERNAME)` | yes | static |
| `mac_algorithm` | `HMAC-SHA256 (bcrypt.dll, embedded 64-byte key)` | no | static |
| `launch_command` | `"<chrome.exe>" --restore-last-session` | no | static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxps://s0ap[.]wiki/m` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: check for creation/writes of `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip`, `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\manifest.json`, `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\extension.js` and their parent process chain, to confirm whether they are sample drop or persistence locations.

> The above are draft handling recommendations based on this report's evidence; blocking/alerting rules need validation in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not classify it as a generic Trojan or claim capabilities not present in the code, such as ransomware, miner or remote Shell, based solely on its DLL and process operations.
- Do not claim it has been actually verified that the extension installed successfully, read Gmail successfully or received exfiltrated data from s0ap[.]wiki; this dynamic window observed no browser configuration rewrite or extension network session, and the related behaviors are static reconstructions pending dynamic verification.
- Do not treat CPUID, RDTSC or PEB access as malicious anti-debugging or anti-VM evasion; static triage shows only CRT runtime boilerplate code, and no high-confidence anti-analysis technique was found.
- Do not claim the sample created registry entries, services or scheduled tasks; neither the import table nor the dynamic telemetry observed any such operation.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The dynamic sandbox environment lacked Chrome user data directories (Local State/Last Browser); only DLL loading and the PowerShell Expand-Archive extraction child process were observed, with no Chrome preference rewrite, chrome.exe termination/restart or extension network access; the C2 and extension exfiltration conclusions are marked static and pending dynamic verification.
2. The extension script is wrapped in string-array obfuscation and decode functions; this analysis restored strings statically and used regex replacement on key logic, without executing the extension in a real browser, and the complete set of exfiltrated form fields was not enumerated item by item.
3. The user SID/token and process-enumeration termination logic and the preference MAC computation logic all come from static decompilation and snippet emulation; they were not triggered during the dynamic window because no Chrome process was present.

## Evidence index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | hashing and fingerprinting | sample SHA256=03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42, MD5=b696a3d8eb91e5ef69239094f4d3f0f3, imphash=a3f3563587776431c794e3699edd5bdd |
| `ev-000008` | decompile | decompiled FUN_180005560: main logic that reads and rewrites browser preference JSON |
| `ev-000009` | decompile | decompiled FUN_180008fd0: dynamically loads bcrypt.dll and computes hash/MAC |
| `ref:0057269913` | decompile | decompiled entry(0x180003a30): DllMain drops ZIP, starts PowerShell, parses Chrome config and launches browser |
| `ref:f2f402a0ef` | disasm | entry disassembly: environment variables, Chrome path, SID, CreateProcessW/WaitForSingleObject and --restore-last-session |
| `ref:6a45f10e1a` | dynamic.emulation | emulation observation: writes ZIP under %TEMP%, executes powershell Expand-Archive, reads Chrome Local State/Last Browser |
| `ref:20b8c3163d` | dynamic.sandbox | dynamic sandbox: DLL load succeeded (PID 5004), system telemetry captured its spawned PowerShell Expand-Archive child process (PID 3352) |
| `ref:6dcc2e091c` | script | script extracts embedded ZIP and deobfuscates extension.js: confirms Google Sheets disguise, Gmail reading and hxxps://s0ap[.]wiki/m exfiltration |
| `ref:1c8a077006` | script | disassembly and snippet emulation recover DLL encrypted strings, Chrome preference keys, HMAC-SHA256 computation and restart parameter |
| `dynamic_plan:03bdc714` | PE structure parsing | pure-byte precheck type pe_dll, suggested tier windows_sandbox, anti-debug grade crt_runtime_boilerplate |
| `dll_loader:03bdc714` | memory dump | guest loader record: load_ok=True, call_attempted=False, call_ok=False, mode=native |
| `telemetry:03bdc714` | dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 134; filtered tool/system noise 23 |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
