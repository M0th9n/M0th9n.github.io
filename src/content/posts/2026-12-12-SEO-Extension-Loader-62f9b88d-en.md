---
title: "Malware Sample Analysis: SEO-Extension-Loader (PE · exe · 62f9b88d)"
listTitle: "SEO-Extension-Loader · 62f9b88d"
published: 2026-12-12
draft: false
description: "Malicious (low confidence): SEO-Extension-Loader · rat/stealer/adware · difficulty hard · dynamic sandbox + static decompilation"
tags: ["SEO-Extension-Loader", "rat", "stealer", "adware", "PE"]
family: "SEO-Extension-Loader"
behaviors: ["rat", "stealer", "adware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-12-SEO-Extension-Loader-62f9b88d"
---

> [!WARNING]
> **Verdict: Malicious** · Family **SEO-Extension-Loader** (suspected) · Confidence **Low**
> 
> Aliases: ClientSync-based SEO campaign, Choziosi/ChromeLoader-like SEO loader
> 
> The sample really launches and stays alive in an isolated Windows sandbox; memory forensics shows the main module header has been replaced and the code section extensively rewritten (self-decryption/self-modification), and a seo-* domain pool plus window-title/screenshot reporting data were decrypted in the process heap. At the code level it also has VNC (RFB) remote desktop, SOCKS5 proxy, browser extension installation and extension blocklist removal, Cookie/login data path access, security-software process enumeration, Run key autostart and elevation_service privilege escalation, combining remote control and information theft, so it is judged malicious.

## Overview

| Item | Content |
|:--|:--|
| Family | **SEO-Extension-Loader** · Aliases ClientSync-based SEO campaign, Choziosi/ChromeLoader-like SEO loader · _suspected_ |
| Confidence | **Low** |
| Behaviors | rat · stealer · adware |
| Difficulty | hard |
| First seen | 2026-12-11 12:55:27 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Rewrites its own image at runtime</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Patches system ntdll code</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Initializes network and resolver stack</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Decrypts domain pool in memory</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Reports windows and screenshots</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f` |
| MD5 | _Not recorded_ |
| Size | 3,688,960 bytes (3.5 MB) |
| Type | PE · `exe` |
| IMPHASH | `6c309b003fff3ddfcd2899739717b638` |
| TLSH | `T1BD069E23B9818077D7525230CD2CBB1657EDF67807F299E7B7A49DC96A70CC27A26203` |
| Compile time | 2016-04-24 07:38:24 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.69 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior analysis

**12** behaviors in total, each backed by evidence; **7** are statically obtainable and **5** were obtained through dynamic analysis.

### 1. Rewrites its own image at runtime

`T1027.002` · Confidence **High** · Dynamic

After the sample process starts, the main module header is fully replaced (DOS/file/NT/entry point/section table all modified); 22995 code-section patches were recorded during scanning, which is runtime decryption/self-modifying image behavior.

> **Evidence**: memory scanner pid 4872: module ec0000 is_pe_replaced=1, dos_hdr_modified/file_hdr_modified/nt_hdr_modified/ep_modified/sec_hdr_modified=1, patches=22995
> 
> **Source**: `ev-000031` · `ref:05cf69b724`

### 2. Patches system ntdll code

`T1562.001` · Confidence **High** · Dynamic

During runtime, 3 patches are scanned in the code section of SysWOW64\ntdll.dll, indicating user-mode hooking/defense evasion behavior.

> **Evidence**: memory scanner t3 scan_report: code_scan module 774b0000 (ntdll.dll) patches=3
> 
> **Source**: `ev-000031`

### 3. Initializes network and resolver stack

`T1071` · Confidence **Medium** · Dynamic

At runtime it loads ws2_32/dnsapi/mswsock/IPHLPAPI/FWPUCLNT as well as amsi/credui/bcrypt modules, indicating that DNS resolution, firewall query and outbound network capabilities are initialized at startup.

> **Evidence**: memory scanner module list: C:\Windows\SysWOW64\dnsapi.dll, mswsock.dll, IPHLPAPI.DLL, FWPUCLNT.DLL, amsi.dll, credui.dll
> 
> **Source**: `ev-000031`

### 4. Decrypts domain pool in memory

`T1008` · Confidence **High** · Dynamic

A decrypted domain pool appears in the process heap: seo-master[.]club/seo-guide[.]club/seo-tricks[.]ink/seo-boost[.]cc/seo-dynamo[.]cc, corresponding to the plaintext config tag=seo.

> **Evidence**: minidump pid 4872 near offset 0x44fd12 UTF-16 string "e[.]club;seo-tricks[.]ink;seo-boost[.]cc;seo-dynamo[.]cc", and seo-master[.]club/seo-guide[.]club at 0x465f2b/0x465f43
> 
> **Source**: `ev-000030`

### 5. Reports windows and screenshots

`T1113` · Confidence **High** · Dynamic

The protocol JSON contains window (a base64-encoded UTF-16 window title) and jpeg/jpeg_width fields; actual window titles (powershell.exe path) appear in the heap at runtime, showing screenshot and window-monitoring capability.

> **Evidence**: minidump 0x4248f2 / 0x46ff10: {"tt":...,"ut":...,"it":...,"ts":...,"window":"...cABvAHcAZQByAHMAaABlAGwAbAAuAEUAWABFAA==","jpeg":"","jpeg_width":0}
> 
> **Source**: `ev-000030`

### 6. Built-in VNC remote desktop

`T1219` · Confidence **High** · Static

Implements an RFB 003.008/VNCAUTH_ server and clipboard synchronization (fclipboard/RClipboardWindow), providing an attacker with interactive remote desktop.

> **Evidence**: 0x306c48 "RFB 003.008", 0x306e70 "VNCAUTH_", 0x307142 "fclipboard thread id = %d", 0x3072da "RClipboardWindow"
> 
> **Source**: `ev-000027` · `ev-000020`

### 7. Installs browser extensions

`T1176` · Confidence **High** · Static

Contains ChromiumExtensionInstaller, CRX3 SignedData, XPI/manifest.json/messages.json parsing, and rewrites extension_telemetry_service_blocklist_state/disable_reasons to evade the extension blocklist.

> **Evidence**: 0x30bb58 "ChromiumExtensionInstaller", 0x30cc2c "extension_telemetry_service_blocklist_state", 0x2bd310 CRX3/XPI related strings
> 
> **Source**: `ev-000020` · `ev-000027`

### 8. Accesses browser credential files

`T1555.003` · Confidence **Medium** · Static

The code references Chromium/Firefox paths such as Cookies, Login Data, Web Data, Local Extension Settings and bookmarkbackups, providing Cookie and login credential theft capability.

> **Evidence**: UTF-16 string table 0x2d45ac bookmarkbackups, 0x2d46dc Cookies, 0x2d46ec Login Data, 0x2d4544 Web Data, 0x2cc09c Preferences
> 
> **Source**: `ev-000028` · `ev-000020`

### 9. Enumerates security software processes

`T1518.001` · Confidence **High** · Static

Bundles a list of security product processes such as AvastSvc.exe, MsMpEng.exe, CSFalconService.exe, CylanceSvc.exe and mcshield.exe for execution-environment detection and evasion.

> **Evidence**: 0x308bc0-0x309050 contiguous UTF-16 process list (AvastSvc.exe/MsMpEng.exe/CSFalconService.exe etc.)
> 
> **Source**: `ev-000028`

### 10. Run key persistence

`T1547.001` · Confidence **Medium** · Static

References SOFTWARE\Microsoft\Windows\CurrentVersion\Run and imports RegSetValueExW, providing logon autostart persistence.

> **Evidence**: 0x2ea028 "Software\Microsoft\Windows\CurrentVersion\Run"; IAT RegSetValueExW@0x2b? (advapi32)
> 
> **Source**: `ev-000028` · `ev-000002`

### 11. Privilege escalation via system service

`T1548.002` · Confidence **Medium** · Static

Uses a combination of elevation_service.exe and CreateProcessW, a UAC bypass path that abuses the Chrome Elevation Service.

> **Evidence**: 0x304424 "elevation_service.exe", 0x2d90f0 CreateProcessW, 0x304450 "LocalService"
> 
> **Source**: `ev-000028`

### 12. Remote command execution

`T1059.003` · Confidence **High** · Static

Launches a command line via cmd.exe /q /u and returns output through a named pipe, providing remote shell capability.

> **Evidence**: 0x2d6cc2 "cmd.exe /q /u", 0x2d6ce0 "\\.\pipe\%s", IAT CreateNamedPipeW/PeekNamedPipe
> 
> **Source**: `ev-000028` · `ev-000002`


## IOC (defanged)

### Network

> Grading: all network targets are sample-specific addresses, treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed in the network-isolated analysis environment, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| dns | `seo-master[.]club` | - | c2 | Static | ⏳ not observed |
| dns | `seo-guide[.]club` | - | c2 | Static | ⏳ not observed |
| dns | `seo-tricks[.]ink` | - | c2 | Static | ⏳ not observed |
| dns | `seo-boost[.]cc` | - | c2 | Static | ⏳ not observed |
| dns | `seo-dynamo[.]cc` | - | c2 | Static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `%ALLUSERSPROFILE%\Jovise` (high confidence)
- `%LOCALAPPDATA%\.clientsync` (context)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `seo-master[.]club;seo-guide[.]club;seo-tricks[.]ink;seo-boost[.]cc;seo-dynamo[.]cc` | Yes | Static |
| `install_path` | `%ALLUSERSPROFILE%\Jovise` | Yes | Static |
| `campaign_tag` | `seo` | Yes | Static |
| `build_id` | `main` | No | Static |
| `config_blob` | `{"tag":"seo","buildId":"main","dd":"%ALLUSERSPROFILE%\\Jovise","ef":"Fivutake","sf":"Defuto","kf":"Lonupuvi","c":"Cusak","ab":"craglspahakay","e":true}` | Yes | Static |
| `encryption_algo` | `AES (built-in S-box, BCrypt/CALG_AES; plus base64/CRC32/SHA-256 constants)` | No | Static |
| `remote_screen_protocol` | `RFB 003.008 / VNCAUTH_ (VNC server)` | No | Static |
| `proxy` | `SOCKS5 (includes SOCKS5 handshake/domain and IPv6 request handling)` | No | Static |
| `telemetry_fields` | `tt/ut/it/ts/window(base64 UTF-16 window title)/jpeg/jpeg_width` | No | Static |
| `browser_extension_installer` | `Chromium CRX3 + Firefox XPI, rewrites extension_telemetry_service_blocklist_state / disable_reasons` | No | Static |
| `autostart` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | No | Static |

## Detection and mitigation recommendations

- **Network side**: Block or closely monitor `seo-master[.]club`, `seo-guide[.]club`, `seo-tricks[.]ink`, `seo-boost[.]cc`; use DNS/proxy logs to trace historical resolution and connections to the same targets.
- **Host side**: Check the creation/writing of `%ALLUSERSPROFILE%\Jovise` and its parent process chain to determine whether it is the sample's drop or persistence location.
- **Persistence check**: Check the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and compare it with the host's service/scheduled task baseline.

> The above is a draft remediation recommendation based on the evidence in this report; validate in the target environment before deploying blocking/alerting rules.

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- The seo-* domains must not be treated as confirmed usable C2: this network monitoring captured no complete request/response from the process; the domains come only from static configuration and process memory.
- It must not be claimed that remote control, credential theft or actual extension installation has occurred: VNC/SOCKS5/shell/credential paths are code- and string-level capability evidence only; no corresponding runtime behavior was observed.
- It must not be classified as ransomware/wiping: there is no evidence of file encryption, partition destruction or ransom notes.
- AMSI bypass must not be asserted merely because amsi.dll is loaded: whether AmsiScanBuffer is patched was not verified.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and to-be-verified**

1. Network monitoring recorded only system update traffic and did not capture complete requests/responses of the sample process; C2 availability and protocol details are unverified (c2 marked static + pending_dynamic_verify).
2. No VNC session, SOCKS5 proxy connection, credential read or extension file drop was observed; the relevant capabilities are supported only by code/strings/memory data.
3. The sandbox artifacts lack before/after state diffs of registry/services/certificates; the Run key and privilege escalation behavior were not confirmed at runtime.
4. Although the memory image was dumped, a complete independently runnable unpacked body could not be recovered; static analysis remains limited by the self-decrypting stub.

## Evidence index

<details>
<summary>Expand 27 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprints | sha256/md5/sha1 and file size |
| `ev-000002` | scan.imphash | imphash=32e12d5ffb9ce14d04391f33269818ca |
| `ev-000003` | scan.rich | Rich header 14 toolchain records |
| `ev-000004` | scan.entropy | .text entropy 6.69 |
| `ev-000005` | scan.entropy | .rdata entropy 5.605 |
| `ev-000006` | scan.entropy | .data entropy 6.264 |
| `ev-000007` | scan.entropy | .fptable entropy 0 |
| `ev-000008` | scan.entropy | .reloc entropy 6.635 |
| `ev-000009` | scan.entropy | .pefr entropy 5.443 |
| `ev-000010` | scan.entropy | hjxkp entropy 4.537 |
| `ev-000011` | PE structure parse | section '.pefr' writable and executable (W^X), 1 anomaly |
| `ev-000012` | Sample triage | packer likelihood 20% (W^X section) |
| `ev-000020` | String extraction | ASCII 8062 / UTF-16 550 string samples |
| `ev-000021` | Crypto constant identification | AES S-box @0x2bc5a8 |
| `ev-000022` | Crypto constant identification | SHA-256 round constants |
| `ev-000023` | Crypto constant identification | TEA/XTEA delta 0x9E3779B9 |
| `ev-000024` | Crypto constant identification | CRC32 polynomial |
| `ev-000025` | Crypto constant identification | CRC32 lookup table entries |
| `ev-000026` | Crypto constant identification | standard base64 alphabet |
| `ev-000027` | String extraction | embedded payload DLL strings (section names and Rich) |
| `ev-000028` | String extraction | embedded x64 module strings (no plaintext) |
| `ev-000029` | String extraction | memory dump image strings (no plaintext) |
| `ev-000030` | evidence.record | minidump domain pool/config/window screenshot JSON extraction |
| `ev-000031` | evidence.record | memory scanner main image replacement/ntdll patches/network module loading |
| `dynamic_plan:62f9b88d` | PE structure parse | pure-byte precheck type pe_exe, suggested tier static_only, anti-debug grade high_confidence_evasion |
| `telemetry:62f9b88d` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 127; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:62f9b88d:4872` | Process event monitoring | short-lived process event: 62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f.exe (pid 4872; MD5=25CF4BF500D8F63C71262B02F8A8E3A8,SHA256=62F9B88D6F8F0022E67A7F3F6C07CA7421C1837ED6CFA21D81749911FADBE80F,IMPHASH=6C309B003FFF3DDFCD2899739717B638) |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
