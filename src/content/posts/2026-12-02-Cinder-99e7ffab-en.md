---
title: "Malware Sample Analysis: Cinder (PE · exe · 99e7ffab)"
listTitle: "Cinder · 99e7ffab"
published: 2026-12-02
draft: false
description: "Malicious (medium confidence): Cinder · implant/backdoor · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Cinder", "implant", "backdoor", "PE"]
family: "Cinder"
behaviors: ["implant", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Cinder-99e7ffab"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Cinder** (doubtful) · Confidence **Medium**
> 
> Aliases: Cinder Backup Client, CinderBackupClient
> 
> In the dynamic sandbox the program, once running, immediately copies itself to %LOCALAPPDATA%\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe, writes HKCU\Environment\UserInitMprLogonScript for logon persistence, and launches that masqueraded copy; the copy then contacts the WebSocket path /xarhdekoi of index[.]townweather[.]today, the api[.]telegra[.]ph dead drop, and 3 Polygon public RPC nodes at a roughly 30-second period, retrieving configuration via smart-contract eth_call. The file drop, registry persistence, process creation, and periodic outbound contact were all directly observed by runtime auditing/network monitoring, so the malicious intent is clear.

## Quick Overview

| Item | Details |
|:--|:--|
| Family | **Cinder** · aliases Cinder Backup Client, CinderBackupClient · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | implant · backdoor |
| Difficulty | hard |
| First seen | 2026-12-01 08:44:37 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/99e7ffab483ad0e6046290d762a375ad7acdb2a0bd51b4b664ce6f1df8dfc58e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">In-memory decrypt and rebuild</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as backup client</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Self-copies to AppData</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Hijacks logon script for persistence</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Launches masqueraded copy</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `99e7ffab483ad0e6046290d762a375ad7acdb2a0bd51b4b664ce6f1df8dfc58e` |
| MD5 | _Not recorded_ |
| Size | 13,015,040 bytes (12.4 MB) |
| Type | PE · `exe` |
| IMPHASH | `f8267a929f37d95164eb43b76df3e231` |
| TLSH | `T1F9D623F995D261B0C4C34A40658A83AA71C1714D82FD1D293EC73D822669DBF268EFF7` |
| Compile time | 2021-07-02 18:24:23 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.83 (`.rsrc`) · **High entropy** |
| PDB path | _Not recorded_ |

## Behavior Analysis

**10** behaviors in total, each with attached evidence; **3** are statically available and **7** were obtained through dynamic analysis.

### 1. In-memory decryption and image rebuild

`T1027` · Confidence **High** · Dynamic

The .text/.rdata/.data/.jhq sections in the on-disk file carry no original data (SizeOfRawData=0); the entry point lies in the high-entropy (7.80) executable .>}^; at runtime the complete image is rebuilt in process memory, with .text restored to 49152 bytes, .jhq restored to 7684096 bytes, and the import table restored to 25 DLLs.

> **Evidence**: Original file .text/.jhq RawSize=0, entry RVA 0xD12C15 falls in .>}^; memory image .text RawSize=0xC000, .jhq RawSize=0x754000, imports 25 DLLs
> 
> **Source**: `ref:921fd8dca4` · `ref:c1d37416d3` · `ref:5bd728255e` · `ref:3b30fb5086`

### 2. Masquerades as a backup client

`T1036.005` · Confidence **High** · Static

The version information and application manifest declare Cinder Backup Client 3.7, company Cinder Digital, original filename CinderBackupClient.exe, and package 7 icon resources, using the external image of normal backup software to cover malicious use.

> **Evidence**: Memory image strings ProductName=Cinder Backup Client / CompanyName=Cinder Digital / OriginalFilename=CinderBackupClient.exe; manifest name=CinderDigital.CinderBackupClient.DesktopLauncher
> 
> **Source**: `ref:2c8d3ffb2e` · `ref:5bd728255e`

### 3. Self-copies to AppData

`T1036.005` · Confidence **High** · Dynamic

The original process writes itself to %LOCALAPPDATA%\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe, impersonating the OneNote runtime component name and hiding in a Google cache directory to reduce the chance of notice by users and security products.

> **Evidence**: Runtime file creation event: pid 3900 created this OneNoteRuntimeBroker.exe about 6 seconds after startup; the memory image contains the complete drop path string
> 
> **Source**: `ref:55cf1c3dc7` · `ref:f4c17ea147` · `ref:2c8d3ffb2e`

### 4. Hijacks the logon script for persistence

`T1037.001` · Confidence **High** · Dynamic

Writes HKCU\Environment\UserInitMprLogonScript with the full path of the dropped copy, so that the copy executes automatically at every user logon.

> **Evidence**: Runtime registry set event: pid 3900 wrote HKU\S-1-5-21-...\Environment\UserInitMprLogonScript with data ...\OneNoteRuntimeBroker.exe
> 
> **Source**: `ref:55cf1c3dc7` · `ref:f4c17ea147` · `ref:2c8d3ffb2e`

### 5. Launches the masqueraded copy

`T1036.005` · Confidence **High** · Dynamic

The dropped copy starts as a standalone process (pid 6560) whose command line is the copy path; the process version information remains Product=Cinder Backup Client, Company=Cinder Digital, FileVersion=3.7, after which outbound contact begins.

> **Evidence**: Runtime process creation event: pid 6560 Image=C:\Users\analyst\AppData\Local\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe, parent process pid 3900
> 
> **Source**: `ref:55cf1c3dc7` · `ref:f4c17ea147` · `ref:5bd728255e`

### 6. Creates a global mutex

`T1480` · Confidence **Medium** · Static

The code references CreateMutexW and prepares the global mutex name Global\6AE5D1B069D0E40F, used for single-instance control or runtime environment marking.

> **Evidence**: Memory image 0xFD10 UTF-16 string Global\6AE5D1B069D0E40F, CreateMutexW resolution name appears near 0xFB80
> 
> **Source**: `ref:2c8d3ffb2e`

### 7. Retrieves configuration via smart contract

`T1102.001` · Confidence **High** · Dynamic

Sends JSON-RPC eth_call to 3 Polygon public RPC nodes, targeting contract 0x9BF383cB1Ba40dbaF1D0b97821c83cd9E5A2317D with data=0xd1c83f03, and validates the returned content with two 64-bit hexadecimal digests, retrieving follow-up configuration from the chain.

> **Evidence**: Strings and the contract/selector at 0xF668/0xF698/0xF948 in the memory image; network log POST /v1/rpc/public, body={jsonrpc:2.0,method:eth_call,...}
> 
> **Source**: `ref:2c8d3ffb2e` · `ref:55cf1c3dc7` · `ref:f4c17ea147`

### 8. Reads the Telegraph dead drop

`T1102.001` · Confidence **High** · Dynamic

Accesses api[.]telegra[.]ph/getPage/Trail-outline-notes-index-11-10?return_content=false, using Telegram's public page as a dead drop to read configuration or follow-up addresses.

> **Evidence**: Memory image page name at 0xFA68 and getPage prefix at 0xFA88; network log initiates an HTTPS GET to that page
> 
> **Source**: `ref:2c8d3ffb2e` · `ref:55cf1c3dc7` · `ref:f4c17ea147`

### 9. WebSocket callback to C2

`T1071.001` · Confidence **High** · Dynamic

Initiates a WebSocket upgrade request GET /xarhdekoi to index[.]townweather[.]today:443 with a Chrome/140 User-Agent and repeats it at a roughly 30-second period, forming the command-and-control channel.

> **Evidence**: Network monitoring: pid 6560 repeatedly resolves index[.]townweather[.]today and sends GET /xarhdekoi with Connection: Upgrade / Upgrade: websocket
> 
> **Source**: `ref:55cf1c3dc7` · `ref:f4c17ea147` · `ref:2c8d3ffb2e`

### 10. AES-encrypted communication

`T1573.001` · Confidence **High** · Static

The memory image contains forward and inverse AES S-boxes, together with the WinHTTP/WebSocket send/receive path, indicating C2 messages use AES encryption.

> **Evidence**: Memory image AES S-box @0x10420, inverse S-box @0x10520 (256-byte constants, confidence 0.98)
> 
> **Source**: `ref:6edb49708b`


## IOC (Defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamically Observed" column marks whether they were verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed against local controlled emulation services; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://index[.]townweather[.]today/xarhdekoi` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://api[.]telegra[.]ph/getPage/Trail-outline-notes-index-11-10?return_content=false` | 443 | download | Dynamic | Observed |
| http | `hxxps://polygon-bor-rpc[.]blockreq[.]com/v1/rpc/public` | 443 | download | Dynamic | Observed |
| http | `hxxps://poly[.]api[.]pocket[.]network` | 443 | download | Dynamic | Observed |
| http | `hxxps://public[.]blazingnode[.]com` | 443 | download | Dynamic | Observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `Global\6AE5D1B069D0E40F` (high confidence)

**Drop paths**

- `%LOCALAPPDATA%\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe` (context)

**Registry**

- `HKCU\Environment\UserInitMprLogonScript` (high confidence)

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `index[.]townweather[.]today` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `/xarhdekoi (WebSocket upgrade)` | Yes | Static |
| `c2_transport` | `WinHTTP WebSocket` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0[.]0 Safari/537.36` | No | Static |
| `dead_drop_page` | `api[.]telegra[.]ph/getPage/Trail-outline-notes-index-11-10?return_content=false` | Yes | Static |
| `blockchain_network` | `Polygon (RPC: blockreq[.]com / pocket[.]network / blazingnode[.]com)` | Yes | Static |
| `blockchain_contract` | `0x9BF383cB1Ba40dbaF1D0b97821c83cd9E5A2317D` | Yes | Static |
| `blockchain_selector` | `0xd1c83f03` | Yes | Static |
| `config_hashes` | `cc845ffddeb616fa0410986aee142b8687c347470cf5746ae7905e361bf65286; e242f5c932868fcae0197dc7aab4300d7e26a43c5edad022f3f02bf7d6a95b2fd52248b008e199bb2dde5f59e821264b` | No | Static |
| `encryption_algo` | `AES` | No | Static |
| `mutex` | `Global\6AE5D1B069D0E40F` | No | Static |
| `install_path` | `%LOCALAPPDATA%\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe` | Yes | Dynamic |
| `persistence` | `HKCU\Environment\UserInitMprLogonScript` | Yes | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://index[.]townweather[.]today/xarhdekoi`, `hxxps://api[.]telegra[.]ph/getPage/Trail-outline-notes-index-11-10?return_content=false`, `hxxps://polygon-bor-rpc[.]blockreq[.]com/v1/rpc/public`, `hxxps://poly[.]api[.]pocket[.]network` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: `%LOCALAPPDATA%\Google\Windows\Cache\334A110A\OneNoteRuntimeBroker.exe` is an affected/environment path, for investigation context only; correlate file timestamps and the process tree to confirm whether it was exploited.
- **Persistence checks**: Check the registry key `HKCU\Environment\UserInitMprLogonScript` and compare against the host's service/scheduled-task baseline.
- **Detection clues**: Use the mutex `Global\6AE5D1B069D0E40F` as a process/memory scan signature.

> The above is a draft response recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **prone to misinterpretation**; please note them when citing this report.

- Do not classify it as ransomware: no bulk file encryption, shadow copy deletion, or ransom note drops were observed during the entire analysis window.
- Do not claim a usable remote-control session was established: network monitoring only captured the WebSocket/HTTP requests sent by the sample; no C2 responses or remote command execution were captured.
- Do not mistake the sample environment's system background components (system updates, browser updates, OneNote-related traffic) for sample outbound traffic; sample outbound traffic requires both the process pid and the target domain to correspond at the same time.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | Yes (stage2 `1fe7ef4190a52917cfc8682a41484e62a364bfd6a1882f4360b28c53e4bf018e`) |

**Limitations and pending verification**

1. The outer PE's .text/.rdata/.data/.jhq have no original data on disk, so static disassembly can only see the high-entropy data at the entry point; behavior conclusions mainly come from the runtime memory image and dynamic auditing.
2. Network monitoring captured DNS resolutions and complete requests (WebSocket GET, Telegraph GET, eth_call POST), but no C2 responses, and no confirmable bidirectional session, so the c2 entries are uniformly marked static with pending_dynamic_verify=true.
3. No file encryption, ransom notes, lateral movement, credential theft, or second-stage payload download were observed; conclusions must not be extended to ransomware/credential theft on this basis.
4. The family name Cinder comes from the sample's own version information and manifest branding, lacking external engine or public intelligence cross-validation, so it is a candidate attribution.
5. Runtime auditing only recorded one registry write (UserInitMprLogonScript) and one file-creation/process-creation chain; other potential registry or file operations were not covered by telemetry.

## Evidence Index

<details>
<summary>Expand 11 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:3b30fb5086` | static_triage | Overall triage: PE32+ GUI, 8 sections, 4 imported symbols, .>}^ entropy 7.804, .rsrc entropy 7.826 |
| `ref:921fd8dca4` | static_parse | Original PE structure: .text/.rdata/.data/.jhq SizeOfRawData=0, entry RVA 0xD12C15 inside .>}^ |
| `ref:5bd728255e` | memory_image_analysis | Memory image structure: .text/.rdata/.data/.jhq restored to original sizes, import table restored to 25 DLLs |
| `ref:2c8d3ffb2e` | string_scan | Memory image strings: C2/dead drop/contract address/selector/mutex/drop path/persistence key/version info |
| `ref:6edb49708b` | crypto_scan | Memory image cryptographic constants: AES forward/inverse S-box and CRC32 table |
| `ref:55cf1c3dc7` | dynamic_sandbox | One dynamic sandbox observation round: sample process, child processes, memory dump, network records and audit artifacts packaged |
| `ref:f4c17ea147` | runtime_correlation | Correlated audit events: self-copy file creation, UserInitMprLogonScript write, masqueraded copy pid 6560 launch, periodic outbound contact |
| `ref:863d70f2e4` | memory_image_analysis | Memory image import table: 25 DLLs (including user32/gdi32/shlwapi/ntdll/kernel32 and dynamic resolution entry points) |
| `c2_evidence:99e7ffab` | Connection evidence extraction | Dynamic network monitoring recorded 31 connection attempts to api[.]telegra[.]ph:443, index[.]townweather[.]today:443, poly[.]api[.]pocket[.]network:443, polygon-bor-rpc[.]blockreq[.]com:443, public[.]blazingnode[.]com:443; no complete session captured |
| `telemetry:99e7ffab` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 141; ETW short-lived process events 1; filtered tool/system noise 23 |
| `etw:99e7ffab:3900` | Process event monitoring | Short-lived process event: 99e7ffab483ad0e6046290d762a375ad7acdb2a0bd51b4b664ce6f1df8dfc58e.exe (pid 3900; MD5=965BCFF5A18A4C5D17D065FEB144A2A8,SHA256=99E7FFAB483AD0E6046290D762A375AD7ACDB2A0BD51B4B664CE6F1DF8DFC58E,IMPHASH=F8267A929F37D95164EB43B76DF3E231) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
