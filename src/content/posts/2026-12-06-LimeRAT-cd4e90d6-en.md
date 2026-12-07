---
title: "Malware Sample Analysis: LimeRAT (PE · exe · cd4e90d6)"
listTitle: "LimeRAT · cd4e90d6"
published: 2026-12-06
draft: false
description: "Malicious (medium confidence): LimeRAT · rat/backdoor/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["LimeRAT", "rat", "backdoor", "stealer", "PE"]
family: "LimeRAT"
behaviors: ["rat", "backdoor", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-LimeRAT-cd4e90d6"
---

> [!WARNING]
> **Verdict: Malicious** · Family **LimeRAT** (doubtful) · Confidence **Medium**
> 
> Aliases: njRAT, Bladabindi, Lime Keylogger
> 
> The sample is a 21KB .NET/VB.NET single-file remote-control trojan client (internal type name Lime Keylogger). IL decompilation shows it initializes the C2 host m[.]betvole23[.]com and port 443, actively calls back using TcpClient and reports the host fingerprint, and includes full RAT functionality such as keylogging, full-screen screenshots, camera enumeration, reflective plugin loading, remote download-and-execute with self-update, registry configuration storage, and uninstall/self-deletion. In the isolated sandbox the sample really launched, repeatedly resolved m[.]betvole23[.]com and kept initiating connections to port 443, so the malicious intent matches the code behavior.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **LimeRAT** · aliases njRAT, Bladabindi, Lime Keylogger · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | rat · backdoor · stealer |
| Difficulty | medium |
| First seen | 2026-12-06 02:40:12 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/cd4e90d6eabad72fee0551095033acd4568204f3ae1f09e1688a53613e0bd9d4/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Parses built-in C2 config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Periodic C2:443 callback</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Requests four C2 subdomains</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Collects and reports host fingerprint</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Logs keystrokes and window titles</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `cd4e90d6eabad72fee0551095033acd4568204f3ae1f09e1688a53613e0bd9d4` |
| MD5 | _not recorded_ |
| Size | 21,504 bytes (21.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12CA2084E77688218C39D5A7809B3232487F1F68BC552DF4B0CDA50DA6F236D06642BFD` |
| Compile time | 2026-12-02 08:57:57 UTC |
| Digital signature | No signature table |
| Highest section entropy | 5.62 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **9** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Parses built-in C2 config

`T1071.001` · Confidence **High** · Static

The Program type's static constructor writes the C2 host m[.]betvole23[.]com, port 443, field separator |'|'|, registry name q1cwtt7kncce, campaign marker TllBTiBDQVQ=(NYAN CAT), and version 0.7d; Connect uses these to create a TcpClient and call Connect(host, port).

> **Evidence**: .cctor @ RVA 0x41b8 loads #US 0x4EB/0x50B/0x513/0x52D/0x539/0x553; Connect @ RVA 0x3CC0 uses fields 0x04000007/0x04000008 to call TcpClient::Connect
> 
> **Source**: `ref:dc2cb1e968` · `ref:c1690b8389` · `ev-000009`

### 2. Periodic C2:443 callback

`T1571` · Confidence **High** · Dynamic

While running, the sample keeps resolving m[.]betvole23[.]com and initiates a TCP connection to 192.0.2[.]123:443 about every 2.5 seconds, retrying in a loop after failures throughout the observation window.

> **Evidence**: Dynamic sandbox: DNS query events from PID 1828 (m[.]betvole23[.]com -> 192.0.2[.]123) and, in the network monitoring diversion log, 1828 repeatedly requesting TCP 443
> 
> **Source**: `ref:0f65f600b6` · `ref:90bc0f6948` · `ref:e528492aa6` · `ref:f6cafbfcca`

### 3. Requests four C2 subdomains

`T1071.001` · Confidence **High** · Dynamic

Before starting, Main uses WebClient.DownloadString to visit the four same-name subdomains http(s)://m[.]betvole23[.]com, www.m., c2.m., and backdoor.m. in turn (once each on 80/443), discarding the results; the corresponding DNS A queries and HTTP GET / requests were observed dynamically.

> **Evidence**: 8 WebClient::DownloadString call sites in Main @ RVA 0x24B0; the network monitoring log records GET / and Host headers for the 4 subdomains
> 
> **Source**: `ev-000010` · `ref:f6cafbfcca` · `ref:90bc0f6948`

### 4. Collects and reports host fingerprint

`T1082` · Confidence **High** · Static

GetInfo concatenates fields such as computer name, user name, OS version and patches, install date, administrator privileges, architecture, trojan version, and HWID, joins them with |'|'|, and reports them via Send after the connection is established.

> **Evidence**: GetInfo @ RVA 0x286C calls Environment/MachineName/UserName/OSFullName/GetVolumeInformation/GetFolderPath etc., and reads the registry di value
> 
> **Source**: `ref:9b3ead5d0e` · `ev-000007`

### 5. Logs keystrokes and window titles

`T1056.001` · Confidence **High** · Static

The keylogging thread WRK polls all virtual keys 0x00-0xFF with GetAsyncKeyState, combines keyboard state and the foreground window title to generate a log, and inserts [ENTER]/[TAP] markers; on receiving the kl command it Base64-encodes the log and sends it back.

> **Evidence**: WRK @ RVA 0x2394 calls GetAsyncKeyState and Keyboard::get_CtrlKeyDown; the kl branch of HandleData sends back the keylogger log
> 
> **Source**: `ref:64bb1dfffe` · `ev-000007` · `ref:87a9f9ae6c`

### 6. Full-screen screenshot returned as JPEG

`T1113` · Confidence **High** · Static

The CAP command triggers a full-screen capture: it reads the primary screen size, grabs the screen with CopyFromScreen and draws the mouse pointer, scales to the specified width and height, encodes as JPEG, deduplicates by comparing MD5 with the previous capture, and sends it back via Send.

> **Evidence**: The CAP branch of HandleData @ RVA 0x2EB8 calls Screen::get_Bounds, Graphics::CopyFromScreen, ImageFormat::get_Jpeg, CreateHash
> 
> **Source**: `ref:eb94fc7397` · `ev-000007`

### 7. Enumerates and controls the camera

`T1125` · Confidence **Medium** · Static

SearchForCam enumerates video capture devices through capGetDriverDescriptionA from avicap32.dll, and together with command branches such as CAP/c it is used for camera frame capture.

> **Evidence**: SearchForCam @ RVA 0x2C7C; #Strings contains avicap32.dll, capGetDriverDescriptionA, SearchForCam
> 
> **Source**: `ref:87a9f9ae6c` · `ev-000007`

### 8. Reflective loading of remote plugins

`T1620` · Confidence **High** · Static

The pl/PLG branch decompresses received GZip data and stores it in the registry; Plugin uses Assembly.Load to load the assembly, GetModules/CreateInstance to instantiate the entry type, then injects h/p/c parameters via LateSet and invokes start via LateCall, achieving in-memory plugin execution.

> **Evidence**: Plugin @ RVA 0x2DAC calls Assembly::Load/GetModules/CreateInstance; HandleData calls NewLateBinding::LateSet and LateCall in the pl/PLG branch
> 
> **Source**: `ref:1624ed2972` · `ref:ae72c05ccc`

### 9. Download-execute and self-update

`T1105` · Confidence **High** · Static

The rn command can use URLDownload (WebClient.DownloadData) to fetch data, write it to a randomly named .exe under %TEMP% and execute it with Process.Start; the up command similarly downloads an update body, writes it to a temporary .exe and launches it, then calls Uninstall to clean up the old instance.

> **Evidence**: The rn/up branches of HandleData @ RVA 0x2EB8: Path::GetTempFileName + '.exe', File::WriteAllBytes, Process::Start; errors are reported back as Execute ERROR / Update ERROR
> 
> **Source**: `ref:ae72c05ccc` · `ref:62019f18bd` · `ev-000007`

### 10. Uninstall and self-deletion

`T1070.004` · Confidence **High** · Static

On receiving the un~ command it deletes the HKCU\Software\q1cwtt7kncce registry subtree and uses cmd.exe /C Y /N /D Y /T 1 & Del "own path" for delayed self-deletion, then exits the process and releases the mutex.

> **Evidence**: Uninstall @ RVA 0x2E24: RegistryKey::OpenSubKey("Software") + DeleteSubKeyTree, Interaction::Shell executes cmd.exe /C ... Del "..."
> 
> **Source**: `ref:1624ed2972` · `ev-000007`

### 11. Mutex and registry configuration

`T1112` · Confidence **High** · Static

At startup it creates a Mutex named q1cwtt7kncce for single-instance control and exits if it does not get the mutex; configuration values are read and written through Registry.CurrentUser\Software\q1cwtt7kncce (di install marker, vn victim name, plugin bytes, etc.).

> **Evidence**: Start @ RVA 0x2600 creates Mutex(registryName) and checks the creation result; Save/Get/DeleteValueFromRegistry all use "Software\\" + registryName
> 
> **Source**: `ref:616f4cde44` · `ref:dc2cb1e968` · `ev-000007`


## IOC (defanged)

### Network

> Grading basis: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection observed dynamically**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**The real server side remains unverified**: the above connections/handshakes were completed with a local controlled emulation service, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `m[.]betvole23[.]com` | 443 | c2 | Dynamic | Observed |
| http | `hxxp(s)://m[.]betvole23[.]com/ , hxxp(s)://www[.]m[.]betvole23[.]com/ , hxxp(s)://c2[.]m[.]betvole23[.]com/ , hxxp(s)://backdoor[.]m[.]betvole23[.]com/` | 80 | download | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutexes**

- `q1cwtt7kncce` (high confidence)

**Registry**

- `HKCU\Software\q1cwtt7kncce` (high confidence)
- `HKCU\Software\q1cwtt7kncce (values: di / vn and other configuration items)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `m[.]betvole23[.]com` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `separator` | `\|'\|'\|` | Yes | Static |
| `mutex` | `q1cwtt7kncce` | Yes | Static |
| `registry_key` | `HKCU\Software\q1cwtt7kncce` | Yes | Static |
| `campaign_id` | `TllBTiBDQVQ= (Base64 decodes to NYAN CAT)` | No | Static |
| `version` | `0.7d` | No | Static |
| `transport_encoding` | `GZip compression + Base64, no encryption algorithm seen` | Yes | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `m[.]betvole23[.]com`, `hxxp(s)://m[.]betvole23[.]com/ , hxxp(s)://www[.]m[.]betvole23[.]com/ , hxxp(s)://c2[.]m[.]betvole23[.]com/ , hxxp(s)://backdoor[.]m[.]betvole23[.]com/` (ports 443, 80); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Persistence review**: check the registry `HKCU\Software\q1cwtt7kncce` and `HKCU\Software\q1cwtt7kncce (values: di / vn and other configuration items)`, and compare against host service/scheduled-task baselines.
- **Detection clues**: use the mutex `q1cwtt7kncce` as a process/memory scan signature.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- GZip/Base64 and registry writes alone do not make this ransomware or prove persistence: the sample is a remote-control client, and no encryption-ransom behavior was observed, nor were Run key/service/scheduled task writes.
- It cannot be claimed that a real C2 session was obtained or data exfiltrated: the sandbox only observed DNS resolution, TCP 443 connection attempts, and bare HTTP GET /, and the raw TCP channel never formed a parseable session.
- It cannot be claimed that keylogging/screenshot/camera data was actually stolen: the relevant code exists, but no C2 command was received within the sandbox window, so these branches were not triggered.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. No C2 command was received within the sandbox observation window; the keylogging, screenshot, camera, plugin, and remote-execution branches were confirmed only by static IL reversing and were not dynamically triggered.
2. The raw C2 TCP 443 channel never formed a parseable session (the network monitoring recorded no protocol data); the C2 host/port were statically extracted and remain marked pending dynamic verification.
3. No registry-write telemetry was captured for this sample's process; conclusions about reads and writes to HKCU\Software\q1cwtt7kncce come from IL analysis.
4. No code writing persistence such as Run keys, services, or scheduled tasks was found, and persistence capability is unproven.
5. Family naming is publicly disputed between LimeRAT and njRAT (Bladabindi); it is tentatively named after the in-code Lime Keylogger and the 0.7d protocol, at medium confidence.

## Evidence Index

<details>
<summary>Expand 31 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:084a871596` | Sample triage | Hash/imphash/section entropy/import-surface triage, packing score 0.25, only 1 imported symbol |
| `ref:416e98988a` | PE structure parsing | PE structure: I386, 3 sections, COM_DESCRIPTOR directory, entry RVA 0x691E, no anomalies |
| `ref:5086aa755c` | String extraction | String extraction: GetAsyncKeyState/GetWindowTextA/CopyFromScreen/SearchForCam/Plugin/DownloadData etc. |
| `ev-000007` | String extraction | String evidence: API/prompt strings for keyboard, screenshot, camera, plugin, download-execute, self-delete cmd, etc. |
| `ref:87a9f9ae6c` | decompile.symbols | 32 .NET methods: Main/Start/Connect/Send/Receive/HandleData/Plugin/Uninstall/SearchForCam/GetHWID |
| `ev-000008` | decompile.function | Start @ 0x40260C decompilation (IL treated as x86, auxiliary only) |
| `ev-000009` | decompile.function | Connect @ 0x403CCC decompilation (IL treated as x86, auxiliary only) |
| `ev-000010` | decompile.function | Main @ 0x4024BC decompilation, including WebClient.DownloadString calls |
| `ref:dc2cb1e968` | script:.NET #US dump | Parses #US user strings: C2 m[.]betvole23[.]com, 443, q1cwtt7kncce, \|'\|'\|, TllBTiBDQVQ=, 0.7d |
| `ref:740e7a027e` | script:IL dump | Disassembles IL by MethodDef RVA: method list and RVAs |
| `ref:c1690b8389` | script:IL dump | Connect IL: TcpClient buffer/timeout setup, Connect(host,443), GetInfo+Send |
| `ref:616f4cde44` | script:IL dump | Start IL: Mutex(q1cwtt7kncce), Receive/keyboard thread, act reports the foreground window |
| `ref:9b3ead5d0e` | script:IL dump | GetInfo/SearchForCam IL: host fingerprint assembly and camera enumeration |
| `ref:ae72c05ccc` | script:IL dump | HandleData IL: dispatch of commands ll/kl/prof/rn/inv/pl/ret/up/Ex/PLG and download-execute |
| `ref:62019f18bd` | script:IL dump | HandleData up branch: downloads the update, writes a temporary .exe, Process.Start, Uninstall |
| `ref:eb94fc7397` | script:IL dump | CAP IL: CopyFromScreen, JPEG, MD5 deduplication, Send |
| `ref:64bb1dfffe` | script:IL dump | WRK IL: GetAsyncKeyState polling and keyboard log |
| `ref:1624ed2972` | script:IL dump | Plugin/Uninstall IL: Assembly.Load/CreateInstance, registry deletion and cmd self-deletion |
| `ref:adc8837869` | unpack.detect | No packer detected, strategy none |
| `ref:0f89dcd734` | unpack.antidebug | No static anti-debugging techniques found |
| `ref:3a9ff95fb6` | Cryptographic constant identification | No cryptographic constants matched (no AES/SHA implementation) |
| `ref:0f65f600b6` | Dynamic analysis platform | Real detonation: PID 1828, the monitoring component dumped 18 files, the timeline records the process staying alive and the rollback |
| `ref:8c4981396a` | script:zip inventory | Sandbox artifact inventory: watch timeline, network monitoring log, ETW/monitoring component, memory dumps |
| `ref:90bc0f6948` | script:fakenet parse | Network monitoring diversion: PID 1828 initiates requests to 192.0.2[.]123:80/443, GET / for four subdomains |
| `ref:f6cafbfcca` | script:fakenet parse | DNS statistics: m[.]betvole23[.]com 70 times, www./c2./backdoor. 2 times each |
| `ref:e528492aa6` | script:telemetry parse | Monitoring component events: PID 1828 repeatedly queries DNS for m[.]betvole23[.]com (multiple with ID 22) |
| `ref:8fc4d9d4e9` | script:telemetry grep | collect_state contains 66 betvole records; no Defender/AMSI hit events |
| `ref:6686fe272d` | script:telemetry parse | Monitoring component registry/process event walk; no registry writes by the sample process found |
| `c2_evidence:cd4e90d6` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to m[.]betvole23[.]com:443; no complete session captured |
| `telemetry:cd4e90d6` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 191; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:cd4e90d6:1828` | Process event monitoring | Short-lived process event: cd4e90d6eabad72fee0551095033acd4568204f3ae1f09e1688a53613e0bd9d4.exe (pid 1828; MD5=3513A6914962862C2A04D11EBF2D1CD2,SHA256=CD4E90D6EABAD72FEE0551095033ACD4568204F3AE1F09E1688A53613E0BD9D4,IMPHASH=F34D5F2D4577ED6D9CEEC516C1F5A744) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
