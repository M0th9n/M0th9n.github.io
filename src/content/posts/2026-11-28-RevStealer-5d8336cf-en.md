---
title: "Malware Sample Analysis: RevStealer (PE · exe · 5d8336cf)"
published: 2026-11-28
draft: false
description: "Malicious (medium confidence): RevStealer · loader/downloader/dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["RevStealer","loader","downloader","dropper","PE"]
family: "RevStealer"
behaviors: ["loader","downloader","dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-RevStealer-5d8336cf"
---

> [!WARNING]
> **Verdict: malicious** · Family **RevStealer** (unconfirmed) · Confidence **medium**
> 
> Aliases: EtherHiding RAT, EtherHiding loader, Telegraph dead-drop loader, controller_stub
> 
> After a real detonation in an isolated Windows dynamic sandbox, the sample ran in the form of a Node.js runtime: it first disabled Defender real-time and behavior monitoring through WMIC/reg, wrote exclusions and executed gpupdate, then used csc.exe to compile a C# component under %TEMP%, afterward wrote a payload disguised as OneDriveRuntimeMonitor.exe into %LOCALAPPDATA%\Intel\System\LocalState\6D34559F\ and set hidden/system attributes, created the scheduled task "Windows Runtime Task", and made an HTTPS dead-drop request with an Opera browser UA to api[.]telegra[.]ph/getPage/Telegram-11-14-173?return_content=false. On the static side it is a pkg-packaged Node.js 14 program (node.exe exports 24130 V8 symbols), and the main script was processed by javascript-obfuscator 5.9.0 and embedded as V8 bytecode. Overall it is judged malicious as a Telegraph dead-drop loader.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **RevStealer** · aliases EtherHiding RAT, EtherHiding loader, Telegraph dead-drop loader, controller_stub · _unconfirmed_ |
| Confidence | **Medium** |
| Behavior class | loader · downloader · dropper |
| Difficulty | medium |
| First seen | 2026-11-26 13:41:40 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/5d8336cff2c20c90b37cf8d87daa3f902a7663f83314abe860fe3592f7d1fccb/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as Node.js runtime</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Runtime decryption of config strings</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Disable Defender monitoring</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Add Defender exclusions</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Hide disguised payload directory</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `5d8336cff2c20c90b37cf8d87daa3f902a7663f83314abe860fe3592f7d1fccb` |
| MD5 | _Not recorded_ |
| Size | 33,013,181 bytes (31.5 MB) |
| Type | PE · `exe` |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence; **4** are statically available and **7** were obtained through dynamic analysis.

### 1. Masquerading as a Node.js runtime

`T1027` · Confidence **High** · Static

The sample is a pkg-packaged Node.js 14 program: the PE export directory name is node.exe and contains 24130 V8/Node internal symbols; the bundled package.json specifies main=_build_main.js, target=node14-win-x64, with development dependencies pkg 5.8.1 and javascript-obfuscator 5.9.0.

> **Evidence**: pe.exports dll_name=node.exe, count=24130; payload dictionary package.json content "main":"_build_main.js","pkg":{"targets":["node14-win-x64"]},"javascript-obfuscator":"^5.9.0"
> 
> **Source**: `ref:f3171979a9` · `ref:6a43996f7d` · `ref:1f1ef6ac80`

### 2. Runtime decryption of config strings

`T1027` · Confidence **High** · Static

The main script was processed by javascript-obfuscator and embedded as 1,488,264 bytes of V8 bytecode (source file 610,266 bytes); after execution, plaintext configuration keys and values can be recovered from memory, including TELEGRAPH_PATH, TASK_NAME, MARKER_NAME, PIPE_PREFIX, PERSIST_REL, GPU_BAD_HASHES, ENV_SCORE_LIMIT and CMSTP_WAIT_MS.

> **Evidence**: Around memory dump offset 0x0168xxxx a key sequence TELEGRAPH_PATH/STARTUP_NAME/TASK_NAME... appears; around 0x1679xxx appear Telegram-11-14-173, OneDriveRuntimeMonitor, Windows Runtime Task, SC86199583.db, SCF5BC
> 
> **Source**: `ref:b8637966e7` · `ref:b36afe975c` · `ref:ad4d65bc69` · `ref:6a43996f7d`

### 3. Disabling Defender monitoring

`T1562.001` · Confidence **High** · Dynamic

Within about 7–15 seconds of startup it repeatedly calls WMIC MSFT_MpPreference Set and reg.exe, turning off DisableRealtimeMonitoring, DisableBehaviorMonitoring and DisableIOAVProtection, modifying Spynet reporting and Defender notification policies, then runs gpupdate /force to apply the policies.

> **Evidence**: Event T+7s: WMIC ...\root\Microsoft\Windows\Defender path MSFT_MpPreference call Set DisableRealtimeMonitoring; T+8s: reg add HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection /v DisableBehaviorMonitoring; T+47s: gpupdate /force
> 
> **Source**: `ref:6e2ec49a61` · `ref:ee29a0a210` · `ref:24e7beebf9`

### 4. Adding Defender exclusions

`T1562.001` · Confidence **High** · Dynamic

Through reg.exe and WMIC, adds %LOCALAPPDATA%\Intel\System\LocalState\6D34559F\, %TEMP%, C:\Windows\Temp, the sample's directory and the sample's own filename to the Defender path/process exclusion lists.

> **Evidence**: Registry event: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\analyst\AppData\Local\Intel\System\LocalState\6D34559F\ set to DWORD 0; Exclusions\Processes\<sha>.exe was also written
> 
> **Source**: `ref:6e2ec49a61` · `ref:ee29a0a210` · `ref:24e7beebf9`

### 5. Hiding the disguised payload directory

`T1036.005` · Confidence **High** · Dynamic

The sample process (PID 7996) itself writes OneDriveRuntimeMonitor.exe into %LOCALAPPDATA%\Intel\System\LocalState\6D34559F\, then runs attrib +s +h to set system/hidden attributes on the directory, disguising the path as an Intel component and a OneDrive monitor.

> **Evidence**: File creation event Image=C:\dyn\samples\<sha>.exe (PID 7996), TargetFilename=C:\Users\analyst\AppData\Local\Intel\System\LocalState\6D34559F\OneDriveRuntimeMonitor.exe; followed by attrib.exe +s +h on the same directory
> 
> **Source**: `ref:a6e55d05df` · `ref:4af5742f5c` · `ref:438b7b4565`

### 6. Creating a scheduled task for persistence

`T1053.005` · Confidence **High** · Dynamic

Creates the scheduled task named "Windows Runtime Task" via schtasks.exe, with the action pointing to the disguised payload under AppData, and generates a task file of the same name in C:\Windows\System32\Tasks\, achieving logon/timed autostart.

> **Evidence**: T+58s: schtasks.exe /create /tn "Windows Runtime Task" /tr "\"C:\Users\analyst\AppData\...; the system then created C:\Windows\System32\Tasks\Windows Runtime Task; the same-name string sits adjacent to the install path in memory
> 
> **Source**: `ref:a6e55d05df` · `ref:6e2ec49a61` · `ref:b36afe975c`

### 7. Reading the Telegraph mailbox

`T1102` · Confidence **High** · Dynamic

About 68 seconds after startup, the sample process resolves api[.]telegra[.]ph and makes an HTTPS GET /getPage/Telegram-11-14-173?return_content=false with an Opera browser User-Agent, using the page as a dead drop for configuration/next-stage payload.

> **Evidence**: T+68s DNS query for api[.]telegra[.]ph (PID 7996) → T+69s GET /getPage/Telegram-11-14-173?return_content=false, Host: api[.]telegra[.]ph, UA=...OPR/113.0.0[.]0
> 
> **Source**: `ref:5b275897d5` · `ref:f5659791eb` · `ref:9c4cd63cb5`

### 8. Compiling a C# relay component

`T1027.004` · Confidence **Medium** · Dynamic

About 5 seconds after startup, a .dll and a .cmdline response file appear in a random directory under %TEMP%, then csc.exe compiles a .NET component with /noconfig /fullpaths @response-file; used in conjunction with the later UAC auto-click/loading chain.

> **Evidence**: T+5s: csc.exe /noconfig /fullpaths @"C:\Users\analyst\AppData\Local\Temp\oker4xqy\oker4xqy.cmdline" (PID 7428); the file oker4xqy.dll is generated in the same directory
> 
> **Source**: `ref:6e2ec49a61` · `ref:ee29a0a210`

### 9. Probing administrator privileges

`T1082` · Confidence **Medium** · Dynamic

About 5 seconds after startup it runs net.exe session and net1.exe session to determine whether the current session has administrator privileges, preparing for the subsequent Defender tampering and UAC bypass.

> **Evidence**: T+5s: C:\Windows\System32\net.exe session; then net1.exe session (user DESKTOP-7QK4M2P\analyst)
> 
> **Source**: `ref:6e2ec49a61` · `ref:ee29a0a210`

### 10. Preparing CMSTP privilege escalation

`T1218.003` · Confidence **Medium** · Static

Configuration and in-memory code contain keys such as CMSTP_WAIT_MS, UAC_PROMPT_WAIT_MS, MAX_UAC_PROMPTS and CLICK_CLASS, plus the PowerShell fragment $p=Get-Process cmstp -EA SilentlyContinue|?{$_.MainWindowHandle -ne 0}|select -First 1, indicating an escalation capability that automatically locates and clicks cmstp/UAC windows; no cmstp process was seen actually starting within the observation window.

> **Evidence**: At memory dump offset 0x2ABxxx, $p=Get-Process cmstp ... MainWindowHandle appears; configuration keys CMSTP_WAIT_MS/UAC_PROMPT_WAIT_MS/MAX_UAC_PROMPTS/CLICK_CLASS are located at 0x0168xxxx
> 
> **Source**: `ref:b8637966e7` · `ref:b36afe975c`

### 11. Environment fingerprinting and VM filtering

`T1497.001` · Confidence **Medium** · Static

The configuration contains GPU_HASHES, GPU_BAD_HASHES, ID_HASHES, PROC_HASHES and ENV_SCORE_LIMIT, indicating that before running it collects GPU/host identifiers and the process list and computes an environment score to filter out virtual machines and analysis environments.

> **Evidence**: In-memory configuration key sequence GPU_HASHES, ID_HASHES, GPU_BAD_HASHES, PROC_HASHES, ENV_SCORE_LIMIT (0x0168xxxx)
> 
> **Source**: `ref:b8637966e7` · `ref:ad4d65bc69`


## IOC (Defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://api[.]telegra[.]ph/getPage/Telegram-11-14-173?return_content=false` | 443 | c2 | dynamic | observed |

### Host

**Drop paths**

- `%LOCALAPPDATA%\Intel\System\LocalState\6D34559F\`
- `%LOCALAPPDATA%\Intel\System\LocalState\6D34559F\OneDriveRuntimeMonitor.exe`
- `%LOCALAPPDATA%\Microsoft\Windows\OneDriveRuntimeMonitor.e73c`
- `%LOCALAPPDATA%\Microsoft\Windows\SC86199583.db`
- `%TEMP%\<8-char random name>\<8-char random name>.dll`
- `C:\Users\analyst\AppData\Local\Intel\System\LocalState\6D34559F\`
- `C:\Users\analyst\AppData\Local\Temp\`
- `C:\Windows\Temp\`
- `5d8336cff2c20c90b37cf8d87daa3f902a7663f83314abe860fe3592f7d1fccb.exe`

**Registry**

- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyExclusions`
- `HKLM\SOFTWARE\Microsoft\Windows Defender Security Center\Notifications`

**Scheduled tasks**

- `Windows Runtime Task`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]telegra[.]ph` | yes | dynamic |
| `dead_drop_url` | `hxxps://api[.]telegra[.]ph/getPage/Telegram-11-14-173?return_content=false` | yes | dynamic |
| `page_id` | `Telegram-11-14-173` | yes | dynamic |
| `install_path` | `%LOCALAPPDATA%\Intel\System\LocalState\6D34559F\OneDriveRuntimeMonitor.exe` | yes | dynamic |
| `task_name` | `Windows Runtime Task` | yes | dynamic |
| `marker_file` | `%LOCALAPPDATA%\Microsoft\Windows\OneDriveRuntimeMonitor.e73c` | no | static |
| `state_db` | `%LOCALAPPDATA%\Microsoft\Windows\SC86199583.db` | no | static |
| `pipe_prefix` | `\\.\pipe\SCF5BC` | no | static |
| `http_user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0[.]0 Safari/537.36 OPR/113.0.0[.]0` | yes | dynamic |
| `packer` | `pkg 5.8.1 / node14-win-x64 + javascript-obfuscator 5.9.0` | no | static |
| `uac_bypass` | `cmstp + auto-clicking (CMSTP_WAIT_MS / UAC_PROMPT_WAIT_MS / CLICK_CLASS)` | no | static |
| `environment_checks` | `GPU_HASHES / GPU_BAD_HASHES / ID_HASHES / PROC_HASHES / ENV_SCORE_LIMIT` | no | static |

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Cannot be asserted as a stealer: within the observation window no browser credentials, wallets, clipboard, keylogging or data exfiltration behavior was found; the Stealer in the family name is only a naming choice and cannot replace evidence.
- Cannot be asserted that CMSTP/UAC escalation has been completed: only related configuration, PowerShell fragments and C# compilation preparation were seen; no cmstp process or post-escalation high-privilege behavior was observed.
- Cannot be asserted that the real configuration or second-stage payload returned by Telegraph was obtained: the network emulation layer only returned generic responses; no page body, next-stage URL or payload bytes were seen.
- Cannot be asserted that the scheduled task has actually executed: both the task and the target file were created, but OneDriveRuntimeMonitor.exe was not seen starting as an independent process within the observation window.
- The sample cannot be equated with a confirmed native RevStealer payload: this sample is in Node.js/pkg form and may differ from public native variants; the family attribution is a candidate.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The network emulation layer did not return the real content of the Telegraph page, so the page body, next-stage address or payload could not be obtained, and the second-stage payload execution chain was not observed.
2. The CMSTP/UAC bypass has only configuration and in-memory code evidence; no cmstp process or escalation result appeared within the observation window, so the related behavior is marked as statically pending verification.
3. The content of the dropped OneDriveRuntimeMonitor.exe was not retrieved (the guest is rolled back after running); its size, hash and real functionality are unknown.
4. The scheduled task was created, but the task being triggered or the disguised payload starting as an independent process was not observed.
5. The Node/V8 runtime is not suitable for pure CPU emulation, so emulation was not used as a supplement; all dynamic conclusions come from the real Windows sandbox.
6. The family name RevStealer uses a collection/community signature and has not been cross-confirmed by vendor YARA or multiple engines; also, no blockchain eth_call configuration retrieval was observed for this sample.
7. Network records contain only request headers, not response bodies; the C2 request path is provable but the response content is unknown.

## Evidence Index

<details>
<summary>Expand 17 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:81f0df9bd5` | Sample triage | Hash/imphash/section entropy/structure anomaly triage; sha256=5d8336...fccb, 11 imported DLLs, 24130 exports, no packing signals |
| `ref:155623c260` | PE structure parsing | PE64 AMD64, entry RVA 0x1005BE8, 7 sections, export directory 1,920,236 bytes, matching the pkg-packaged node.exe form |
| `ref:73182604a2` | Import table parsing | 11 DLLs, 371 symbols; includes ws2_32, advapi32, crypt32, bcrypt, psapi, userenv and other network/registry/crypto capabilities |
| `ref:f3171979a9` | pe.exports | Export DLL name node.exe, 24130 V8/Node internal symbols, proving the base image is a Node.js 14 runtime |
| `ref:6a43996f7d` | script | Extracted package.json from the pkg payload dictionary: name=controller-stub, main=_build_main.js, target=node14-win-x64, pkg 5.8.1 + javascript-obfuscator 5.9.0 |
| `ref:1f1ef6ac80` | script | Parsed the pkg payload dictionary: _build_main.js stored as 1,488,264-byte V8 bytecode, source file size 610,266 bytes, source code not included |
| `ref:9c4cd63cb5` | Dynamic analysis platform | Detonated in a real Windows sandbox and collected timeline, process/registry telemetry, network capture and memory dumps; sample PID 7996 ran for about 164 seconds before exiting |
| `ref:6e2ec49a61` | sandbox.telemetry | Process/registry telemetry: net session, csc compilation, WMIC/reg disabling Defender, exclusion writes, attrib, schtasks task creation, gpupdate |
| `ref:a6e55d05df` | sandbox.telemetry | File creation events: the sample itself wrote %LOCALAPPDATA%\Intel\System\LocalState\6D34559F\OneDriveRuntimeMonitor.exe and generated Tasks\Windows Runtime Task |
| `ref:5b275897d5` | sandbox[.]network | Sample PID 7996 resolved and connected to api[.]telegra[.]ph:443, GET /getPage/Telegram-11-14-173?return_content=false (Opera UA) |
| `ref:b36afe975c` | memory.strings | Recovered plaintext configuration from running memory: Intel/System/LocalState/6D34559F, Telegram-11-14-173, OneDriveRuntimeMonitor, Windows Runtime Task, SC86199583.db, SCF5BC, Opera UA |
| `ref:438b7b4565` | memory.strings | Full install path string C:\Users\...\AppData\Local\Intel\System\LocalState\6D34559F\OneDriveRuntimeMonitor.exe and marker file OneDriveRuntimeMonitor.e73c |
| `ref:b8637966e7` | memory.strings | Configuration key sequence TELEGRAPH_PATH/STARTUP_NAME/TASK_NAME/MARKER_NAME/PIPE_PREFIX/PERSIST_REL/GPU_HASHES/GPU_BAD_HASHES/PROC_HASHES/ENV_SCORE_LIMIT and cmstp PowerShell fragment |
| `ref:f89fd9e70b` | metadata | Collection metadata labels the sample signature as RevStealer (first_seen 2026-11-26 13:41:40), used as a family-name candidate |
| `c2_evidence:5d8336cf` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to api[.]telegra[.]ph:443; no full session captured |
| `telemetry:5d8336cf` | Dynamic telemetry | Dynamic telemetry recorded: Defender exclusions +4; monitoring component process/file events 182; ETW short-lived process events 1; filtered tool/system noise 30 |
| `etw:5d8336cf:7996` | Process event monitoring | Short-lived process event: 5d8336cff2c20c90b37cf8d87daa3f902a7663f83314abe860fe3592f7d1fccb.exe (pid 7996; MD5=9AC0D8DB3D406B4A29344FEF2F4A25BC,SHA256=5D8336CFF2C20C90B37CF8D87DAA3F902A7663F83314ABE860FE3592F7D1FCCB,IMPHASH=F0486E7E054AA57188C99B0F71783B75) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
