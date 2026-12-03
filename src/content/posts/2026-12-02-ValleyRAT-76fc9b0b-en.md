---
title: "Malware Sample Analysis: ValleyRAT (PE · exe · 76fc9b0b)"
listTitle: "ValleyRAT · 76fc9b0b"
published: 2026-12-02
draft: false
description: "Malicious (medium confidence): ValleyRAT · rat/dropper/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ValleyRAT", "rat", "dropper", "loader", "PE"]
family: "ValleyRAT"
behaviors: ["rat", "dropper", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-ValleyRAT-76fc9b0b"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ValleyRAT** (doubtful) · Confidence **Medium**
> 
> Aliases: Winos 4.0, Winos, Silver Fox
> 
> The sample is a 7-Zip self-extracting installer that contains a legitimate mouse agent program with a valid ASUS signature, an unsigned ASUS business intelligence DLL in the same directory, and two high-entropy data files. After real detonation in the dynamic sandbox, the SFX was observed releasing and launching Volt-Synchronizer.exe; the process copied the entire file set to C:\ProgramData\core_store_v9_rtm and restarted, then dropped and ran NeuroA.exe masquerading as Wondershare PDFelement, created the scheduled task web_node_v3_0, and NeuroA.exe repeatedly attempted to connect to new-label[.]club:3333. The chain has clear malicious loading, persistence, and remote-control intent.

## Quick Overview

| Item | Details |
|:--|:--|
| Family | **ValleyRAT** · aliases Winos 4.0, Winos, Silver Fox · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | rat · dropper · loader |
| Difficulty | medium |
| First seen | 2026-12-02 10:42:08 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">SFX extracts and runs payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">White+black DLL side-loading</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drops to ProgramData</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Scheduled task persistence</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Drops and runs NeuroA</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d` |
| MD5 | _Not recorded_ |
| Size | 6,684,535 bytes (6.4 MB) |
| Type | PE · `exe` |
| IMPHASH | `b5a014d7eeb4c2042897567e1288a095` |
| TLSH | _Not collected_ |
| Compile time | 2010-06-27 07:06:38 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.58 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**12** behaviors in total, each with attached evidence; **4** are statically available and **8** were obtained through dynamic analysis.

### 1. SFX extracts and runs payload

`T1204.002` · Confidence **High** · Dynamic

The outer 7-Zip self-extracting module releases the archive into %TEMP% and automatically runs Volt-Synchronizer.exe, forming a non-interactive execution chain.

> **Evidence**: Telemetry event: pid 1232 (sample) created %TEMP%\Volt-Synchronizer.exe at 01:30:21; created child process pid 8188 at 01:30:22.
> 
> **Source**: `ev-000042` · `ev-000041` · `ref:0d59c66d1a`

### 2. White+black DLL side-loading

`T1574.002` · Confidence **High** · Dynamic

The validly ASUS-signed Volt-Synchronizer.exe loads the unsigned AsusBusinessIntelligenceCPPLib.dll from its own directory, abusing the DLL search order to execute malicious code.

> **Evidence**: Memory scanning shows pid 8188/1332 both load AsusBusinessIntelligenceCPPLib.dll from %TEMP% and C:\ProgramData\core_store_v9_rtm; the DLL has no digital signature, while the main program's signature is valid.
> 
> **Source**: `ev-000042` · `ev-000021` · `ev-000041`

### 3. Drops to ProgramData

`T1036.005` · Confidence **High** · Dynamic

The process copies itself along with the same-directory DLL and runtime libraries as a whole to C:\ProgramData\core_store_v9_rtm and restarts from that path, forming a stable resident copy.

> **Evidence**: Telemetry event: pid 8188 created C:\ProgramData\core_store_v9_rtm\{Volt-Synchronizer.exe, AsusBusinessIntelligenceCPPLib.dll, msvcp_win.dll, ucrtbase.dll} at 01:30:35; pid 1332 launched from that directory.
> 
> **Source**: `ev-000042`

### 4. Scheduled task persistence

`T1053.005` · Confidence **High** · Dynamic

The resident copy creates the scheduled task web_node_v3_0, writing the task cache and .job file for continued execution after reboot.

> **Evidence**: Telemetry event: pid 1332 created C:\Windows\Tasks\web_node_v3_0.job at 01:31:03; svchost then wrote C:\Windows\System32\Tasks\web_node_v3_0.
> 
> **Source**: `ev-000042` · `ev-000044`

### 5. Drops and runs NeuroA

`T1204.002` · Confidence **High** · Dynamic

The resident copy writes the 32-bit remote-control payload into the current user directory %USERPROFILE%\NeuroA.exe and immediately executes it as a child process.

> **Evidence**: Telemetry event: pid 1332 created C:\Users\analyst\NeuroA.exe at 01:30:56; created child process pid 2784 at 01:30:56 (image C:\Users\analyst\NeuroA.exe).
> 
> **Source**: `ev-000042` · `ev-000045`

### 6. Direct C2 connection on port 3333

`T1095` · Confidence **High** · Dynamic

NeuroA.exe resolves and attempts to connect to new-label[.]club over the non-standard TCP port 3333; memory also holds three backup domains: craft[.]ink, works[.]cc, new-dayz[.]cc.

> **Evidence**: Network monitoring: pid 2784 made 5 requests to TCP 192.0.2[.]123:3333 between 01:31:12 and 01:32:40, with DNS queries for new-label[.]club; connection attempts only, no complete request/response.
> 
> **Source**: `ev-000043` · `ev-000044`

### 7. In-memory PE header replacement

`T1620` · Confidence **High** · Dynamic

After unpacking in memory, the payload modifies the PE header and entry point and patches the code section to evade static inspection.

> **Evidence**: Memory forensics: the 0x790000 module of pid 2784 has is_pe_replaced=1, with EP/DOS/NT/section headers all modified; a single section of the 0x770000 module has 599 patches.
> 
> **Source**: `ev-000045`

### 8. Built-in UAC bypass and defense weakening

`T1548.002` · Confidence **Medium** · Static

The remote-control payload embeds UAC bypass and security-software interference modules, able to elevate privileges and attempt to disable Windows Defender real-time protection.

> **Evidence**: Memory strings: modUAC/modUAC64, modWD/modWD64; base64 (UTF-16) decoding yields 'Windows Defender(OFF)' and 'Administrator: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.EXE'.
> 
> **Source**: `ev-000044`

### 9. Injects into system processes for execution

`T1055` · Confidence **Medium** · Static

The payload contains custom injection and reverse-shell modules, targeting explorer.exe among others, and can execute commands inside system processes.

> **Evidence**: Memory strings: %windir%\SysWOW64\explorer.exe, CUSTOMINJECT/CUSTOMINJECTPATH/MINJECTPATH, rshell/rshell64, TinycallProxy/tinystub.
> 
> **Source**: `ev-000044`

### 10. Encrypted files hide payloads

`T1027.009` · Confidence **Medium** · Static

The SFX ships two high-entropy files, scene-agent.json and asset_eng.idx; the unsigned DLL statically references both filenames, used to decrypt/load follow-up payloads.

> **Evidence**: AsusBusinessIntelligenceCPPLib.dll contains 'scene-agent.json'(0x3029d4) and 'asset_eng.idx'(0x301e8e); file entropy is 7.96 and 6.79 respectively.
> 
> **Source**: `ev-000046` · `ev-000041`

### 11. Masquerades as PDFelement

`T1036.005` · Confidence **High** · Dynamic

The remote-control payload's version information masquerades as Wondershare PDFelement's PdfCreator.exe, lowering user and security-product suspicion.

> **Evidence**: Process metadata: Company=Wondershare, Product=PDFelement, FileDescription=PDF Create Utility, OriginalFileName=PdfCreator, FileVersion=9.1.0.4840.
> 
> **Source**: `ev-000045` · `ev-000042`

### 12. Collects host and display information

`T1082` · Confidence **Medium** · Static

The payload assembles fields such as computer/user/window/monitors in memory, collecting hostname, username, system version, and monitor resolution/refresh rate.

> **Evidence**: Memory strings: computer, user, window, Windows 10, monitors, name/width/height/rate, \\.\DISPLAY1, hostname DESKTOP-7QK4M2P.
> 
> **Source**: `ev-000044`


## IOC (Defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamically Observed" column marks whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above were obtained from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `new-label[.]club` | 3333 | c2 | Static | ⏳ Not observed |
| tcp | `craft[.]ink` | 3333 | c2 | Static | ⏳ Not observed |
| tcp | `works[.]cc` | 3333 | c2 | Static | ⏳ Not observed |
| tcp | `new-dayz[.]cc` | 3333 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%TEMP%\Volt-Synchronizer.exe` (high confidence)
- `%TEMP%\AsusBusinessIntelligenceCPPLib.dll` (high confidence)
- `%TEMP%\scene-agent.json` (high confidence)
- `%TEMP%\asset_eng.idx` (high confidence)
- `C:\ProgramData\core_store_v9_rtm\Volt-Synchronizer.exe` (high confidence)
- `C:\ProgramData\core_store_v9_rtm\AsusBusinessIntelligenceCPPLib.dll` (high confidence)
- `C:\ProgramData\core_store_v9_rtm\msvcp_win.dll` (high confidence)
- `C:\ProgramData\core_store_v9_rtm\ucrtbase.dll` (high confidence)
- `%USERPROFILE%\NeuroA.exe` (context)

**Scheduled tasks**

- `web_node_v3_0` (high confidence)

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `new-label[.]club;craft[.]ink;works[.]cc;new-dayz[.]cc` | Yes | Static |
| `c2_port` | `3333` | Yes | Static |
| `install_path` | `C:\ProgramData\core_store_v9_rtm\Volt-Synchronizer.exe` | Yes | Dynamic |
| `dropped_payload` | `%USERPROFILE%\NeuroA.exe` | Yes | Dynamic |
| `persistence_task` | `web_node_v3_0` | Yes | Dynamic |
| `staging_files` | `scene-agent.json;asset_eng.idx` | Yes | Static |
| `startup_folder` | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` | No | Static |
| `module_list` | `modWD;modUAC;modTask;modCreateProcess;modWriteFile;rshell;TinycallProxy;tinyutilitymodule.dll` | No | Static |
| `masquerade_product` | `Wondershare PDFelement 9.1.0.4840 (PdfCreator)` | No | Dynamic |
| `candidate_campaign_key` | `WafbPUCHjZA5VJFbTSvfd7FtVN7;2aXFHkqzB1Uczx2J2TWFbkKf56Lo` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `new-label[.]club`, `craft[.]ink`, `works[.]cc`, `new-dayz[.]cc` (port 3333); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: Investigate the creation/writes and parent-process chains of `%TEMP%\Volt-Synchronizer.exe`, `%TEMP%\AsusBusinessIntelligenceCPPLib.dll`, `%TEMP%\scene-agent.json` to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: Check the scheduled task `web_node_v3_0` and compare against the host's service/scheduled-task baseline.

> The above is a draft response recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **prone to misinterpretation**; please note them when citing this report.

- Do not judge Volt-Synchronizer.exe itself as malware: it is a validly ASUS-signed host (ASUS Mouse Agent) abused for side-loading.
- Do not call it ransomware or an encryptor: no file encryption, ransom notes, or wallpaper tampering were observed.
- Do not claim browser credentials, wallets, or keystrokes were stolen: no such modules or dynamic data exfiltration were observed.
- Do not claim Windows Defender was actually disabled: the analysis environment baseline already had real-time/behavioral/IOAV protection off, and no payload modification of Defender configuration was observed.
- Do not claim a C2 session was established: only DNS queries and TCP connection attempts were captured, with no complete request/response or command interaction.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | Yes |

**Limitations and pending verification**

1. The C2 side only has DNS queries and TCP connection attempts; no complete session was captured, so the command protocol and exfiltration capability await further verification.
2. The analysis environment baseline already had Windows Defender real-time/behavioral/IOAV protection disabled, so it cannot be determined whether the payload actually performed actions to disable protection.
3. The action command line of the scheduled task web_node_v3_0 was not captured by telemetry; only the creation of the task file and task cache is confirmed.
4. The decryption algorithms for scene-agent.json and asset_eng.idx were not fully recovered; NeuroA.exe was obtained only as a memory image, lacking an on-disk original file hash.
5. Family attribution is based on module naming, fixed install path, scheduled task name, and C2 shape, consistent with public ValleyRAT/Winos characteristics, but lacks vendor YARA/multi-engine cross-confirmation.
6. Module hashes in the memory image may not fully match on-disk file hashes.

## Evidence Index

<details>
<summary>Expand 15 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | SFX outer sha256/md5/sha1/imphash and file size |
| `ev-000010` | Hashing and fingerprinting | Volt-Synchronizer.exe (ASUS Mouse Agent) hashes |
| `ev-000021` | Hashing and fingerprinting | AsusBusinessIntelligenceCPPLib.dll hashes (unsigned) |
| `ev-000031` | Hashing and fingerprinting | 0x790000 NeuroA memory module hashes and Rich header |
| `ev-000041` | evidence.record | 7z SFX configuration, archive manifest, and extracted file hashes/entropy |
| `ev-000042` | evidence.record | Sandbox timeline: process chain, file drops, scheduled task creation |
| `ev-000043` | evidence.record | Network monitoring: new-label[.]club and TCP 3333 connection attempts |
| `ev-000044` | evidence.record | Memory strings: C2/install paths/task name/module names/Base64-decoded strings |
| `ev-000045` | evidence.record | Memory forensics: PE header replacement/patches and PDFelement masquerade metadata |
| `ev-000046` | evidence.record | DLL loading-chain evidence referencing scene-agent.json/asset_eng.idx |
| `ref:0d59c66d1a` | Dynamic analysis platform | Real dynamic sandbox detonation and session artifact archive |
| `telemetry:76fc9b0b` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 145; ETW short-lived process events 3; filtered tool/system noise 22 |
| `etw:76fc9b0b:1232` | Process event monitoring | Short-lived process event: 76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d.exe (pid 1232; MD5=88E9F5B4BE1ABB4E09CE707A27568EC5,SHA256=76FC9B0B7CCB871239633C5F9214A95F31BDBBBB2005CA58E416DDB9021FAB6D,IMPHASH=B5A014D7EEB4C2042897567E1288A095) |
| `etw:76fc9b0b:8188` | Process event monitoring | Short-lived process event: Volt-Synchronizer.exe (pid 8188; MD5=1C521B38BD4862F9F288E7133ED112E3,SHA256=705412D5F1215BE59E24A46AE4E8C6698199E61E0EBEC0F5B9EB658C62A34BF4,IMPHASH=C9439B040D57BC0FF8BF514FA9E4B109) |
| `etw:76fc9b0b:1332` | Process event monitoring | Short-lived process event: Volt-Synchronizer.exe (pid 1332; MD5=1C521B38BD4862F9F288E7133ED112E3,SHA256=705412D5F1215BE59E24A46AE4E8C6698199E61E0EBEC0F5B9EB658C62A34BF4,IMPHASH=C9439B040D57BC0FF8BF514FA9E4B109) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
