---
title: "Malware Sample Analysis: WannaCry (PE · dll · 4cb6ed1c)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: high): WannaCry · dropper/ransomware · difficulty medium · dynamic sandbox + static decompilation"
tags: ["WannaCry","dropper","ransomware","PE"]
family: "WannaCry"
behaviors: ["dropper","ransomware"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-WannaCry-4cb6ed1c"
---

> [!WARNING]
> **Verdict: malicious** · Family **WannaCry** · Confidence **high**
> 
> Aliases: WanaCrypt0r 2.0, WanaCrypt, WCry, WannaCrypt, WCrypt
> 
> This DLL exports PlayGame; when run, it drops the executable inside resource W (type 101, 5.2MB) to disk as "C:\%s\%s"→"C:\WINDOWS\mssecsvc.exe" and immediately executes it via CreateProcessA (confirmed by static decompilation/disassembly). The extracted embedded payload runs for real in an isolated sandbox: it installs the autostart service "Microsoft Security Center (2.0) Service" (service key mssecsvc2.0, ImagePath pointing to itself with -m security), writes C:\Windows\tasksche.exe to disk and launches it with "C:\WINDOWS\tasksche.exe /i"; its resources contain ransom notes .wnry in 28 languages, the s.wnry encrypted archive and the WNACRY! marker. Overall this is a WannaCry-family dropper/loader component, with clear destructive and ransomware intent.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **WannaCry** · Aliases WanaCrypt0r 2.0, WanaCrypt, WCry, WannaCrypt, WCrypt |
| Confidence | **high** |
| Behavior class | dropper · ransomware |
| Difficulty | medium |
| First seen | 2026-11-27 05:18:06 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/4cb6ed1cec23d867519052a90c1518f96bffa6ce1a7dd2f418dd90e51de615e0/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drops embedded ransomware payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Launches the dropped payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Installs fake security service</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Restarts itself in service mode</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Drops and launches tasksche</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `4cb6ed1cec23d867519052a90c1518f96bffa6ce1a7dd2f418dd90e51de615e0` |
| MD5 | _Not recorded_ |
| Size | 5,267,459 bytes (5.0 MB) |
| Type | PE · `dll` |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence; **5** are statically available and **3** were obtained through dynamic analysis.

### 1. Drops embedded ransomware payload

`T1027` · Confidence **high** · Static

The exported function PlayGame first uses sprintf to build "C:\WINDOWS\mssecsvc.exe", then FindResourceA(type 101, name "W")/LoadResource/LockResource/SizeofResource to extract the embedded 5.2MB executable, creates the file with GENERIC_WRITE, writes it with WriteFile and calls CloseHandle.

> **Evidence**: 0x10001114 PlayGame→sprintf("C:\\%s\\%s","WINDOWS","mssecsvc.exe"); 0x10001134 FindResourceA / 0x1000114D LoadResource / 0x1000115C LockResource / 0x10001173 CreateFileA / 0x1000118E WriteFile; resource directory /W/101/1033 rva 0x4060 size 5242880
> 
> **Source**: `ref:0d1e7e4bd5` · `ref:9c7efb438e` · `ref:8e3475edd8` · `ref:aecdc6638a` · `ref:c55813a323` · `ref:d01f76c60a` · `ev-000014`

### 2. Launches the dropped payload

`T1106` · Confidence **high** · Static

After a successful drop, the same exported function calls CreateProcessA to start C:\WINDOWS\mssecsvc.exe, with STARTUPINFO set to 0x44 bytes, dwFlags=1 (STARTF_USESHOWWINDOW), wShowWindow=0, and creation flags 0x08000000 (CREATE_NO_WINDOW) for windowless execution.

> **Evidence**: 0x100011B1 call [0x1000201c]=CreateProcessA; 0x100010C8 mov dword [ebp-0x54],0x44; 0x100010DA push 0x8000000; 0x100010E4 mov dword [ebp-0x28],0x81
> 
> **Source**: `ref:7fe36078eb` · `ref:f103118146` · `ref:8e3475edd8`

### 3. Installs fake security service

`T1543.003` · Confidence **high** · Dynamic

After the embedded payload runs, it creates a service at HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0 via OpenSCManagerA/CreateServiceA, display name "Microsoft Security Center (2.0) Service", ImagePath "<itself> -m security", Start=2 (automatic start), account LocalSystem; the system log records service installation event 7045.

> **Evidence**: dynamic event 7045 + registry writes HKLM\System\CurrentControlSet\Services\mssecsvc2.0\ImagePath="...\<sample>.exe -m security", \Start=DWORD(0x00000002); static imports OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA (iat_rva 0x9ff0-0xa018 range)
> 
> **Source**: `ref:7d3653f369` · `ref:524916fcf8` · `ref:a35d18e51b` · `ref:27de7a14ed` · `ref:2105328947`

### 4. Restarts itself in service mode

`T1543.003` · Confidence **high** · Dynamic

The service controller launches the same executable as "<itself> -m security" (parent process services.exe); the command line carries -m security to take the service branch; within this analysis window the process was launched repeatedly by the service manager 3 times, accompanied by abnormal exits (WER reports).

> **Evidence**: dynamic process events: Image=<sample>.exe, CommandLine="... -m security", ParentImage=C:\Windows\System32\services.exe; the same image appears as 4 PIDs in the window (1360 first, 5000/5916/6072 service launches)
> 
> **Source**: `ref:415a2e7f3e` · `ref:7d3653f369` · `ref:2105328947`

### 5. Drops and launches tasksche

`T1106` · Confidence **high** · Dynamic

The embedded payload writes a file at C:\Windows\tasksche.exe (creator is sample PID 1360), then creates a child process "C:\WINDOWS\tasksche.exe /i" (mixed-case full path, /i is an install-style parameter), entering the ransomware component deployment phase.

> **Evidence**: dynamic events: File created TargetFilename=C:\Windows\tasksche.exe (Image=<sample>.exe, PID 1360); Process Create Image=C:\Windows\tasksche.exe CommandLine="C:\WINDOWS\tasksche.exe /i" IntegrityLevel=High
> 
> **Source**: `ref:415a2e7f3e` · `ref:7d3653f369` · `ref:adcce7a91b`

### 6. Built-in encrypted archive

`T1027` · Confidence **high** · Static

The embedded payload's .rsrc holds a ZipCrypto-encrypted archive with entries b.wnry, c.wnry, msg/m_*.wnry (28 languages), r.wnry, s.wnry; the same section contains the password string WNcry@2ol7 and the ransom marker WANACRY!, used to drop the ransom UI and file-encryption components.

> **Evidence**: 0x312fc "mssecsvc2.0"; 0x415d0 "WNcry@2ol7"; 0x40c20 "WANACRY!"; zip local file header chain 0x42194(b.wnry)…0x860fc(s.wnry), flags=0x1 method=8
> 
> **Source**: `ref:adcce7a91b` · `ref:f2ce21e695` · `ref:8b9c7589d3` · `ev-000015`

### 7. Bundled multilingual ransom texts

`T1486` · Confidence **medium** · Static

The encrypted archive contains ransom note files in 28 languages (msg/m_bulgarian.wnry … msg/m_vietnamese.wnry) plus b.wnry (1.44MB bitmap), c.wnry (780-byte configuration) and r.wnry (ransom note template), indicating global targeting and readiness to display the ransom UI.

> **Evidence**: zip entries csz/usz: b.wnry 14164/1440054, c.wnry 177/780, r.wnry 484/864, s.wnry 3009375/3038286; 28 msg/m_*.wnry entries
> 
> **Source**: `ref:8b9c7589d3` · `ev-000015`

### 8. Built-in SMB propagation code traces

`T1210` · Confidence **medium** · Static

The embedded payload contains SMB session negotiation/pipe-related strings (PC NETWORK PROGRAM 1.0, LANMAN2.1, NT LM 0.12, \\%s\IPC$, \PIPE\, __TREEID__PLACEHOLDER__) and imports raw socket and network adapter information APIs, giving it intranet SMB lateral movement capability; no port 445 traffic was observed in this window.

> **Evidence**: strings 0x312b8 "\\%s\IPC$", 0x2e53b "\PIPE\", 0x2e41d "NT LM 0.12"; imports WS2_32 raw sockets (ordinal 23/4/19/16/3/115) and iphlpapi GetAdaptersInfo
> 
> **Source**: `ref:2105328947` · `ref:27de7a14ed` · `ref:95a32a7e15`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end of this report).
:::

### Host

**Drop paths**

- `C:\WINDOWS\mssecsvc.exe`
- `C:\WINDOWS\tasksche.exe`
- `C:\%s\qeriuwjhrf`

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0\ImagePath`
- `HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0\Start`

**Service**

- `mssecsvc2.0 (display name Microsoft Security Center (2.0) Service, automatic start, LocalSystem)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `service_name` | `mssecsvc2.0` | Yes | Dynamic |
| `service_display_name` | `Microsoft Security Center (2.0) Service` | Yes | Dynamic |
| `service_image_path` | `<sample>.exe -m security` | Yes | Dynamic |
| `dropped_payload_path` | `C:\WINDOWS\mssecsvc.exe` | Yes | Static |
| `stage2_path` | `C:\WINDOWS\tasksche.exe (command line /i)` | Yes | Dynamic |
| `marker_file` | `C:\%s\qeriuwjhrf` | No | Static |
| `zip_password` | `WNcry@2ol7` | No | Static |
| `encryption_algo` | `Payload uses system crypto APIs (CryptAcquireContextA/CryptGenRandom) to generate keys; the concrete file encryption algorithm resides in the inner encrypted archive and was not confirmed by decryption` | No | Static |
| `killswitch_url` | `-` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assert that this DLL itself encrypts user files just because it imports CryptAcquireContextA/CryptGenRandom from ADVAPI32: file encryption is performed by the tasksche/ransomware component it drops and launches, and this sample is only responsible for delivery and execution.
- Do not take the SMB-related strings directly as lateral movement that has already occurred: no port 445 traffic or successful exploitation was observed in this window.
- Do not treat system traffic such as Windows Update/Edge seen in network monitoring as sample C2; the sample process did not initiate any outbound session.
- Do not claim a C2 domain or kill-switch URL was found: no plaintext URL/domain was found in this sample, and no sample-initiated requests occurred at runtime.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample itself is a DLL; dropping it as a standalone process in the sandbox produced no processes at all (the mssecsvc.exe drop was not observed), so that step has only static decompilation evidence; the dynamic behavior comes from executing in an isolated sandbox the mssecsvc.exe extracted from this DLL's resources.
2. The inner encrypted archive was not decrypted (the outer archive password is not WNcry@2ol7, which is used for the inner s.wnry), so .WNCRY file encryption, the Tor payment page and the .wnry configuration contents are all unconfirmed; only a static resource inventory exists.
3. No plaintext kill-switch domain/URL was found in this sample, and no outbound requests from the sample process were observed; whether a removed or encoded domain exists cannot be confirmed.
4. Within the dynamic window all 4 mssecsvc processes exited abnormally (WER reports), tasksche.exe produced no child processes, and ransomware encryption did not complete in the window, so no ransom note was observed dropped and no files were observed encrypted.
5. SMB lateral movement is only seen as static strings and related imports; no actual 445 connections or exploit traffic were observed.

## Evidence Index

<details>
<summary>Expand 30 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:b9f2e37317` | Sample triage | sha256/imphash/section table and entropy: 5 sections, .rsrc 5.24MB (entropy 6.43), packing.score=0, 1 export |
| `ref:e12fec4fd8` | PE structure parsing | PE32 i386 DLL, ImageBase 0x10000000, RESOURCE directory rva 0x4000 size 0x500060, entry rva 0x11E9 |
| `ref:aecdc6638a` | pe.exports | dll_name=launcher.dll, sole export PlayGame @ rva 0x1114 |
| `ref:f103118146` | Import table parsing | Only KERNEL32/MSVCRT: FindResourceA/LoadResource/LockResource/SizeofResource/CreateFileA/WriteFile/CreateProcessA/sprintf |
| `ref:0d1e7e4bd5` | disasm.function | PlayGame disassembly: sprintf builds the path→0x1016 drop→0x10AB CreateProcess |
| `ref:8e3475edd8` | decompile.function | Ghidra pseudocode: PlayGame calls sprintf("C:\\%s\\%s","WINDOWS","mssecsvc.exe") then calls two sub-functions in sequence |
| `ref:9c7efb438e` | disasm.function | 0x1016: FindResourceA/LoadResource/LockResource/SizeofResource/CreateFileA(0x40000000)/WriteFile/CloseHandle |
| `ref:7fe36078eb` | disasm.function | 0x10AB: builds STARTUPINFO(0x44, flags=1, show=0) and 0x08000000, then CreateProcessA |
| `ref:d01f76c60a` | String extraction | String hits "C:\\%s\\%s", "WINDOWS", "mssecsvc.exe", launcher.dll/PlayGame |
| `ref:c55813a323` | Script (resource directory parsing) | DLL resource directory only /W/101/1033, rva 0x4060 size 5242880 |
| `ref:8ebbfdec63` | Script (payload extraction) | Extracted the embedded PE as stage1_mssecsvc.exe, sha256=5176465e…69e954 |
| `ev-000014` | evidence.record | Payload extraction result registration (self-reported) |
| `ref:d5cd9e5f05` | PE structure parsing | Embedded payload PE32 i386, entry 0x9A16, .rsrc 3.5MB writable and executable, imports 7 DLLs |
| `ref:27de7a14ed` | Import table parsing | Embedded payload imports ADVAPI32 service APIs, CryptGenRandom/CryptAcquireContextA, WININET, WS2_32 raw sockets, iphlpapi |
| `ref:adcce7a91b` | Script (string search) | Hits mssecsvc2.0, tasksche.exe, TaskStart, icacls, attrib +h, WNcry@2ol7, WANACRY! |
| `ref:2105328947` | Script (string search) | Hits the service display name, -m security, C:\%s\qeriuwjhrf, IPC$/PIPE/NT LM 0.12 and other SMB strings |
| `ref:f2ce21e695` | Script (resource/zip parsing) | R/1831/1033 rva 0x3100a4 size 3514368; the local file header chain gives b.wnry…s.wnry |
| `ref:8b9c7589d3` | Script (zip entry walk) | 29 local file headers, all flags=0x1 method=8 (ZipCrypto+deflate) |
| `ev-000015` | evidence.record | zip entries and key strings registration (self-reported) |
| `ref:ed7eb1bf6d` | dyn.run | Emulation only executed DllMain initialization (malloc/_initterm); the export function was not triggered |
| `ref:8b74dc7ebc` | Dynamic analysis platform | DLL dropped alone: 0 candidate processes, no drops to disk, rolled back |
| `ref:7d3653f369` | Dynamic analysis platform | Embedded payload detonation: 1 candidate process, 2 memory dumps, complete timeline |
| `ref:18b2854db8` | Script (artifact inventory) | Dynamic artifacts include timeline, network-monitoring log, telemetry and memory dumps |
| `ref:524916fcf8` | Script (telemetry parsing) | Service table shows mssecsvc2.0 (ImagePath=-m security, Start=2); event 7045 records service installation |
| `ref:a35d18e51b` | Script (telemetry parsing) | Registry writes to Services\mssecsvc2.0\ImagePath and \Start; tasksche.exe process and file creation events |
| `ref:415a2e7f3e` | Script (telemetry parsing) | Process timeline: sample→services.exe launches -m security (3 times)→C:\WINDOWS\tasksche.exe /i |
| `ref:95a32a7e15` | Script (network monitoring parsing) | The window contains only system update/Edge domains, no DNS/TCP initiated by the sample process |
| `ref:dac409fe98` | Script (artifact reading) | Read of the first process in the timeline, the memory dump summary and the network-monitoring log |
| `ref:8e6b770b73` | Script (telemetry structure) | Telemetry includes Run key, services, certificates and event collections, usable for differential confirmation of registry/service changes |
| `telemetry:4cb6ed1c` | Dynamic telemetry | Dynamic telemetry recorded: 93 monitoring-component process/file events; 22 tool/system noise events filtered |

</details>

---

_The sample in this report is not public, IOCs have been defanged, and this is for security research only._
