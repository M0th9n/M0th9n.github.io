---
title: "Malware Sample Analysis: PliarerexSneshork (PE · exe · 62de3fd6)"
published: 2026-12-01
draft: false
description: "Malicious (low confidence): PliarerexSneshork · injector/spyware · difficulty hard · dynamic sandbox + static decompilation"
tags: ["PliarerexSneshork","injector","spyware","PE"]
family: "PliarerexSneshork"
behaviors: ["injector","spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-PliarerexSneshork-62de3fd6"
---

> [!WARNING]
> **Verdict: Malicious** · Family **PliarerexSneshork** (disputed) · Confidence **low**
> 
> During the dynamic sandbox run, a manually mapped 64-bit PE module appeared in explorer.exe (pid 4128) memory: a MEM_PRIVATE/PAGE_EXECUTE_READWRITE region at 0x8e60000, with the PE header at offset 0xe000, 8 sections in total and no corresponding on-disk file. The payload obtained from memory forensics imports APIs for foreground window, keyboard layout, cursor position and system metrics, and embeds the injection target C:\\Windows\\Explorer.EXE and multiple randomly named ProgramData/Program Files paths; the main program also has TLS callback string decryption, anti-debugging/environment probing, key-state polling and low-level file I/O capabilities. No network outbound from the sample itself was observed within the run window. Overall judged to be malware that delivers a local collection payload via process injection.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **PliarerexSneshork** · _disputed_ |
| Confidence | **low** |
| Behavior class | injector · spyware |
| Difficulty | hard |
| First seen | 2026-12-01 10:44:25 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Inject into Explorer</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Deliver stealing payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Poll key states</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">TLS callback decrypt</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Detect debugger</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9` |
| MD5 | _not recorded_ |
| Size | 969,216 bytes (946.5 KB) |
| Type | PE · `exe` |

## Behavior Analysis

**10** behaviors in total, each with evidence attached; **8** are statically obtained and **2** obtained through dynamic analysis.

### 1. Inject into Explorer

`T1055.002` · Confidence **high** · Dynamic

A manually mapped 64-bit PE module is found inside explorer.exe: private executable memory, 8 sections, no corresponding on-disk file, consistent with PE injection/module hollowing characteristics.

> **Evidence**: Dynamic memory scan: explorer.exe(pid 4128) 0x8e60000 region MEM_PRIVATE/0x40, DLL PE at offset 0xe000; dumped module sha256 b30b2dae…
> 
> **Source**: `ev-000036` · `ev-000025` · `ref:3ef024d3b2`

### 2. Deliver stealing payload

`T1056.001` · Confidence **high** · Dynamic

The injected module imports input/window context APIs such as GetForegroundWindow, GetKeyboardLayout, GetCursorPos, GetSystemMetrics, ScreenToClient, and stores C:\\Windows\\Explorer.EXE in its data section, giving it keystroke and foreground-window collection capability.

> **Evidence**: 8e6e000.dll imports user32!GetForegroundWindow/GetKeyboardLayout/GetCursorPos/GetSystemMetrics/ScreenToClient; .data 0xb6640 holds C:\\Windows\\Explorer.EXE
> 
> **Source**: `ev-000037` · `ev-000036` · `ev-000025`

### 3. Poll key states

`T1056.001` · Confidence **high** · Static

The main module calls GetKeyState and GetAsyncKeyState to poll keyboard state, usable for keystroke collection or anti-analysis environment checks.

> **Evidence**: Cross-references: 0x1400156b9 call [user32!GetKeyState], 0x1400156ef call [user32!GetAsyncKeyState]
> 
> **Source**: `ref:bc94aa2ec4` · `ev-000019`

### 4. TLS callback decryption

`T1027` · Confidence **high** · Static

The TLS callback executes early in process startup and uses a rolling addition/XOR key to restore the .rdata array into TLS storage, hiding strings and configuration.

> **Evidence**: TLS callback 0x14000dc60 calls 0x140016b10; the latter writes rolling-key decryption results to TLS+0x08/0x68/0x88/0x94
> 
> **Source**: `ev-000014` · `ev-000016`

### 5. Detect debugger

`T1622` · Confidence **high** · Static

Imports and calls IsDebuggerPresent, and uses rdtsc timing differences and the cpuid instruction for debug/virtualization environment probing.

> **Evidence**: Static anti-debug scan hits IsDebuggerPresent import, rdtsc timing @rva 74369, cpuid probe @rva 106146
> 
> **Source**: `ref:e8e79df370`

### 6. Probe virtual machine environment

`T1497.001` · Confidence **medium** · Static

The main module calls GlobalMemoryStatusEx, GetSystemInfo, GetVolumeInformationW, GetLogicalDrives, GetProcessHandleCount and other APIs in a concentrated way, collecting environment fingerprints such as memory, CPU, volumes and process count.

> **Evidence**: 0x140015160/0x140015184/0x14001565c/0x1400156da/0x14001517b respectively call the above system information APIs, all located in the same large function 0x14000e19f
> 
> **Source**: `ref:bc94aa2ec4` · `ev-000019`

### 7. Low-level file I/O

`T1106` · Confidence **high** · Static

Wraps file read/write through NtReadFile/NtWriteFile, bypassing regular Win32 file API monitoring.

> **Evidence**: 0x140001801 wraps NtReadFile (with waiting and NTSTATUS handling); 0x14001674e calls NtWriteFile; the payload import table also contains NtReadFile/NtWriteFile
> 
> **Source**: `ev-000020` · `ref:bc94aa2ec4` · `ev-000037`

### 8. Tamper with file timestamps

`T1070.006` · Confidence **medium** · Static

The payload imports SetFileTime and SetFileInformationByHandle, allowing it to modify file timestamps after writing/processing files, giving it anti-forensic capability.

> **Evidence**: 8e6e000.dll imports kernel32!SetFileTime(IAT RVA 0xAE0E0) and kernel32!SetFileInformationByHandle(IAT RVA 0xAE0D0)
> 
> **Source**: `ev-000037` · `ref:744fbc1492`

### 9. Stage collected data

`T1074.001` · Confidence **medium** · Static

The payload embeds multiple randomly named ProgramData/Program Files paths (.dat/.inf/.pdf/.txt); combined with WriteFile/NtWriteFile imports, it is suspected to write collected data to local staging files; no write was directly observed in this run.

> **Evidence**: 8e6e000.dll .rdata embeds C:\\ProgramData\\momentary\\khepaaysauents.dat, C:\\ProgramData\\Go\\iounyuiecs.inf, C:\\ProgramData\\unsurprised\\aionsuys.pdf, C:\\Program Files\\manured\\cleyoiwnal.txt
> 
> **Source**: `ev-000037` · `ref:9e14fc452e`

### 10. Enumerate disk volumes

`T1082` · Confidence **medium** · Static

Calls GetLogicalDrives and GetVolumeInformationW to enumerate local disks and volume information, possibly for selecting collection or delivery targets.

> **Evidence**: 0x1400156da call [kernel32!GetLogicalDrives]; 0x14001565c call [kernel32!GetVolumeInformationW]
> 
> **Source**: `ref:bc94aa2ec4`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason see "Analysis Method and Limitations" at the end).
:::

### Host

**Drop paths**

- `C:\\Windows\\Explorer.EXE`
- `C:\\ProgramData\\momentary\\khepaaysauents.dat`
- `C:\\ProgramData\\Go\\iounyuiecs.inf`
- `C:\\ProgramData\\unsurprised\\aionsuys.pdf`
- `C:\\Program Files\\manured\\cleyoiwnal.txt`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `None found (import table has no winsock/wininet/winhttp, no outbound from the sample itself observed within the run window)` | no | static |
| `injection_target` | `C:\\Windows\\Explorer.EXE` | yes | dynamic |
| `embedded_paths` | `C:\\ProgramData\\momentary\\khepaaysauents.dat; C:\\ProgramData\\Go\\iounyuiecs.inf; C:\\ProgramData\\unsurprised\\aionsuys.pdf; C:\\Program Files\\manured\\cleyoiwnal.txt` | no | static |
| `encryption_algo` | `TEA/XTEA (delta 0x9E3779B9)` | no | static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; please note them when citing this report.

- Do not claim network C2 or data exfiltration: the sample import table has no winsock/wininet/winhttp, network monitoring observed no outbound from the sample itself, and the embedded paths were not dynamically confirmed as callback configuration.
- Do not characterize it as ransomware: no file encryption, bulk extension rewriting, or ransom prompt was observed; the .pdf/.txt/.dat paths are currently only payload-embedded strings.
- Do not assert persistence was established: the telemetry diff shows no new services, scheduled tasks, or registry Run entries.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `b30b2daed83019bdc18106b26d4d5b085a76a05740801e29127043db94612910`) |

**Limitations and pending verification**

1. The payload code is heavily obfuscated (control-flow flattening, TLS string decryption), and the complete configuration and file-write logic could not be recovered.
2. No manual keyboard interaction was performed, and no actual keystroke log was captured; the keystroke collection capability is inferred from imported APIs and embedded window/cursor context APIs.
3. The purpose of the embedded ProgramData/Program Files paths (logs, staging, or decoys) was not observed with actual writes in this run.
4. The injected module comes from a memory dump; sections such as .pdata/.reloc are zero, the static structure is incomplete, and function boundaries may be distorted.
5. Network monitoring uses an isolated fake network, and the sample shows no outbound; an offline or delayed exfiltration design cannot be ruled out.
6. No same-name family could be matched from public intelligence; the family name is self-reported by the sample, and confidence is low.

## Evidence Index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sample sha256=62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9 |
| `ev-000002` | scan.imphash | sample imphash=8ffd4ee5816dfb31ffb711152d24be41 |
| `ev-000013` | Cryptographic constant identification | main module hits TEA/XTEA delta 0x9E3779B9 @ off 0xc06c |
| `ev-000014` | decompile.function | TLS callback 0x14000dc60 calls 0x140016b10 |
| `ev-000016` | decompile.function | 0x140016b10 uses rolling addition/XOR to decrypt the .rdata array into TLS storage |
| `ev-000019` | decompile.function | main logic large function 0x14000e19f, contains control-flow flattening and environment/key-related calls |
| `ev-000020` | decompile.function | 0x140001801 wraps NtReadFile with wait/error handling |
| `ev-000025` | Hash and fingerprint | injected payload dump sha256=b30b2daed83019bdc18106b26d4d5b085a76a05740801e29127043db94612910 |
| `ev-000026` | scan.imphash | injected payload imphash=bac649398de23f9749c1d8dfd32f1d0b |
| `ev-000036` | evidence.record | dynamic memory scan and network monitoring summary: explorer.exe injected PE, isolated fake network shows no sample outbound |
| `ev-000037` | evidence.record | payload import/string/constant analysis: input context APIs, injection target, random paths, TEA constants |
| `ref:3ef024d3b2` | Dynamic analysis platform | dynamic sandbox delivery and memory scan run records |
| `ref:e8e79df370` | unpack.antidebug | IsDebuggerPresent, rdtsc timing, cpuid probe |
| `ref:bc94aa2ec4` | script | main module IAT cross-references: GetAsyncKeyState/GetKeyState, system information, NtWriteFile and other call sites |
| `ref:9e14fc452e` | script | payload .rdata string extraction: embedded ProgramData/Program Files paths |
| `ref:744fbc1492` | Import table parsing | payload import table: SetFileTime/SetFileInformationByHandle/NtWriteFile etc. |
| `telemetry:62de3fd6` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 113; ETW short-lived process events 1; filtered tool/system noise 20 |
| `etw:62de3fd6:2148` | Process event monitoring | Short-lived process event: 62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9.exe (pid 2148; MD5=F245D74A06A6E18E7B859EF068575FCE,SHA256=62DE3FD6BB534264020EF1EDCF4442A38314153E93983EF44E8D055DC1DE97D9,IMPHASH=8FFD4EE5816DFB31FFB711152D24BE41) |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
