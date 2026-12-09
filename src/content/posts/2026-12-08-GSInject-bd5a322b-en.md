---
title: "Malware Sample Analysis: GSInject (PE · dll · bd5a322b)"
listTitle: "GSInject · bd5a322b"
published: 2026-12-08
draft: false
description: "Malicious (medium confidence): GSInject · loader/injector/downloader · difficulty medium · static decompilation (dynamic execution did not yield runtime behavior)"
tags: ["GSInject", "loader", "injector", "downloader", "PE"]
family: "GSInject"
behaviors: ["loader", "injector", "downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Static decompilation (dynamic execution did not yield runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-GSInject-bd5a322b"
---

> [!WARNING]
> **Verdict: Malicious** · Family **GSInject** (doubtful) · Confidence **medium**
> 
> Aliases: GSInject64.dll, GS Ticket Loader, card-key ticket injector
> 
> The sample is a multi-stage PE injector with card-key/machine-code ticket validation: the main module's .data embeds a 32-bit GSInject64.dll, and inside that DLL's .rdata a further 64-bit injector is nested; the injector uses VirtualAllocEx/WriteProcessMemory/CreateRemoteThread to perform reflective PE injection, carries built-in SeDebugPrivilege escalation strings and anti-debug probes, and coordinates around QQ client identifiers. The sample shows no legitimate business use and is judged a malicious loader/injection component.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **GSInject** · aliases GSInject64.dll, GS Ticket Loader, card-key ticket injector · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | loader · injector · downloader |
| Difficulty | medium |
| First seen | 2026-12-08 01:20:54 |
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/bd5a322befaa8090aed586f755099a913cf3014ae24ab2e3b5f20f5fa379d111/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Embedded 64-bit injector module</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Card-key machine-code ticket request</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Reflective injection into remote process</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Elevate debug token privileges</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1134.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Enumerate processes and windows</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `bd5a322befaa8090aed586f755099a913cf3014ae24ab2e3b5f20f5fa379d111` |
| MD5 | _Not recorded_ |
| Size | 778,240 bytes (760.0 KB) |
| Type | PE · `dll` |
| IMPHASH | `65410b8edda75152677b863e80daea71` |
| TLSH | `T1DEF46B63A39184F5E42741B861F20A36AA35BA301F6687FBD7C0CDB44D722A25F3674D` |
| Compile time | 2026-10-23 13:17:35 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.63 (`.reloc`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence, and all are statically available.

### 1. Embedded 64-bit injector module

`T1027.009` · Confidence **high** · Static

The main module's .data carries a complete PE32 DLL (internal name GSInject64.dll, exporting 8 GS_* functions), and inside that DLL's .rdata a PE32+ injector is nested; the x64 module imports VirtualAllocEx, WriteProcessMemory, and CreateRemoteThread, forming a two-stage drop-and-injection structure.

> **Evidence**: File offsets 0x63828 (x86 GSInject64.dll) and 0x7a5c8 (x64 injector); export table GS_Inject..GS_TicketVersion; both PE headers can be parsed within the main module's .data
> 
> **Source**: `ref:acfa5eb861` · `ref:1769f76445` · `ref:ab4ff93346` · `ref:8b41790589`

### 2. Card-key machine-code ticket request

`T1071.001` · Confidence **high** · Static

GS_ReportHost and GS_TakeTicket3 use WinHTTP to POST the card/mc/ts/r/sig parameters to a ticket server specified at runtime, read up to 2MB of response data, and further parse the hex module, offset, length, and checksum values.

> **Evidence**: VA 0x100024f0 / 0x100028d0 call WinHttpOpen, WinHttpOpenRequest, WinHttpSendRequest, WinHttpReadData; the format string card=%s&mc=%s&ts=%u&r=%08X&sig=%s is at file offset 0x41b48
> 
> **Source**: `ref:f1dbd80ca9` · `ref:f3317caba5` · `ref:eb88adc8b7` · `ref:7c3038d553`

### 3. Reflective injection into a remote process

`T1055` · Confidence **high** · Static

The x64 module's FUN_140003220 validates the target image's MZ/PE headers, allocates memory per section with VirtualAllocEx and writes the image and section data with WriteProcessMemory, then writes a bootstrap stub and executes it via CreateRemoteThread, finally calling the mapped entry point—a typical reflective PE injection.

> **Evidence**: VA 0x140003220: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, VirtualFreeEx; the import table contains CreateRemoteThread/VirtualAllocEx/WriteProcessMemory
> 
> **Source**: `ref:24cacbad09` · `ref:52a1686de6`

### 4. Elevate debug token privileges

`T1134.001` · Confidence **medium** · Static

The x64 module embeds OpenProcessToken, LookupPrivilegeValueW, AdjustTokenPrivileges, and the SeDebugPrivilege string, indicating that before injection it adjusts its own token to obtain debug privilege, thereby opening protected target processes.

> **Evidence**: x64 module .rdata file offsets 0x1b038-0x1b0a8: OpenProcessToken / LookupPrivilegeValueW / AdjustTokenPrivileges / SeDebugPrivilege
> 
> **Source**: `ref:9fbc498c01`

### 5. Enumerate processes and windows

`T1057` · Confidence **high** · Static

The main module imports and calls Process32First/Process32Next, CreateToolhelp32Snapshot, WTSEnumerateProcessesW, OpenProcess, GetWindowTextA, GetClassNameA and similar interfaces, capable of enumerating sessions, processes, and windows to locate injection targets or judge the runtime environment.

> **Evidence**: pe_imports: Process32First/Process32Next, CreateToolhelp32Snapshot, WTSEnumerateProcessesW, OpenProcess, GetWindowTextA, GetClassNameA
> 
> **Source**: `ref:9446a14201`

### 6. Decrypt built-in strings

`T1027` · Confidence **high** · Static

FUN_100018bb applies a per-byte transform to multiple ciphertext segments in .data (7 consecutive segments starting at 0x62485) and rebuilds plaintext on the heap, hiding comparison strings, paths, and module names; the exported functions then use this plaintext for input matching.

> **Evidence**: VA 0x100018bb calls FUN_10001b43 for the per-byte transform; ciphertext table at 0x62485, 0x62493, 0x6249e, 0x624a9, 0x624b4, 0x624bf, 0x624ca
> 
> **Source**: `ref:f11c7e22a8` · `ref:a8d6e795d0`

### 7. Drop and execute in the temp directory

`T1105` · Confidence **high** · Static

The 32-bit GS_Inject uses paths such as '....\TemporaryFile' under %TEMP%, maps the embedded component via CreateFileMapping/MapViewOfFile and launches it with CreateProcessW, then waits 60 seconds before releasing the mapping and handle.

> **Evidence**: VA 0x10001760 GS_Inject: CreateFileMapping, MapViewOfFile, CreateProcessW, WaitForSingleObject; path strings around module file offset 0x954b0
> 
> **Source**: `ref:93e61e83a3` · `ref:eb88adc8b7` · `ref:5d6a517c4a`

### 8. Clean up temporary DLL files

`T1070.004` · Confidence **high** · Static

The x64 module's FUN_140001010 enumerates the specified directory, matches by file size and an all-lowercase .dll suffix, and deletes matches with DeleteFileW, clearing temporary DLLs left by the drop or injection process.

> **Evidence**: VA 0x140001010: FindFirstFileW/FindNextFileW/FindClose + DeleteFileW; the filename suffix check requires .dll with main characters limited to lowercase letters/digits
> 
> **Source**: `ref:078b0faae1`

### 9. Anti-debugging and virtualization probing

`T1622` · Confidence **medium** · Static

The main module's .text and .smd sections contain 5 instances of rdtsc timing checks and cpuid probes, and it imports IsDebuggerPresent and SetUnhandledExceptionFilter, giving it anti-debugging and VM/sandbox identification capability.

> **Evidence**: RVA 0x1331 and 0xC7366 (rdtsc), 0x2860 and 0xC62E2 (cpuid), 0x26016 (PEB fs:[0x30])
> 
> **Source**: `ref:85f5b737ce` · `ref:9446a14201`

### 10. Coordinate with the QQ client mutex

`T1057` · Confidence **medium** · Static

The main module's .data embeds 'qq.exe', 'QQ_Exit_Info_Mutex_', and a fixed GUID, and imports CreateMutexA/OpenEventA/CreateWaitableTimerA, indicating it coordinates around the QQ client's presence and exit state.

> **Evidence**: File offset 0x62da8 is qq.exe, 0x62de0 is QQ_Exit_Info_Mutex_, and from 0x62e10 is the GUID {E29FFD8F-0283-4772-834A-39F840A38C3E}; CreateMutexA/OpenEventA are in the import table
> 
> **Source**: `ref:b72d799901` · `ref:9446a14201`

### 11. Collect host machine code

`T1082` · Confidence **medium** · Static

The mc parameter in the ticket request is computed from the process ID, TickCount, and host/volume information (FUN_1000a542, GetCurrentProcessId) for machine binding and license validation.

> **Evidence**: VA 0x100024f0 / 0x100028d0 call GetCurrentProcessId, GetTickCount64, and FUN_1000a542; the request format string contains mc=%s
> 
> **Source**: `ref:f1dbd80ca9` · `ref:7c3038d553`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `QQ_Exit_Info_Mutex_` (high confidence)

**Drop paths**

- `%TEMP%\....\TemporaryFile` (high confidence)
- `%TEMP%\TemporaryFile` (high confidence)
- `%TEMP%\TemporaryFile\TemporaryFile` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `-` | No | Static |
| `ticket_server_url` | `runtime-provided by host via GS_TicketServer; no hardcoded host in sample` | No | Static |
| `auth_request_format` | `card=%s&mc=%s&ts=%u&r=%08X&sig=%s` | Yes | Static |
| `injector_dll` | `GSInject64.dll` | Yes | Static |
| `target_process` | `qq.exe` | No | Static |
| `mutex` | `QQ_Exit_Info_Mutex_` | No | Static |
| `temp_paths` | `%TEMP%\....\TemporaryFile; %TEMP%\TemporaryFile; %TEMP%\TemporaryFile\TemporaryFile` | No | Static |
| `encryption_algo` | `custom per-byte transform with MD5/TEA constants present` | No | Static |
| `injection_capability` | `VirtualAllocEx + WriteProcessMemory + CreateRemoteThread` | Yes | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writing of `%TEMP%\....\TemporaryFile`, `%TEMP%\TemporaryFile`, and `%TEMP%\TemporaryFile\TemporaryFile` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Detection clue**: use the mutex `QQ_Exit_Info_Mutex_` as a process/memory scanning signature.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not judge it as financial data theft merely because of the card/mc parameters; these fields are card-key and machine-code licensing parameters, and no bank card, payment, or browser credential reading was found.
- No successful outbound connection or data return was observed, so do not claim an established C2 session exists; the ticket server address is passed in by the host at runtime, and the sample contains no hardcoded domain or IP.
- The sample is a DLL; this dynamic sandbox triggered it as an executable and no sample process formed, so do not claim injection or persistence was completed in a real environment.
- Do not take the .smd section as a known packer or VM protection; packer detection did not hit, and the section may be custom code/data that needs further analysis.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is a DLL; the dynamic sandbox triggered it as an executable and produced no sample process, so the sample's own network, injection, or file behavior was not obtained; reproduced=false.
2. The C2/ticket server address is passed in at runtime by the host via GS_TicketServer, and no hardcoded domain or IP was found in the sample, so c2 is empty and static analysis cannot provide a concrete host.
3. The actual GS ticket request parameters (card/mc/sig) and the server response content were not obtained, so the specific purpose of the delivered module cannot be confirmed.
4. The x64 module's token-escalation call chain and the QQ mutex usage sites are mainly inferred from strings, imports, and adjacent logic, not confirmed by decompiling each item.
5. Parts of the .smd section and .data are custom-encoded and were not fully recovered; packer detection reported no packing, but custom protection cannot be ruled out.
6. The dynamic sandbox network log contains only system baseline traffic, with no sample-related connections, and cannot be used as evidence that C2 communicated.

## Evidence Index

<details>
<summary>Expand 11 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000055` | evidence.record | Extracted the x86 GSInject64.dll and the embedded x64 injector from the main module's .data by PE headers, recording offsets and SHA-256. |
| `ev-000047` | String extraction | Main module string scan: QQ_Exit_Info_Mutex_, GUID, SeDebugPrivilege, injection-related API names. |
| `ev-000053` | String extraction | Main module 0x62d80 fragments: qq.exe, QQ_Exit_Info_Mutex_, GUID. |
| `ev-000054` | String extraction | 32-bit module 0x41b00 fragments: card=%s&mc=%s&ts=%u&r=%08X&sig=%s, hxxps://, &cap=3, &pid=%u. |
| `ev-000032` | decompile.function | GS_ReportHost inner FUN_100024f0: builds the ticket request and POSTs/reads the response via WinHTTP. |
| `ev-000033` | decompile.function | GS_TakeTicket3 inner FUN_100028d0: reads up to 2MB of response and parses module/length/checksum. |
| `ev-000040` | decompile.function | x64 FUN_140003220: reflective injection via VirtualAllocEx/WriteProcessMemory/CreateRemoteThread. |
| `ev-000039` | decompile.function | x64 FUN_140001010: deletes temporary files by size and lowercase .dll suffix. |
| `ev-000036` | decompile.function | FUN_100018bb: recovers plaintext strings from .data ciphertext by per-byte transform. |
| `ev-000030` | decompile.function | GS_Inject: maps the embedded component and launches it via CreateProcessW. |
| `telemetry:bd5a322b` | Dynamic telemetry | Dynamic telemetry recorded: 103 process/file events from the monitoring component; 24 tool/system noise events filtered |

</details>

---

_This report's sample is not public; IOCs are defanged and are for security research only._
