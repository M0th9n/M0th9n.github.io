---
title: "Malware Sample Analysis: Unclassified loader/stealer (PE · exe · b024ddd7)"
published: 2026-11-29
draft: false
description: "Malicious (low confidence): Unclassified loader/stealer · loader/stealer · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader","stealer","PE"]
behaviors: ["loader","stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-Unclassified-loader-stealer-b024ddd7"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unclassified loader/stealer** (uncertain) · Confidence **low**
> 
> Alias: API-hashing GUI loader
> 
> The sample is a 64-bit Windows GUI program. Static decompilation confirms it implements a loader framework that walks the PE export table by name hash to dynamically resolve APIs (the resolver is at 0x3452C, hash algorithm h=0xF77D4A1B; h=h*0x8C4907+c; h^=0xF5692C01), and through this framework hides references to sensitive APIs such as file read/write/delete, process enumeration and termination, registry reads, HTTP requests, and child process creation; strings are stored as an object table decrypted in place at runtime (memory forensics confirmed ".dll" and "kernel32.dll" were decrypted); it also contains anti-analysis code for rdtsc timing and cpuid probing. Combined capabilities and stealth techniques indicate a malicious loader/stealer program. No outbound connections, drops, or injection were observed in the dynamic window, so the confidence was not raised higher.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **Unclassified loader/stealer** · alias API-hashing GUI loader · _uncertain_ |
| Confidence | **low** |
| Behavior class | loader · stealer |
| Difficulty | hard |
| First seen | 2026-11-29 08:13:29 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Runtime string decryption</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Hash-resolved hidden API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">rdtsc &amp; cpuid anti-analysis</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Built-in HTTP requests</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">File read/write and delete</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3` |
| MD5 | _not recorded_ |
| Size | 440,320 bytes (430.0 KB) |
| Type | PE · `exe` |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **8** are static and **3** were obtained through dynamic analysis.

### 1. Runtime string table decryption

`T1027` · Confidence **high** · Dynamic

About 22 seconds after the process started, the 5-byte ciphertext at RVA 0x5D00C in .data was decrypted in place to ".dll", and the 13-byte ciphertext at RVA 0x5D050 was decrypted to "kernel32.dll", indicating string objects are decrypted on demand.

> **Evidence**: byte-by-byte comparison of memory dump and disk image: 0x5D00C ae4c31f60a -> 2e646c6c00; 0x5D050 -> 6b65726e656c33322e646c6c00
> 
> **Source**: `ev-000018` · `ref:95ac64fe86`

### 2. Hash-resolved hidden APIs

`T1027` · Confidence **high** · Static

At each sensitive call site, a 32-bit name hash is first used to look up the function pointer in the module export table via 0x3452C and cache it, then the call is made indirectly; the static import table therefore retains only a few GUI/CRT functions.

> **Evidence**: 0x3452C walks IMAGE_EXPORT_DIRECTORY; 0x35281 mov edx,0xA5EF9064(=CloseHandle) call 0x344F0; 0x19DCC mov edx,0xA034A4E1(=SHGetKnownFolderPath)
> 
> **Source**: `ev-000017` · `ev-000013`

### 3. rdtsc and cpuid anti-analysis

`T1497.001` · Confidence **medium** · Static

The code contains rdtsc timing-gap measurement and cpuid virtual machine/debugger probing.

> **Evidence**: unpack.antidebug: rdtsc @RVA 0x2F4ED; cpuid @RVA 0x5E8C
> 
> **Source**: `ref:d46261e2a1`

### 4. Built-in HTTP request capability

`T1071.001` · Confidence **medium** · Static

The code contains hash-resolved wrappers for InternetOpenA/InternetOpenUrlA/HttpSendRequestA/InternetReadFile/InternetCloseHandle, with code paths for HTTP download or exfiltration.

> **Evidence**: InternetOpenA=0x? (hash hit; resolver wrappers at 0x372F0, 0x37381, 0x37111, 0x3741D)
> 
> **Source**: `ev-000017`

### 5. File read/write and deletion

`T1105` · Confidence **medium** · Static

Hash-resolved wrappers exist for CreateFileW/WriteFile/ReadFile/DeleteFileW/FindFirstFileW/FindNextFileW/CreateDirectoryW, providing file drop, enumeration, and cleanup capabilities.

> **Evidence**: hash hits at 0x35495(CreateFileW), 0x388FD(WriteFile), 0x3797D(ReadFile), 0x35B35(DeleteFileW)
> 
> **Source**: `ev-000017`

### 6. Process enumeration and termination

`T1057` · Confidence **medium** · Static

Hash-resolved wrappers exist for CreateToolhelp32Snapshot/Process32FirstW/Process32NextW/OpenProcess/TerminateProcess, usable to discover and terminate target processes.

> **Evidence**: hash hits at 0x35768, 0x37851, 0x378B5, 0x28024(OpenProcess), 0x38480(TerminateProcess)
> 
> **Source**: `ev-000017`

### 7. Registry reads

`T1012` · Confidence **medium** · Static

Hash-resolved wrappers exist for RegOpenKeyExW/RegQueryValueExW/RegCloseKey, allowing reads of registry configuration or credential-related key values.

> **Evidence**: hash hits at 0x37C32, 0x37CBA, 0x379F3
> 
> **Source**: `ev-000017`

### 8. Child process creation

`T1106` · Confidence **medium** · Static

A hash-resolved wrapper exists for CreateProcessW, providing the ability to launch external programs.

> **Evidence**: hash hit at 0x355A9 (CreateProcessW)
> 
> **Source**: `ev-000017`

### 9. Provides GUI windows and text controls

`T1036` · Confidence **high** · Static

Static imports from USER32/GDI32/SHELL32 cover window, dialog, menu, caret, font, and icon interfaces; the program uses the Windows GUI subsystem and can display an interface as a carrier.

> **Evidence**: pe_imports: DialogBoxParamW/CreateWindowExW/CreateCaret/ScrollWindow/CreateFontW/ExtractIconExW; subsystem=WINDOWS_GUI
> 
> **Source**: `ref:105d0ddf21` · `ref:f470fee146`

### 10. No network stack loaded at runtime

`T1071.001` · Confidence **high** · Dynamic

During its run the process loaded only ntdll/kernel32/KERNELBASE/apphelp/user32/win32u/gdi32/gdi32full/msvcp_win/ucrtbase/shell32/imm32, did not load ws2_32/wininet/winhttp, and network monitoring recorded no connections for the process.

> **Evidence**: 13 items in the memory dump module list; no network events during the process lifetime
> 
> **Source**: `ref:95ac64fe86`

### 11. No injection or drop signs

`T1055` · Confidence **high** · Dynamic

A memory scan of the process found no replaced/injected modules (0 suspicious items), and system process and file events contain no child processes or dropped files created by this process.

> **Evidence**: memory scan Total suspicious=0; no child processes in the timeline; no file/registry writes for this PID in telemetry
> 
> **Source**: `ref:95ac64fe86`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `string_storage` | `in-place encrypted string objects in .data, decrypted on demand` | yes | Dynamic |
| `api_resolution` | `PE export resolution by name hash (0x3452C); h=0xF77D4A1B; h=h*0x8C4907+c; h^=0xF5692C01` | yes | Static |
| `anti_analysis` | `rdtsc timing check (RVA 0x2F4ED) + cpuid probe (RVA 0x5E8C)` | no | Static |
| `c2_hosts` | `-` | yes | Static |
| `encryption_algo` | `-` | no | Static |
| `install_path` | `-` | no | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- It cannot be classified as ransomware: no file encryption loop, ransom note text, or related extension strings were found.
- It cannot be asserted that a real C2 address exists or that outbound communication occurred: no network library was loaded in the dynamic window, there were no HTTP/DNS sessions, and network monitoring has no record of this process.
- It cannot be asserted that browser credential theft was completed: no plaintext evidence such as browser database paths/SQLite queries was obtained; the related capability is only API references.
- It cannot be asserted that process injection was performed: the memory scan found no injected modules, and hashes for WriteProcessMemory/CreateRemoteThread were not hit.
- It cannot be asserted that persistence exists: no Run key, service, or scheduled task writes were seen.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and Pending Verification**

1. No C2, file drops, registry writes, or child processes were observed in the dynamic window; concrete values for c2/host_ioc cannot be given.
2. The string table is decrypted only when used; this time only two plaintext entries, ".dll" and "kernel32.dll", were obtained, the remaining entries are still ciphertext, and the configuration and family traits cannot be recovered.
3. The API capabilities come from static matching of hash-resolved wrappers (a self-written script computed hashes and checked call patterns) and were not individually triggered dynamically.
4. The sample has no version resource and no resource section, and the compile timestamp may be fabricated; lacking vendor naming/public report corroboration, the family determination is uncertain.
5. There was no network activity at runtime, so the target, protocol format, and encryption of its HTTP implementation cannot be confirmed.

## Evidence Index

<details>
<summary>Expand 13 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1/imphash |
| `ev-000002` | Hash and fingerprint | imphash=1e7f8626739842a1678589d4bb2c2fef |
| `ev-000003` | scan.entropy | .text entropy 6.379 |
| `ev-000004` | scan.entropy | .rdata entropy 7.515 (contains hash table/encrypted strings) |
| `ev-000005` | scan.entropy | .data entropy 6.577 |
| `ev-000006` | scan.entropy | .reloc entropy 5.42 |
| `ev-000007` | String extraction | ascii 947/utf16le 11, 0 flag hits |
| `ev-000012` | decompile.function | 0x32C90 computes a 32-byte digest (algorithm unconfirmed) |
| `ev-000013` | decompile.function | 0x3452C resolves PE exports by name hash |
| `ev-000017` | evidence.record | hash-matched lazy-resolution wrappers for 42 sensitive APIs |
| `ev-000018` | evidence.record | memory image comparison confirms runtime decryption of .data strings |
| `telemetry:b024ddd7` | Dynamic telemetry | Dynamic telemetry recorded: 108 process/file events from monitoring components; 1 ETW short-lived process event; 22 tool/system noise entries filtered |
| `etw:b024ddd7:3656` | Process event monitoring | Short-lived process event: b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3.exe (pid 3656; MD5=151B3E325C610504909C3EBCE477E4A8,SHA256=B024DDD7D55BC3FB510B60C260BDF65F50DC1AD3FAD4C2A6D3D5C98FD0446BB3,IMPHASH=1E7F8626739842A1678589D4BB2C2FEF) |

</details>

---

_The sample in this report is not public; IOCs are defanged and this is for security research only._
