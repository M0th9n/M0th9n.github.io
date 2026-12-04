---
title: "Malware Sample Analysis: Unattributed API-hash stealer/loader (PE · exe · 725d41dd)"
listTitle: "stealer/loader/injector · 725d41dd"
published: 2026-12-03
draft: false
description: "Malicious (low confidence): Unattributed API-hash stealer/loader · stealer/loader/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["stealer", "loader", "injector", "PE"]
behaviors: ["stealer", "loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-Unattributed-API-hash-stealer-loader-725d41dd"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed API-hash stealer/loader** (uncertain) · Confidence **Low**
> 
> Aliases: API-hash infostealer loader
> 
> The sample is PE32+ x64 with both the import table and relocations empty; the entry point lies in .text and performs anti-analysis checks such as rdtsc, cpuid, and PEB(gs:[0x60]) access before startup. At runtime it manually resolves system APIs with a custom export-name hash; static decompilation and full hash comparison confirm WinHTTP communication, browser SQLite reads, DPAPI decryption, GDI/GDI+ screen capture, and process injection via CreateProcessA + parent-process attribute masquerading + VirtualAllocEx/WriteProcessMemory. In the dynamic sandbox the process started successfully and dynamically loaded ws2_32/advapi32 and other libraries, but anti-virtualization gating prevented subsequent C2 contact and injection, so the dynamic side confirmed only execution and module loading. Overall it is judged malicious with high confidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed API-hash stealer/loader** · Aliases API-hash infostealer loader · _uncertain_ |
| Confidence | **Low** |
| Behavior classes | stealer · loader · injector |
| Difficulty | hard |
| First seen | 2026-12-03 09:43:24 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Anti-debug and anti-VM</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Resolve system APIs by hash</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Dynamically load network/crypto libs</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Inject and run in-memory payload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012 / T1134.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Capture screen image</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120` |
| MD5 | _not recorded_ |
| Size | 694,309 bytes (678.0 KB) |
| Type | PE · `exe` |
| IMPHASH | _not computed_ |
| TLSH | `T1F7E45C15729741D4E537957AE2CBB10BB1F23D599BA4DE3B06408F8A2AD3220375B3CB` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 7.65 (`.data`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **8** are obtainable statically and **2** were obtained through dynamic analysis.

### 1. Anti-debugging and anti-virtualization

`T1497.001` · Confidence **High** · Static

The entry point first performs rdtsc, cpuid, PEB(gs:[0x60]) access, and several sets of opaque checks, returning early if any check fails; FUN_14379d4dc chains three gates — FUN_14373736c, FUN_14379d85c, and FUN_14374c7e4 — and proceeds to the later payload path only when all pass.

> **Evidence**: entry @RVA 0x6D93C; FUN_14379d4dc @RVA 0x6D4DC; rdtsc @RVA 4343, cpuid @RVA 8095, PEB @RVA 17402
> 
> **Source**: `ev-000012` · `ev-000014` · `ev-000023` · `ref:6ea92b822e`

### 2. Resolve system APIs by hash

`T1027` · Confidence **High** · Static

It walks loaded modules through the PEB, computes a custom hash over each export name and compares it against immediates, and resolves the target function's address with GetProcAddress once found; the hash function is ((c^h)*0x10006BB) ^ 0x6a729436, with examples 0x6f43e8f8=ReleaseSemaphore, 0xf1c1c877=NtTerminateProcess, 0x6bae4395=SetUnhandledExceptionFilter.

> **Evidence**: FUN_14373611c @RVA 0x611C enumerates exports and compares hashes; FUN_143735ec8 is the hash function; FUN_1437baf14/FUN_1437bb024 build the API-name hash tables
> 
> **Source**: `ev-000020` · `ev-000024` · `ev-000031` · `ev-000032`

### 3. Dynamically load network and crypto libraries

`T1129` · Confidence **High** · Dynamic

The file's import table is empty, but after the sample started in the sandbox its process module list showed ws2_32.dll, advapi32.dll, user32.dll, ntmarta.dll, and others, indicating that at runtime it obtains network-, registry-, and crypto-related system capabilities through manual resolution/loading.

> **Evidence**: the module scan list of dynamic sandbox process PID 2448 includes ws2_32.dll, advapi32.dll, user32.dll, ntmarta.dll; the timeline records the process starting at 00:43:53
> 
> **Source**: `ref:0a2f2efa3d` · `ref:5f435ef295`

### 4. Inject and execute an in-memory payload

`T1055.012 / T1134.004` · Confidence **High** · Static

FUN_14378f264 uses CreateProcessA to create a suspended process, sets parent-process attributes with InitializeProcThreadAttributeList/UpdateProcThreadAttribute, then writes two data segments organized as 0x328-byte records via VirtualAllocEx/WriteProcessMemory and resumes the thread, forming an injection chain of parent-process masquerading plus remote writes.

> **Evidence**: FUN_14378f264 @RVA 0x8F264; CreateProcessA flags 0x8000004; VirtualAllocEx(0x3000, PAGE_EXECUTE_READWRITE=4); the hash cluster at 0x5E8xx corresponds to InitializeProcThreadAttributeList/UpdateProcThreadAttribute/DeleteProcThreadAttributeList/VirtualAllocEx/WriteProcessMemory/ResumeThread
> 
> **Source**: `ev-000035` · `ev-000039`

### 5. Capture screen image

`T1113` · Confidence **High** · Static

FUN_1437a27fb obtains the screen width and height via GetSystemMetrics, captures the desktop with CreateCompatibleDC/CreateCompatibleBitmap/BitBlt(0xCC0020), encodes it into an image stream through GDI+'s GdipCreateBitmapFromHBITMAP/GdipSaveImageToStream, and then hands it to the upload/packing function.

> **Evidence**: FUN_1437a27fb @RVA 0xA27FB; BitBlt rop=0xcc0020; GdipSaveImageToStream @hash 0x6b1d44a5 and others
> 
> **Source**: `ev-000038` · `ev-000039`

### 6. Read browser SQLite data

`T1555.003` · Confidence **High** · Static

FUN_1437a57d4 resolves sqlite3_open_v2/prepare_v2/step/column_text/column_bytes/finalize/close from SearchIndexerCore.dll, opens local databases and reads text columns, consistent with logic for stealing browser credentials, cookies, or history.

> **Evidence**: FUN_1437a57d4 @RVA 0xA57D4; the sqlite3_* hash cluster for SearchIndexerCore.dll @file offset 0x74FAD-0x75016
> 
> **Source**: `ev-000037` · `ev-000039`

### 7. Decrypt user-protected data

`T1555.003` · Confidence **Medium** · Static

The code resolves CryptUnprotectData, CryptUnprotectMemory, BCryptDecrypt/BCryptOpenAlgorithmProvider, and similar functions to recover DPAPI-protected user data and browser key material.

> **Evidence**: CryptUnprotectData @file offset 0xF81F/0x75334/0x76EC7; CryptUnprotectMemory @0xD6D5; BCryptDecrypt @0x1B0B8
> 
> **Source**: `ev-000039`

### 8. WinHTTP outbound channel

`T1071.001` · Confidence **Medium** · Static

The code resolves the full set of WinHttpOpen/WinHttpConnect/WinHttpOpenRequest/WinHttpSendRequest/WinHttpWriteData/WinHttpReceiveResponse/WinHttpReadData/WinHttpCrackUrl, providing the capability to build an HTTP(S) channel for outbound contact, exfiltration, and download.

> **Evidence**: winhttp.dll hash cluster @file offset 0x66D02-0x66E98; FUN_1437a27fb passes the image stream into the subsequent processing chain after screen capture
> 
> **Source**: `ev-000039`

### 9. No outbound contact triggered in the sandbox

`T1497.001` · Confidence **High** · Dynamic

In the dynamic sandbox the sample process spawned no child processes after starting, the network-monitoring logs contain no DNS/TCP requests for that PID, and there were no injection or persistence events; it ended after about ten seconds, consistent with an early exit at the anti-virtualization gate.

> **Evidence**: watch_timeline.json candidate_count=0; network-monitoring divert logs contain no PID 2448; system telemetry has only 1 process-creation event for this sample
> 
> **Source**: `ref:0a2f2efa3d` · `ref:c2b30aeee7` · `ref:8c8c05fb89`

### 10. Rebuild configuration in memory

`T1027` · Confidence **Medium** · Static

FUN_1437480c8 zeroes the 0x588-byte buffer at 0x1437fae70, rebuilds it via FUN_14379c93c, and then hands it to FUN_143748880 for parsing; the accompanying string-decryption function provides plaintext for configuration items and module names.

> **Evidence**: FUN_1437480c8 @RVA 0x180C8; FUN_143748880 @RVA 0x18880; buffer 0x1437fae70 length 0x588
> 
> **Source**: `ev-000026` · `ev-000034`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `api_resolution` | `PEB module walking + export-name hash ((c^h)*0x10006BB ^ 0x6a729436); module-name hash 0x1cef013=kernel32.dll, 0xefbe0be7=ntdll.dll` | Yes | Static |
| `encryption_algo` | `TEA/XTEA delta 0x9E3779B9 constant hit; also contains a standard CRC32 table; configuration buffer rebuilt at 0x1437fae70, 0x588 bytes` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOCs that can be used directly for blocking; hunting is recommended using the static fingerprints and behavioral characteristics in "Sample Identification", with verification in an isolated environment.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- No C2 domain/IP or successful session was obtained, so it cannot be asserted that the sample actually made outbound contact, nor can a specific C2 address be given.
- Although TEA/CRC32 constants were hit and crypto APIs such as BCrypt/CryptProtect are called, no file encryption or ransom behavior was observed, so it cannot be classified as ransomware.
- This sandbox run observed no child processes, injection, file writes, or network requests, so the injection/WinHTTP capabilities resolved statically must not be described as having occurred at runtime.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and Items to Verify**

1. The sample uses anti-virtualization/anti-debug gating; inside the sandbox it completed only initialization and system-library loading without triggering the later payload, so runtime behaviors such as C2, injection, and file writes were not observed.
2. The configuration and string encryption (suspected TEA/XTEA, CRC32) could not be fully recovered, and no C2, mutex, install path, or scheduled task was extracted.
3. The API capabilities come from full matching of 4-byte hash immediates in .text combined with decompiled call-chain verification; a few matches may be constant collisions (such as the D3D-related exports of gdi32), and although they were filtered by call chain, a small number of mismatches cannot be ruled out.
4. The specific family attribution could not be confirmed; family only gives a candidate description and is marked uncertain.
5. The dynamic run verified only process startup and module loading; the network and injection capabilities are all static evidence and require further verification in an environment with the anti-virtualization conditions removed.

## Evidence Index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashes and fingerprints | sha256=725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120, size=694309 |
| `ev-000007` | String extraction | 1425 ASCII / 2 UTF-16; plaintext is mostly obfuscated words and code bytes, with no C2/browser paths observed |
| `ev-000008` | Cryptographic constant identification | TEA/XTEA delta 0x9E3779B9 @off 0x52AD; CRC32 polynomial and lookup-table entries hit |
| `ev-000012` | decompile.ghidra | entry @RVA 0x6D93C: anti-analysis gating + calls FUN_14379d4dc/FUN_14379d6f4/FUN_1437b2d7c |
| `ev-000014` | decompile.ghidra | FUN_14379d4dc @RVA 0x6D4DC: returns success only after chaining three environment checks |
| `ev-000020` | decompile.ghidra | FUN_14373611c @RVA 0x611C: PE export-table walk + hash comparison + GetProcAddress |
| `ev-000024` | decompile.ghidra | FUN_143735ec8 @RVA 0x5EC8: API-name hash function ((c^h)*0x10006BB)^0x6a729436 |
| `ev-000031` | decompile.ghidra | FUN_1437baf14: GetProcAddress/LoadLibraryA hash-table construction |
| `ev-000032` | decompile.ghidra | FUN_1437bb024: GetModuleHandleA/ExitProcess/Heap* hash-table construction |
| `ev-000035` | decompile.ghidra | FUN_14378f264 @RVA 0x8F264: CreateProcessA + parent-process attributes + VirtualAllocEx/WriteProcessMemory injection chain |
| `ev-000037` | decompile.ghidra | FUN_1437a57d4 @RVA 0xA57D4: SearchIndexerCore.dll sqlite3_* database reads |
| `ev-000038` | decompile.ghidra | FUN_1437a27fb @RVA 0xA27FB: GDI BitBlt + GDI+ image-encoded screen capture |
| `ev-000039` | evidence.record | Custom script: full scan of .text hash immediates compared against 87972 System32 export names, 187 APIs matched |
| `ref:0a2f2efa3d` | Dynamic analysis platform | Dynamic sandbox timeline: PID 2448 started, candidate_count=0, no new processes/injection observed |
| `ref:c2b30aeee7` | Dynamic analysis platform | Network monitoring logs: no DNS/TCP requests for PID 2448 |
| `ref:8c8c05fb89` | Dynamic analysis platform | System telemetry: only 1 sample process-creation event, no sample-related registry/service changes |
| `telemetry:725d41dd` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 101; ETW short-lived process events 1; filtered tool/system noise 21 |
| `etw:725d41dd:2448` | Process event monitoring | Short-lived process event: 725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120.exe (pid 2448; MD5=9C1E76B0F8A46B3F1EE85B91E89F626A,SHA256=725D41DD7A98783D54F73DB80577FA4C16F008821548444305ADE74F85EA3120,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are provided for security research only._
