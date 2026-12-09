---
title: "Malware Sample Analysis: Unclassified VM-protected Windows loader (PE · exe · c1150299)"
listTitle: "loader/implant · c1150299"
published: 2026-12-08
draft: false
description: "Malicious (low confidence): Unclassified VM-protected Windows loader · loader/implant · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader", "implant", "PE"]
behaviors: ["loader", "implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-Unclassified-VM-protected-Windows-loader-c1150299"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unclassified VM-protected Windows loader** (doubtful) · Confidence **low**
> 
> The sample is a 64-bit DLL with no exports, no signature, and no resource/version information. A TLS callback decrypts four configuration tables in .rdata before entry; DllMain implements control-flow virtualization through a jump table/computed jumps and includes an integrity/anti-tamper comparison of a TLS value XORed with a constant, with the failure path entering invalid instructions; at runtime it changes the originally all-zero .fptable data page from PAGE_READWRITE to PAGE_EXECUTE_READ. .rdata embeds 38 high-entropy base64url data blocks and 5 randomized ProgramData/Program Files configuration paths; the import surface is minimized but retains LoadLibraryExW/GetProcAddress dynamic resolution capability. Overall judged a malicious loader/implant; VM protection prevented recovery of family-specific logic, so family attribution is uncertain.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unclassified VM-protected Windows loader** · _doubtful_ |
| Confidence | **Low** |
| Behavior class | loader · implant |
| Difficulty | hard |
| First seen | 2026-12-06 19:49:21 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c1150299a10a43ebd80dd0c38dd5e3d98402d012b4f0b76905fc8fd5d15f0bbd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt four config tables before entry</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">DllMain control-flow virtualization</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Make .fptable executable</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Embedded high-entropy blobs</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Built-in randomized config paths</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c1150299a10a43ebd80dd0c38dd5e3d98402d012b4f0b76905fc8fd5d15f0bbd` |
| MD5 | _Not recorded_ |
| Size | 758,272 bytes (740.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `cde9e3d2a6683fcd88dd18361142a3a0` |
| TLSH | `T113F46B13FBA285D9D06AC574872A6133F6B47C8C4620B67F6B906F251F36BA0E63D704` |
| Compile time | 2026-12-03 03:44:38 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.41 (`.text`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**10** behaviors in total, each backed by evidence; **8** are statically available and **2** were obtained through dynamic analysis.

### 1. Decrypt four configuration tables before entry

`T1027` · Confidence **high** · Static

A TLS callback invokes FUN_1800749f0 before DllMain, applying 64-bit rolling addition, 32-bit rolling XOR, 16-bit rolling subtraction, and 8-bit rolling XOR to four tables in .rdata respectively, and writing the results at TLS block offsets 0x50/0x1a8/0x20c/0x244; this is pre-execution decryption and anti-analysis preparation.

> **Evidence**: 0x1800749f0 decryption loops: 0x2a qwords from 0x9a800, 0x19 dwords from 0x9ad3c, 0x1c words from 0x9ae1c, 0x1e bytes from 0x9d038; TLS callback 0x1800185f0 calls 0x1800749f0
> 
> **Source**: `ref:781c54d954` · `ref:b2157c08b1`

### 2. DllMain control-flow virtualization

`T1027` · Confidence **high** · Static

DllMain(0x18007719c) is reached via the entry thunk at 0x1000 and dispatches through a .rdata jump table plus offset computed jump; after reading TLS+0x278 it XOR-compares against the constant 0xfb955f900a642915, with the failure path falling into an exception/invalid instruction, a VM/control-flow flattening variant with anti-tamper checks.

> **Evidence**: inside 0x18007719c, lea r15,[rip+0x2b5f5] is followed by jmp [table+offset]; 0x1800773da is an indirect jump; decompilation shows invalidInstructionException; 0x1000 is jmp 0x18007719c
> 
> **Source**: `ref:e330d0d50b` · `ref:e391270329`

### 3. Make .fptable executable

`T1620` · Confidence **medium** · Dynamic

At runtime it calls VirtualProtect on 0x1800bc000 (.fptable, 0x100 bytes) first with PAGE_READWRITE(0x4) and then with PAGE_EXECUTE_READ(0x2), making the originally all-zero data section an executable page in-process; the code also contains a routine that flips the page back to PAGE_READONLY.

> **Evidence**: emulation API log records kernel32.VirtualProtect(0x1800bc000,0x100,0x4) and (0x1800bc000,0x100,0x2), pc=0x180091427/0x180091458; near 0x180091018 VirtualProtect(PAGE_READONLY) is called on 0x1800bc000
> 
> **Source**: `ref:8582841175` · `ref:c5a0957c23`

### 4. Embedded high-entropy encoded data blocks

`T1027` · Confidence **medium** · Static

The .rdata range 0x9accd-0xa19d6 contains 38 base64url-alphabet data blocks (77-275 bytes after decoding, entropy 5.9-7.2), directly concatenated without NUL separators with plaintext English word lists, third-party library error strings, and configuration paths; suspected encrypted configuration/payload or string-obfuscation data.

> **Evidence**: scan.strings extracted long base64url strings at off 0x9accd, 0x9b093…0x9e674; after decoding, a script measured entropy 5.88-7.22
> 
> **Source**: `ref:a99ade67be` · `ref:ee0f05c869`

### 5. Built-in randomized configuration paths

`T1036` · Confidence **medium** · Static

The .rdata plaintext contains 5 configuration paths with randomized directories/filenames: C:\ProgramData\achieving\jucsuild.cfg, C:\ProgramData\apace\mcdaiosmootz.txt, C:\Program Files (x86)\LLVM\eanyockieugy.pdf, C:\Program Files\furnishes\ieuweugh.cfg, C:\ProgramData\disabilities\spoustsaiamp.cfg, characteristic of candidate drop/configuration-read locations.

> **Evidence**: scan.strings hits the above path text at off 638719/639570/643425/646281/647326
> 
> **Source**: `ref:a99ade67be` · `ref:ee0f05c869`

### 6. Minimized import surface with on-demand resolution

`T1129` · Confidence **high** · Static

The import table has only 4 DLLs/108 symbols: kernel32 dominates, user32 provides window/cursor information, api-ms-win-core-synch provides WaitOnAddress, and ntdll provides NtReadFile/NtWriteFile; there is no ws2_32/wininet/winhttp/advapi32/CreateProcess/VirtualAllocEx, but LoadLibraryExW/GetProcAddress are imported, allowing missing capabilities to be resolved dynamically at runtime.

> **Evidence**: pe.imports: kernel32 92, user32 11, api-ms-win-core-synch-l1-2-0 3, ntdll 2; IAT rva 0xaf020; includes LoadLibraryExW/GetProcAddress
> 
> **Source**: `ref:255ec6a615`

### 7. Debug and CPU feature detection

`T1622` · Confidence **low** · Static

IsDebuggerPresent is imported, and a cpuid wrapper (returning EAX/EBX/ECX/EDX) exists at 0x180031f96, providing primitives for debugger/virtualized-environment detection; no stronger anti-debug calls such as NtQueryInformationProcess were found.

> **Evidence**: unpack.antidebug: IsDebuggerPresent(import), cpuid rva 0x31f96; instruction 0fa2 at 0x180031f96
> 
> **Source**: `ref:8f07475cc5` · `ref:3d1a8780ef`

### 8. No residency or outbound traffic after submission

`T1497` · Confidence **medium** · Dynamic

Within the ~150-second observation window after real-sandbox submission no sample process was captured (timeline events empty), network monitoring showed no sample-related requests, and telemetry showed no process creation with the sample Image nor Run key/service/certificate changes; consistent with a short-lived exit or missing host, no observable malicious behavior occurred.

> **Evidence**: submission timeline: triggered at 01:01:35, 732 polls with no new process captured, no dump; no sample Image in telemetry; network monitoring shows only svchost accessing Windows Update
> 
> **Source**: `ref:0822ae348e`

### 9. No exports; execution only via DllMain

`T1129` · Confidence **high** · Static

The PE is marked as a DLL (IMAGE_FILE_DLL), GUI subsystem, with an empty export table and no resource/version information; the entry is MSVC DllMainCRTStartup, and the actual logic enters the user DllMain via thunk 0x1000, requiring loading by a host or direct image-style startup.

> **Evidence**: pe.parse: characteristics DLL, export_count=0, entry rva 0x97d90; jmp 0x18007719c at 0x1000; 0x97c50 is DllMainCRTStartup
> 
> **Source**: `ref:bd0d74d82c` · `ref:502abc7b09`

### 10. Contains TEA-family encryption constants

`T1027` · Confidence **low** · Static

The code section contains the TEA/XTEA delta constant 0x9E3779B9 (off 0x26e49), suggesting the sample embeds TEA-family encryption routines, possibly for configuration/payload protection.

> **Evidence**: scan.crypto: TEA/XTEA delta @ off 0x26e49 (rva 0x26e49)
> 
> **Source**: `ref:c5b96ed8ff`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (reason: see "Analysis Method and Limitations" at the end).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `C:\ProgramData\achieving\jucsuild.cfg` (high confidence)
- `C:\ProgramData\apace\mcdaiosmootz.txt` (high confidence)
- `C:\Program Files (x86)\LLVM\eanyockieugy.pdf` (high confidence)
- `C:\Program Files\furnishes\ieuweugh.cfg` (high confidence)
- `C:\ProgramData\disabilities\spoustsaiamp.cfg` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `encryption_algo` | `TEA/XTEA (delta 0x9E3779B9)` | No | Static |
| `embedded_config_paths` | `C:\ProgramData\achieving\jucsuild.cfg; C:\ProgramData\apace\mcdaiosmootz.txt; C:\Program Files (x86)\LLVM\eanyockieugy.pdf; C:\Program Files\furnishes\ieuweugh.cfg; C:\ProgramData\disabilities\spoustsaiamp.cfg` | No | Static |
| `string_blob_encoding` | `base64url-style high-entropy blobs in .rdata (offset 0x9accd-0xa19d6, 38 runs, decoded 77-275 bytes, entropy 5.9-7.2)` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writing of `C:\ProgramData\achieving\jucsuild.cfg`, `C:\ProgramData\apace\mcdaiosmootz.txt`, `C:\Program Files (x86)\LLVM\eanyockieugy.pdf` and their parent process chains, to confirm whether they are sample drop or persistence locations.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not assert that a C2 exists or that outbound communication occurred: no URL/IP/domain was found statically, and no sample network session occurred within the dynamic window.
- Do not assert that persistence was established: no Run key/service/scheduled task/startup directory related imports or telemetry changes were observed.
- Do not equate the executable .fptable with process injection or shellcode execution: no injection chain such as VirtualAllocEx/WriteProcessMemory/CreateRemoteThread was observed.
- Do not conclude it is a browser or remote-desktop product merely from third-party library error strings such as WebRTC/libuv/libvpx in .rdata: these strings sit beside the unresolved high-entropy data pool, and their actual use is unconfirmed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. After real-sandbox submission no sample process was captured (short survival window or missing host), and network monitoring/telemetry showed no sample-related events, so no dynamic malicious behavior or runtime configuration was obtained.
2. The high-entropy .rdata data blocks and any plaintext C2/configuration were not decoded; no static URL/IP/domain was found in the whole file.
3. DllMain is protected by VM/control-flow flattening and its semantics could not be fully recovered, so family attribution is uncertain.
4. Emulation stopped at a GS/TLS access, observing only CRT initialization and the .fptable protection-attribute switch.
5. No persistence/injection/network behavior was observed; the corresponding fields are left empty, which does not mean the sample lacks these capabilities.

## Evidence Index

<details>
<summary>Expand 9 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | SHA256 c1150299…0bbd / MD5 7127d317…b005d0 |
| `ev-000011` | String extraction | ASCII/UTF16 string extraction; hits on character tables and flag-like candidate strings |
| `ev-000014` | Cryptographic constant identification | TEA/XTEA delta 0x9E3779B9 @ off 0x26e49 |
| `ev-000015` | decompile.function | FUN_1800749f0: four rolling decryption loops inside the TLS callback |
| `ev-000016` | decompile.function | FUN_18007719c: DllMain's jump-table dispatch and anti-tamper comparison |
| `ev-000021` | String extraction | Long base64url data blocks and 5 randomized configuration paths |
| `ev-000022` | decompile.function | FUN_180047a5a: Rust OpenOptions-style CreateFileW wrapper |
| `ev-000023` | evidence.record | Dynamic sandbox submission timeline: no new process captured, no sample network traffic, no telemetry changes |
| `ev-000024` | evidence.record | Decoding and entropy statistics of 38 base64url data blocks |

</details>

---

_This report's sample is not public; IOCs are defanged and are for security research only._
