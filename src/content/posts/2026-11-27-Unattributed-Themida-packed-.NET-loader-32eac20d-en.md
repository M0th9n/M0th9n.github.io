---
title: "Malware Sample Analysis: Unattributed Themida-packed .NET loader (PE · exe · 32eac20d)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: low): Unattributed Themida-packed .NET loader · loader/implant · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader","implant","PE"]
behaviors: ["loader","implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-Unattributed-Themida-packed-.NET-loader-32eac20d"
---

> [!WARNING]
> **Verdict: malicious** · Family **Unattributed Themida-packed .NET loader** (unconfirmed) · Confidence **low**
> 
> The sample is wrapped by the strong Themida/WinLicense packer (.themida/.boot sections, W^X, only 1 imported symbol), hides an inner .NET payload and dynamically loads mscoree and ws2_32 at startup; under controlled execution it was observed applying runtime patches to system modules and then entering a message wait, without reaching the payload stage. Combined with forged version information (random file name, fictitious company), a requireAdministrator manifest and built-in anti-debug/VM detection, it matches the characteristics of a multi-stage malicious loader. Because the payload stage was not triggered, no C2 or specific family identifier was obtained.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **Unattributed Themida-packed .NET loader** · _unconfirmed_ |
| Confidence | **low** |
| Behavior class | loader · implant |
| Difficulty | hard |
| First seen | 2026-11-27 03:19:11 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Runtime-patches system APIs</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Loads Winsock and the .NET host</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Enters a wait under monitoring</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Strong Themida packing</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Forged version info disguise</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982` |
| MD5 | _Not recorded_ |
| Size | 15,621,632 bytes (14.9 MB) |
| Type | PE · `exe` |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence; **4** are statically available and **4** were obtained through dynamic analysis.

### 1. Runtime-patches system APIs

`T1027` · Confidence **high** · Dynamic

Process memory scanning shows 6 system modules modified: kernel32 62 places, KERNELBASE 46, ntdll 3, user32 2, advapi32 1, which is the packer's runtime hooking/patching of system APIs in user mode.

> **Evidence**: memory scan report code_scan: 7ffe931d0000(kernel32) patches=62; 7ffe91710000(KERNELBASE) patches=46; 7ffe93d50000(ntdll) patches=3
> 
> **Source**: `ref:06ecad371f` · `ref:98de246623`

### 2. Loads Winsock and the .NET host

`T1129` · Confidence **high** · Dynamic

The running process's module list contains ws2_32.dll and mscoree.dll, and the memory image contains a reference to mscoree._CorExeMain, indicating that the sample has Winsock networking capability and loads the inner payload in .NET host fashion.

> **Evidence**: process module table: 0x7ffe93a60000 ws2_32.dll, 0x7ffe78e70000 mscoree.dll; in rebuilt imports mscoree._CorExeMain @0xa96653
> 
> **Source**: `ref:e74ab14ede` · `ref:79f78b4163` · `ref:99a2ac5a50`

### 3. Enters a wait under monitoring

`T1497.001` · Confidence **high** · Dynamic

The sample survived about 2.5 minutes in the controlled environment: the main thread stayed in a win32u message wait, and 3 other threads stayed in ntdll waits; during this period there were no child processes, no files written to disk and no network requests, and the payload execution stage was not reached.

> **Evidence**: thread contexts rip=0x7ffe916e11c4(win32u)/0x7ffe93df0a74(ntdll); observation window candidate_count=0, network monitoring shows no requests for this PID
> 
> **Source**: `ref:d4a54b67d2` · `ref:23d0deca80` · `ref:b02f05f066`

### 4. Strong Themida packing

`T1027.002` · Confidence **high** · Static

There is a writable and executable .themida section and a high-entropy .boot section; the first code section has entropy 8.0, and the import table keeps only one symbol, kernel32.GetModuleHandleA, matching known packer section names and a typical packed layout.

> **Evidence**: scan.triage packing.score=0.85; sections: .themida W^X, .boot entropy=7.961; imports=1
> 
> **Source**: `ref:2d6ad37025` · `ref:857b383e4e` · `ref:9f63b7083d` · `ref:ee07ca2027` · `ev-000010` · `ev-000009`

### 5. Forged version information disguise

`T1036` · Confidence **high** · Static

The version resource uses a random 12-character file name B02ES6VT7QH9JT.exe, a fictitious company Expto Tools Interactive NNC, a product name F056EDC000x158 and a copyright year in the future, to evade name/metadata-based identification.

> **Evidence**: version resource rva=0xa4cabc: CompanyName=Expto Tools Interactive NNC, OriginalFilename=B02ES6VT7QH9JT.exe, LegalCopyright=Copyright ©2026
> 
> **Source**: `ref:2c236a1188` · `ref:0c4005dd0a` · `ref:6b8744dcb9`

### 6. Enforces administrator privileges

`T1548` · Confidence **high** · Static

The embedded manifest declares requestedExecutionLevel=requireAdministrator, requesting administrator privileges immediately on startup, preparing for subsequent operations that need high privileges (services/drivers/global memory).

> **Evidence**: manifest rva=0xa4ce4c: <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
> 
> **Source**: `ref:0c4005dd0a`

### 7. Embedded anti-debug detection

`T1622` · Confidence **high** · Static

The code statically contains anti-analysis instructions such as rdtsc timing differences, int 2Dh and cpuid VM/debugger probing, distributed across the first code section and the .boot section.

> **Evidence**: unpack.antidebug: rdtsc @rva 124402/18798263; int 2Dh @147767/18929889; cpuid @330156/18805532
> 
> **Source**: `ref:c8273abfe5`

### 8. Hides the inner managed payload

`T1027` · Confidence **medium** · Dynamic

The encrypted section has no raw data on disk or is high-entropy data, and no decrypted .NET metadata appears in the memory dump (BSJB hits only system components), indicating that the managed payload is still encrypted/virtualized by the packer and never landed for execution.

> **Evidence**: memory image 400000.*.exe: .themida changed from raw=0 to 7,987,200 bytes of virtual data; the full image has only 4,527 ASCII strings and no mscorlib/BSJB payload metadata
> 
> **Source**: `ref:79f78b4163` · `ref:ec1f1dad28` · `ref:7634ccfbd8`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason in "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `packer` | `Themida/WinLicense` | Yes | Static |
| `payload_runtime` | `.NET (mscoree/_CorExeMain)` | Yes | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not conclude it is a stealer, ransomware or miner merely from the Themida packer and .NET/Winsock references: no C2, configuration, file theft or encryption behavior was obtained this time.
- Do not assume the sample has no networking capability because there was no outreach within the observation window: ws2_32.dll has already been loaded, and the inner payload did not execute, so network behavior may simply not have been triggered yet.
- Do not treat the System.* / mscoree .NET metadata appearing in memory as payload content: these come from system components (mscoree, CoreUI etc.), not assemblies hosted by the sample itself.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sandbox artifact packaging stage timed out, so system event telemetry (registry/service/file/certificate) is missing; only process memory dumps, the module table and network monitoring logs were obtained.
2. Within the dynamic observation window the sample produced no outreach, child processes or file writes, so the C2, configuration and final payload type cannot be confirmed.
3. No decrypted .NET assembly was found in the memory dumps (BSJB appears only in system modules), so the payload cannot be decompiled.
4. Emulation (emulate-to-OEP) did not reach the OEP within the instruction budget, and the Themida-virtualized code cannot be statically unpacked.
5. Both C2 and host IOCs are empty, which does not mean the sample lacks the relevant capabilities, only that they were not observed this time.

## Evidence Index

<details>
<summary>Expand 5 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256=32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982, size 15,621,632 bytes |
| `ev-000003` | scan.entropy | First code section entropy 8.0 (high), at off=1024/rva=8192 |
| `ev-000009` | PE structure parsing | section .themida is both writable and executable (W^X) |
| `ev-000010` | Sample triage | Packing likelihood 85%: very few imported symbols, W^X, known packer section name .themida |
| `ev-000014` | String extraction | ASCII strings 25,251; no valid configuration or C2 plaintext appeared |

</details>

---

_The sample in this report is not public, IOCs have been defanged, and this is for security research only._
