---
title: "Malware Sample Analysis: Linden Desktop Utility (peridot) Carrier (PE · exe · f7b4c95c)"
listTitle: "Linden Desktop Utility (peridot) 携带体 · f7b4c95c"
published: 2026-12-07
draft: false
description: "Malicious (low confidence): Linden Desktop Utility (peridot) Carrier · dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Linden Desktop Utility (peridot) 携带体", "dropper", "PE"]
family: "Linden Desktop Utility (peridot) 携带体"
behaviors: ["dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-Linden-Desktop-Utility-peridot-携带体-f7b4c95c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Linden Desktop Utility (peridot) Carrier** (doubtful) · Confidence **Low**
> 
> Aliases: peridot, Linden.DesktopUtility, peridot.dll
> 
> The host executable itself is a .NET GUI program compiled with NativeAOT, and its import surface contains only runtime/COM/event-log interfaces; during execution no file, network, process or registry operations appeared. However, the file has 6,396,618 hexadecimal characters appended outside the PE image (3,198,309 bytes after decoding, entropy about 8.0, with a length field and the constant 0x9E3779B97F4A7C15 at the tail), while the host neither reads its own file at runtime nor has any file I/O imports, and the data block does not appear in memory either, which matches the carrier-style delivery form of appending an encrypted payload after a normal host program for reading by an external loader. The payload itself has not been decrypted or executed, so the maliciousness comes from the anomalous structure of the appended container rather than runtime behavior, and confidence is medium.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Linden Desktop Utility (peridot) Carrier** · aliases peridot, Linden.DesktopUtility, peridot.dll · _doubtful_ |
| Confidence | **Low** |
| Behavior class | dropper |
| Difficulty | medium |
| First seen | 2026-12-07 12:55:47 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Starts and initializes runtime</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Loads graphics/input components</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Startup crash triggers WER</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Appends encrypted data block</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">No file/network surface in host</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60` |
| MD5 | _not recorded_ |
| Size | 7,539,414 bytes (7.2 MB) |
| Type | PE · `exe` |
| IMPHASH | `80767d33baf178d4de5df02c11c61fdc` |
| TLSH | `T1C376CFC9D16E44D2DC067FF598242BE39B2446324B7400593A6FFD494F778FA812EEA2` |
| Compile time | 2026-12-01 06:36:21 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.58 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**8** behaviors in total, each backed by evidence; **5** are statically obtainable and **3** were obtained through dynamic analysis.

### 1. Starts and initializes the runtime

`T1059` · Confidence **High** · Dynamic

The sample starts under the GUI subsystem and runs as the only candidate process in the dynamic window (pid 7820), loading the .NET NativeAOT runtime and reading runtime environment configuration such as DOTNET_gc*.

> **Evidence**: first process in the dynamic timeline pid=7820; emulation calls _initterm/_initterm_e, GetEnvironmentVariableW(DOTNET_gcServer), etc.
> 
> **Source**: `ref:bacdd4a44f` · `ref:e7198ebfbb`

### 2. Loads graphics and input components

`T1106` · Confidence **High** · Dynamic

The process sets up a GUI environment and loads user32.dll, gdi32.dll, gdi32full.dll, imm32.dll and components such as ole32.dll/combase.dll, with window and input-method interaction capability.

> **Evidence**: the runtime memory dump module table contains user32.dll/gdi32.dll/imm32.dll/ole32.dll/combase.dll
> 
> **Source**: `ref:bacdd4a44f` · `ref:1a953be1b9`

### 3. Crashes after startup, triggering WER

`T1106` · Confidence **High** · Dynamic

About 0.5 seconds after startup the process triggers an unhandled exception, and the Windows Error Reporting process generates a report targeting pid 7820; subsequent business logic did not complete, and the process's main thread stopped inside the sample's .text (rva 0x8ef79).

> **Evidence**: telemetry process events: WerFault.exe -u -p 7820; then WerFault.exe -pss -s 500 -p 7820; t0/t3 memory dumps show the main thread suspended and waiting
> 
> **Source**: `ref:bacdd4a44f` · `ref:afaec0d34a`

### 4. Appends an encrypted data block

`T1027` · Confidence **High** · Static

Plain hexadecimal data is appended after the last PE section (.rsrc, after file offset 0x117000); decoding yields 3,198,309 bytes of high-entropy data (Shannon entropy about 8.0), with a 4-byte length 0x00619ACA and an 8-byte constant 0x9E3779B97F4A7C15 at the tail, forming a custom payload container.

> **Evidence**: overlay start 0x117000; hex length 6,396,618; decoded length 0x30CD65; tail ca9a6100 9e3779b97f4a7c15
> 
> **Source**: `ref:43d3e4ee1e`

### 5. Host has no file/network operation surface

`T1106` · Confidence **High** · Static

The import table contains only 11 system DLLs and 150 symbols; a full-image search finds no file, network, process or persistence API names such as CreateFileW/ReadFile/InternetOpen/socket/RegSetValue/CreateProcess/WriteProcessMemory, and no corresponding behavior appeared at runtime, indicating that the host itself does not read the appended data block.

> **Evidence**: imphash 80767d33baf178d4de5df02c11c61fdc; imports only KERNEL32/ADVAPI32/bcrypt/ole32/UCRT, etc.; API name search hits only runtime-related items
> 
> **Source**: `ref:7d1135f5a7` · `ref:e3963b900e`

### 6. GUI subsystem and Linden manifest

`T1106` · Confidence **High** · Static

The PE optional header declares the WINDOWS_GUI subsystem; the resource section contains only version information and a manifest, which declares assemblyIdentity as Linden.DesktopUtility 9.2.5[.]4 and requestedExecutionLevel=asInvoker, with no icon resources.

> **Evidence**: subsystem=2; rsrc 0x120000; VS_VERSION_INFO at 0x1160a6; manifest starting at 0x1163fd
> 
> **Source**: `ref:a2693670e6` · `ev-000013`

### 7. Bit-field deserialization routine

`T1106` · Confidence **Medium** · Static

0x140001be0 splits a 64-bit word into 6 bit-fields according to a pattern table and uses golden-ratio constants (0x9e3779b9/0x61c88647) and 0x6a1de31/0x85ebca6b for index obfuscation before writing to a hash table; this is custom binary/archive format parsing logic, not an injection or decryption packer.

> **Evidence**: decompiled FUN_140001be0 shows imul 0x9e3779b9, 0x85ebca6b and bit-field extraction; the TEA delta hit by scan.crypto is actually used for index obfuscation
> 
> **Source**: `ev-000015` · `ev-000014`

### 8. Debugging-related imports built into the runtime

`T1106` · Confidence **Medium** · Static

The import table shows IsDebuggerPresent, GetThreadContext/SetThreadContext and rdtsc/PEB/cpuid instructions, but all are in the .NET runtime's thread-suspension and exception-unwinding implementation; no application-layer call chain or environment-probing strings were found.

> **Evidence**: all 6 static anti-debugging findings come from runtime imports/code; entry and TLS path disassembly is CRT/NativeAOT initialization
> 
> **Source**: `ref:a256b5a142` · `ev-000016`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end of this report for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `product_name` | `Linden Desktop Utility` | No | Static |
| `assembly_name` | `peridot / Linden.DesktopUtility` | No | Static |
| `embedded_blob` | `6,396,618 hexadecimal characters starting at 0x117000, 3,198,309 bytes after decoding, entropy about 8.0, tail is uint32 length 0x00619ACA + constant 0x9E3779B97F4A7C15` | No | Static |
| `encryption_algo` | `unknown (not decrypted)` | No | Static |
| `c2_hosts` | `not observed (no outbound connections in the dynamic window)` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOCs directly usable for blocking; hunt using the static fingerprints and behavior characteristics in "Sample Identification", and verify in an isolated environment.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not assert that the appended 3,198,309-byte data block has been read, decrypted or executed: the host has no file-read imports, and neither its hexadecimal text nor the decoded first bytes appear in runtime memory dumps.
- Do not assign this file to a specific malicious family (such as stealer/ransomware/backdoor); the version information more likely comes from a reused legitimate host program, and there is no YARA, multi-engine or configuration-extraction evidence.
- Do not treat hits such as IsDebuggerPresent, GetThreadContext/SetThreadContext, rdtsc and PEB/cpuid as malicious anti-debugging; these belong to the .NET runtime's thread and exception implementation, with no application-layer calls seen.
- Do not treat WerFault.exe and the comsvcs.dll minidump process as sample child processes or injection behavior; they are system processes triggered by the dynamic environment for forensics and error reporting.
- Do not conclude that the host has anti-VM capability just because it crashes in the isolated environment; the crash occurs after GUI initialization, and no environment probing or deliberate exit logic was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The encryption algorithm and key of the appended data block are unknown, so neither plaintext nor second-stage code could be recovered.
2. The host process crashed early, so no dynamic evidence was obtained for later behavior (configuration reading, payload release, outbound connections).
3. The host's import surface contains no file/network/process/registry APIs and no corresponding runtime events occurred; however, indirect operations via COM or runtime reflection cannot be fully ruled out.
4. Multi-engine, YARA and public sandbox report corroboration is lacking; the family name is only a candidate based on version information.
5. The sample itself has very few readable strings (NativeAOT trimming), so its concrete functionality cannot be confirmed at the string level.
6. The dynamic environment is an isolated virtual machine with limited GPU/GUI capability; the host crash may be environment-related rather than by the sample's own design.

## Evidence Index

<details>
<summary>Expand 16 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=f7b4c95c...d2a60, md5=47918b9dc002ecbb8d5fcf06dc3e0337 |
| `ev-000002` | scan.imphash | imphash=80767d33baf178d4de5df02c11c61fdc |
| `ev-000004` | scan.entropy | .text entropy 6.58; no section reaches the packing threshold |
| `ev-000013` | String extraction | ascii 2875 / utf16 516; only resource strings such as peridot.exe and Linden Desktop Utility appear |
| `ev-000014` | Cryptographic constant identification | TEA/XTEA delta 0x9E3779B9 hit @0x21ba; decompilation confirms it as an index obfuscation constant |
| `ev-000015` | decompile | FUN_140001be0 bit-field deserialization logic |
| `ev-000016` | decompile | complete pseudocode of the same bit-field parsing routine |
| `ref:a2693670e6` | PE structure parsing | AMD64 GUI PE, 5 sections, entry rva 0xc70c0, image 0x121000 |
| `ref:7d1135f5a7` | Import table parsing | 11 DLLs / 150 symbols, only runtime, COM and event-log interfaces |
| `ref:43d3e4ee1e` | script | Appended hexadecimal data decoding: 6,396,618 characters -> 3,198,309 bytes, entropy 8.0, tail length+constant |
| `ref:e3963b900e` | script | Full-image API name search: only runtime imports such as WriteFile/GetProcAddress hit; no file/network/process/persistence APIs |
| `ref:bacdd4a44f` | dynamic-sandbox | Dynamic timeline: pid 7820 starts, no dumped pid/hollows hits, artifacts include memory dumps, network logs and telemetry |
| `ref:e7198ebfbb` | emulation | Emulated execution reaches .NET runtime initialization, observes DOTNET_gc* configuration reads, no file/network events |
| `ref:1a953be1b9` | memory-forensics | Process dump module table: user32/gdi32/imm32/ole32/combase loaded |
| `telemetry:f7b4c95c` | Dynamic telemetry | Dynamic telemetry recorded: 114 process/file events from monitoring components; 1 ETW short-lived process event; 26 tool/system noise items filtered out |
| `etw:f7b4c95c:7820` | Process event monitoring | Short-lived process event: f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60.exe (pid 7820; MD5=47918B9DC002ECBB8D5FCF06DC3E0337, SHA256=F7B4C95C94C6E24254ADD42600B973DED1974AC999C6BD8F089CAB64E40D2A60, IMPHASH=80767D33BAF178D4DE5DF02C11C61FDC) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
