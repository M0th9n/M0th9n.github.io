---
title: "Malware Sample Analysis: Unattributed (RuntimeBroker-masquerading obfuscated loader) (PE · exe · fe1d534c)"
published: 2026-12-01
draft: false
description: "Malicious (low confidence): Unattributed (RuntimeBroker-masquerading obfuscated loader) · loader/downloader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader","downloader","PE"]
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-未归属-RuntimeBroker-伪装的混淆型加载器-fe1d534c"
---

> [!WARNING]
> **Verdict: malicious** · family **Unattributed (RuntimeBroker-masquerading obfuscated loader)** (doubtful) · confidence **low**
> 
> Dual corroboration from static analysis and real execution: the PE version resource impersonates a Microsoft runtime component (OriginalFilename=RuntimeBroker.exe), the entry point immediately creates a single-instance mutex, only KERNEL32 is statically imported while all other APIs are resolved at runtime, and the binary embeds an AES S-box and an encrypted section along with anti-VM logic such as cpuid/rdtsc timing deltas and display-mode probing; the sample was actually dropped and executed in an isolated Windows environment, the process-creation event carried the above masquerade metadata, and it was fully dumped by memory forensics.

## Overview

| Item | Content |
|:--|:--|
| Family | **Unattributed (RuntimeBroker-masquerading obfuscated loader)** · _doubtful_ |
| Confidence | **low** |
| Behavior class | loader · downloader |
| Difficulty | hard |
| First seen | 2026-12-01 08:36:49 |
| Analysis method | dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as system runtime component</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Create mutex to limit to single instance</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Import only kernel lib, resolve at runtime</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Probe for VM and analysis environment</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">AES-encrypt strings and config</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a` |
| MD5 | _not recorded_ |
| Size | 591,872 bytes (578.0 KB) |
| Type | PE · `exe` |

## Behavior analysis

**8** behaviors in total, each backed by evidence; **5** were obtained statically and **3** through dynamic analysis.

### 1. Masquerading as a system runtime component

`T1036.005` · confidence **high** · dynamic

The PE version resource calls itself Windows Runtime Library / Microsoft Runtime Service / MS Windows Platform and sets OriginalFilename to RuntimeBroker.exe, impersonating a Windows runtime component to reduce alerts.

> **Evidence**: version-resource VS_VERSION_INFO strings (CompanyName/FileDescription/OriginalFilename); the same metadata was read and recorded by the system in the dynamic sandbox process-creation event
> 
> **Source**: `ref:0af40bc5db` · `ref:dd1ab3d33a` · `ref:15d566d674`

### 2. Creating a mutex to enforce a single instance

`T1106` · confidence **high** · static

The entry point 0x14007C4C0 first calls CreateMutexA through dynamic resolution to create a mutex, then checks GetLastError==0xB7(ERROR_ALREADY_EXISTS) to determine whether an instance is already running, and chooses the subsequent branch accordingly.

> **Evidence**: entry-point decompilation: CreateMutexA(...); GetLastError; if (DVar10 != 0xb7) {...}; CreateMutexA at IAT 0x8D030 in the import table
> 
> **Source**: `ref:0fcc86d81b` · `ref:096ff69f53`

### 3. Importing only the kernel library, resolving addresses at runtime

`T1106` · confidence **high** · static

The static import table contains only 64 functions from KERNEL32.dll; the remaining libraries such as user32 and their APIs are resolved at runtime via LoadLibraryA/LoadLibraryW + GetProcAddress, hiding the real capability surface.

> **Evidence**: import table has only 1 DLL (imphash 694a10f92efdb5ba9c32ad08fff67a41); emulation observed LoadLibraryA("user32.dll") + GetProcAddress(...,"EnumDisplaySettingsW"), call sites 0x14000151A/0x140001544
> 
> **Source**: `ref:096ff69f53` · `ref:0a98eda077` · `ref:459a9deb6e`

### 4. Probing for virtual machines and analysis environments

`T1497.001` · confidence **high** · static

The code contains both cpuid VM probes and rdtsc timing-delta detection, and resolves EnumDisplaySettingsW at runtime to check the display mode, all used to determine whether it is running in a VM or analysis environment.

> **Evidence**: static anti-debug identification: cpuid (VM/debugger probe) @RVA 0x31B9; rdtsc timing delta @RVA 0xBA39; emulation observed resolution of user32!EnumDisplaySettingsW
> 
> **Source**: `ref:85d74909c4` · `ref:0a98eda077`

### 5. AES-encrypted strings and configuration

`T1027` · confidence **high** · static

The binary embeds the standard AES forward S-box (file offset 0x8AC60); together with the .strenc encrypted data section and strings built byte-by-byte on the stack, it decrypts the needed text (paths/commands/protocol constants, etc.) at runtime.

> **Evidence**: AES S-box 256 bytes @0x8AC60 hit; .strenc section RVA 0xAC000/288 bytes, entropy 4.756; entry-point decompilation shows characters (0x5B/0x7F/0x64/0x61) written byte-by-byte on the stack before comparison
> 
> **Source**: `ref:6d3e68bf99` · `ref:915ad70b34` · `ref:5d274082ae` · `ref:0fcc86d81b`

### 6. Chunked file staging and naming

`T1074` · confidence **medium** · static

The code references three format strings "%s_%s_chunk_%d", "%s_%s_tempchunk_%d" and "%s_%s_chunk_", naming/staging files to be transferred in chunks, consistent with the logic of chunked download or chunked exfiltration.

> **Evidence**: three consecutive format strings starting at RVA 0x8CC98, which also appear at 0x11D51A4/0x11D51B7/0x11D51CA in the runtime memory dump
> 
> **Source**: `ref:310ccd4692` · `ref:63f36cbb4e`

### 7. Silent execution inside the isolated environment

`T1204.002` · confidence **high** · dynamic

After being dropped in an isolated Windows environment, the sample executed as a standalone process (pid 5916); the system process-creation record carried its masqueraded version information, and it was then fully dumped by early memory forensics; within the run window no outbound connections, file writes, registry modifications, or service/scheduled-task creation were observed.

> **Evidence**: dynamic sandbox timeline records pid 5916 born about 6 seconds after delivery, early dump 25,380,124 bytes; process-creation event contains FileVersion 4.7.24585.603 / Description Windows Runtime Library / OriginalFileName RuntimeBroker.exe
> 
> **Source**: `ref:f0679f295f` · `ref:dd1ab3d33a` · `ref:a89b64a553`

### 8. No outbound connections and no persistence side effects

`T1497` · confidence **medium** · dynamic

The network-monitoring log contains no DNS resolution or connection records from this process; the telemetry diff before and after the run shows only components of the dynamic analysis facility itself (root certificate and network redirection driver service), and no autostart entries, services, or scheduled tasks written by the sample were found; consistent with the built-in anti-VM logic, it is presumed to stay silent after recognizing the environment.

> **Evidence**: no connection/domain requests from pid 5916 in the 340 lines of network-monitoring log; pre/post telemetry diff shows only the local root certificate and WinDivert1.3 service, no new Run keys
> 
> **Source**: `ref:fbb94be4c5` · `ref:ad29df8b7d` · `ref:ce8d5183de`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis method and limitations" at the end for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `version_info_masquerade` | `CompanyName=MS Windows Platform; FileDescription=Windows Runtime Library; ProductName=Microsoft Runtime Service; OriginalFilename=RuntimeBroker.exe; FileVersion=4.7.24585.603` | yes | static |
| `single_instance_mutex` | `CreateMutexA(name)+GetLastError==183 determines a single instance; the mutex name is decrypted at runtime and was not recovered` | yes | static |
| `encryption_algo` | `AES (S-box @0x8AC60) + .strenc encrypted section (RVA 0xAC000, 288 bytes)` | yes | static |
| `chunk_file_template` | `%s_%s_tempchunk_%d / %s_%s_chunk_%d / %s_%s_chunk_` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not judge it as ransomware merely because of the embedded AES S-box: no file-encryption loop, extension rewriting, or ransom-note text was found.
- No request/response session was observed, so no C2 domain/IP can be given, and it cannot be attributed to a specific RAT or stealer family.
- No actual evidence of persistence (Run keys/services/scheduled tasks) or process injection was seen, so it should not be claimed to have persistence or injection capability.
- The Microsoft/RuntimeBroker strings in the version resource are a masquerade; the sample is not Microsoft-signed and must not be treated as a legitimate system component.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The run window was about 2 minutes; the sample appears to have identified the virtualization/analysis environment and stayed silent, so no network callbacks or configuration delivery were obtained, and the c2 field is left empty.
2. Strings are built byte-by-byte on the stack and encrypted with AES/.strenc, so static analysis could not recover the C2, mutex name, or key; the related configuration items are marked static without concrete values.
3. The .strenc section is only 288 bytes and many constants are scattered as code immediates, so automated string extraction yields almost no useful payload clues.
4. No persistence, lateral movement, or injection behavior was observed, but later stages over a longer window or on a real host cannot be ruled out.
5. The binary is heavily obfuscated (opaque predicates/invalid branches/junk arithmetic), so decompiled results carry a risk of semantic deviation; conclusions are cross-checked against runtime observations.

## Evidence index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:915ad70b34` | Sample triage | Hash/imphash/per-section entropy/anomaly and packing score (0 anomalies, packing 0) |
| `ref:15d566d674` | PE structure parsing | PE structure: AMD64, GUI, 10 sections, no exports, TLS directory present |
| `ref:096ff69f53` | Import table parsing | Only 64 imports from KERNEL32, including CreateMutexA/LoadLibrary/GetProcAddress |
| `ref:08e4137ce1` | String extraction | ASCII 249/UTF16 23 strings, no flags; very few plaintext strings |
| `ref:310ccd4692` | Manual string extraction | %s_%s_chunk_* format strings and import names in .rdata |
| `ref:0af40bc5db` | Manual resource parsing | Version resource masquerades as Windows Runtime Library/RuntimeBroker.exe |
| `ref:0fcc86d81b` | decompile.function | Entry-point decompilation: CreateMutexA+GetLastError 183, on-stack string construction, multi-thread creation |
| `ref:5d274082ae` | Manual section parsing | .strenc encrypted section content and entropy |
| `ref:6d3e68bf99` | Cryptographic constant identification | AES forward S-box @0x8AC60 |
| `ref:85d74909c4` | unpack.antidebug | cpuid VM probe and rdtsc timing-delta detection |
| `ref:0a98eda077` | dyn.run | Emulation observed Sleep(500ms) then LoadLibraryA(user32)+GetProcAddress(EnumDisplaySettingsW) |
| `ref:f0679f295f` | Dynamic analysis platform | Real sandbox detonation: pid 5916 single candidate, early memory dump, hollow-process full scan, rollback |
| `ref:dd1ab3d33a` | Telemetry process events | Process-creation event carries masqueraded version metadata |
| `ref:fbb94be4c5` | Network monitoring log | No DNS/connection records for this process |
| `ref:ce8d5183de` | Telemetry diff | Before/after the run only analysis-facility changes, no new autostart entries/services/tasks |
| `ref:63f36cbb4e` | Memory-dump strings | The same set of chunk format strings is visible in runtime memory |
| `telemetry:fe1d534c` | Dynamic telemetry | Dynamic telemetry recorded: 108 process/file events from monitoring components; 1 ETW short-lived process event; 21 tool/system noise items filtered |
| `etw:fe1d534c:5916` | Process event monitoring | Short-lived process event: fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a.exe (pid 5916; MD5=504C716865EC73B81186E0B20B510169,SHA256=FE1D534C696F13B25CAF2656074C5FE4129DED99FA41E051722323854DEB1C2A,IMPHASH=694A10F92EFDB5BA9C32AD08FFF67A41) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
