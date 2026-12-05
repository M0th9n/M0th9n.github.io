---
title: "Malware Sample Analysis: ValleyRAT/Winos lineage loader (candidate) · (PE · exe · 2d443cae)"
listTitle: "ValleyRAT/Winos 系加载器（候选） · 2d443cae"
published: 2026-12-04
draft: false
description: "Malicious (low confidence): ValleyRAT/Winos lineage loader (candidate) · loader · difficulty medium · static decompilation (dynamic execution did not yield runtime behavior)"
tags: ["ValleyRAT/Winos 系加载器（候选）", "loader", "PE"]
family: "ValleyRAT/Winos 系加载器（候选）"
behaviors: ["loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static decompilation (dynamic execution did not yield runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-ValleyRAT-Winos-系加载器-候选-2d443cae"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ValleyRAT/Winos lineage loader (candidate)** (doubtful) · Confidence **Low**
> 
> Aliases: Silver Fox, Yinhu, Winos 4.0, ValleyRAT loader
> 
> The sample masquerades as the legitimate compression library libzipw.dll, proxying all zip* exports to libzipw_orig.dll in the same directory; once the host calls zipEX and the original library returns success, it walks three directory levels up from its own path to locate version.dll and msc.dat, executing the former's Start export via rundll32 and the latter via cmd.exe with the silent argument. This proxy side-loading and dual-payload launch logic is directly visible in the decompilation, making it a malicious loader.

## Overview

| Item | Details |
|:--|:--|
| Family | **ValleyRAT/Winos lineage loader (candidate)** · aliases Silver Fox, Yinhu, Winos 4.0, ValleyRAT loader · _doubtful_ |
| Confidence | **Low** |
| Behavior class | loader |
| Difficulty | medium |
| First seen | 2026-12-02 06:38:08 |
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/2d443cae5cb454ee214a6944f703c338e576252cee375bdd62ee93467f9f7b97/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguise as ZIP component, proxy exports</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Cache payload root directory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Launch DLL payload via rundll32</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Silently launch msc.dat via cmd</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Hide child process windows</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `2d443cae5cb454ee214a6944f703c338e576252cee375bdd62ee93467f9f7b97` |
| MD5 | _Not recorded_ |
| Size | 138,752 bytes (135.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `33a98ad618a47baccb601974cde0ba55` |
| TLSH | `T134D36C1BB3E500BFE177963989A30645E776B81107609BFF0394536A2F237D19E3AB21` |
| Compile time | 2026-11-29 05:11:53 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.49 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

There are **6** behaviors in total, each with attached evidence, and all of them are statically available.

### 1. Disguise as a ZIP component and proxy exports

`T1036.005` · Confidence **High** · Static

The DLL is named libzipw.dll and exports 13 zip* functions; each export first calls FUN_180001100, which replaces the last segment of its own module path with libzipw_orig.dll, loads it with LoadLibraryW, and then forwards the same-named function obtained via GetProcAddress.

> **Evidence**: export table dll_name=libzipw.dll with 13 zip* exports; FUN_180001100 @RVA 0x1100 calls LoadLibraryW(libzipw_orig.dll) and GetProcAddress; zipBuf2File @RVA 0x14D0 forwards the same-named export
> 
> **Source**: `ref:e38883cfda` · `ref:a916a9c661` · `ref:d4c2cf1fa1`

### 2. Cache the payload root directory

`T1083` · Confidence **High** · Static

On DLL_PROCESS_ATTACH, DllMain takes the full module path and truncates three path components in a row, then writes the result into the global wide-character buffer DAT_180021ab0 as the root directory for subsequent lookups of version.dll and msc.dat.

> **Evidence**: FUN_180001000 @RVA 0x1000 calls FUN_1800027c0(path, 0x5C) three times and writes zero; FUN_1800027c0 @RVA 0x27C0 is a wide-character lookup function
> 
> **Source**: `ref:0909825955` · `ref:cc0ab0bad2` · `ref:15e673ea39`

### 3. Launch the DLL payload via rundll32

`T1218.011` · Confidence **High** · Static

If version.dll exists in the root directory, the sample assembles "%SystemRoot%\System32\rundll32.exe" "<version.dll path>",Start and calls CreateProcessW to execute it, invoking the Start export inside.

> **Evidence**: FUN_180001360 @RVA 0x1360 uses the 0x1800163A0 format string and calls FUN_180001230; FUN_180001230 @RVA 0x1230 calls CreateProcessW
> 
> **Source**: `ref:61db1696d0` · `ref:3381919316` · `ref:2bc3184735`

### 4. Silently launch msc.dat via cmd

`T1059.003` · Confidence **High** · Static

If msc.dat exists in the root directory, the sample assembles "%SystemRoot%\System32\cmd.exe" /c ""<msc.dat path>" silent" and calls CreateProcessW to execute it, running silently with the silent argument.

> **Evidence**: FUN_180001360 @RVA 0x1360 uses the 0x1800163F0 format string and calls FUN_180001230; the strings "%s\msc.dat" and " silent" are located in .rdata at RVA 0x16380/0x163F0
> 
> **Source**: `ref:61db1696d0` · `ref:3381919316` · `ref:2bc3184735`

### 5. Hide child process windows

`T1564.003` · Confidence **High** · Static

When the two payload paths are launched, the dwCreationFlags of CreateProcessW is fixed at 0x08000000 (CREATE_NO_WINDOW), so the child processes display no window.

> **Evidence**: FUN_180001230 @RVA 0x1230 passes 0x8000000 to CreateProcessW; dwShowWindow is 0
> 
> **Source**: `ref:3381919316`

### 6. Trigger the payload after zipEX succeeds

`T1574.001` · Confidence **High** · Static

Only when the host calls the proxy export zipEX and the original library returns 1 does it call FUN_180001360 to execute the two payload launch paths; the other exports only forward functions.

> **Evidence**: zipEX @RVA 0x1660: calls FUN_180001100, then calls the original library's zipEX through a function pointer, and calls FUN_180001360 when the return value is 1
> 
> **Source**: `ref:7c57fe4b63` · `ref:a916a9c661` · `ref:61db1696d0`


## IOCs (Defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end of the report).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `..\..\..\version.dll (three levels up from the DLL's directory)` (high confidence)
- `..\..\..\msc.dat (three levels up from the DLL's directory)` (high confidence)
- `libzipw_orig.dll (in the same directory as the DLL)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `proxy_dll` | `libzipw_orig.dll` | Yes | Static |
| `trigger_export` | `zipEX` | Yes | Static |
| `payload_1` | `<three levels up from the DLL>\version.dll` | Yes | Static |
| `payload_1_export` | `Start` | Yes | Static |
| `payload_2` | `<three levels up from the DLL>\msc.dat` | Yes | Static |
| `payload_2_args` | `silent` | Yes | Static |
| `launch_flags` | `CREATE_NO_WINDOW (0x08000000)` | Yes | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes and parent process chain of `..\..\..\version.dll (three levels up from the DLL's directory)`, `..\..\..\msc.dat (three levels up from the DLL's directory)`, and `libzipw_orig.dll (in the same directory as the DLL)` to determine whether they are sample drop or persistence locations.

> The above is a draft of remediation recommendations based on the evidence in this report; block/alert rules must be validated in the target environment before deployment.

## Common Misjudgments to Avoid

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not conclude that the sample has anti-debug/anti-VM capability merely because it imports IsDebuggerPresent or contains cpuid in the code; these traces come from MSVC runtime initialization and CPU feature detection, with no malicious call chain supporting them.
- The sample itself contains no network components or C2 addresses; the follow-on capabilities and outbound addresses of version.dll or msc.dat must not be attributed to this file.
- Do not treat the libzipw_orig.dll proxy as an ordinary library upgrade or compatibility layer; the proxy keeps the host's calls working while covering the payload launch logic that runs after zipEX succeeds.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Unpacking | No |

**Limitations and Pending Verification**

1. The sample is a DLL and requires an external host program that calls zipEX to load it; direct detonation in the sandbox produced no processes or network behavior derived from the sample, so no runtime evidence was obtained.
2. version.dll and msc.dat are not included in the sample, so their functionality, encryption and real C2 cannot be analyzed, and the follow-on attack chain cannot be confirmed.
3. The family attribution lacks family-specific strings, YARA hits, configuration or vendor naming corroboration; it is only a candidate judgment based on behavioral similarity.
4. No sample-related network connections were captured during the dynamic window; the cmd.exe records in the network monitoring log come from the analysis environment's own DNS cleanup operations.
5. For anti-debugging, only runtime library imports and cpuid feature detection were seen; no active anti-debug logic was found.

## Evidence Index

<details>
<summary>Expand 18 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:2ef20a8fd1` | Sample triage | Hash, section entropy, import surface, structural anomalies and packing score |
| `ref:b1a94f1bae` | PE structure parsing | 64-bit DLL, entry RVA 0x1F70, export dll_name, import table |
| `ref:e38883cfda` | pe.exports | the 13 zip* exports of libzipw.dll |
| `ref:1acab1f57b` | Import table parsing | imports only 74 functions from KERNEL32.dll |
| `ref:2bc3184735` | String extraction | extracts libzipw_orig.dll, version.dll, msc.dat, rundll32 and cmd.exe command templates |
| `ref:6bdb23ddbb` | Cryptographic constant identification | no cryptographic constants found |
| `ref:a916a9c661` | decompile.function | FUN_180001100 proxies the loading of libzipw_orig.dll |
| `ref:0909825955` | decompile.function | FUN_180001000's DllMain truncates three path levels and caches them |
| `ref:15e673ea39` | decompile.function | FUN_180001e30's DllMainCRTStartup calls FUN_180001000 |
| `ref:cc0ab0bad2` | decompile.function | FUN_1800027c0 is a wide-character lookup function |
| `ref:7c57fe4b63` | decompile.function | zipEX calls FUN_180001360 after the original library returns 1 |
| `ref:61db1696d0` | decompile.function | FUN_180001360 builds and executes the version.dll and msc.dat launch commands |
| `ref:3381919316` | decompile.function | FUN_180001230 calls CreateProcessW with CREATE_NO_WINDOW |
| `ref:d4c2cf1fa1` | decompile.function | zipBuf2File proxies the same-named export |
| `ref:6954df39c7` | dyn.run | emulation shows only runtime initialization APIs, with no file/network/registry behavior |
| `ref:c7452bbf0c` | unpack.antidebug | IsDebuggerPresent import and cpuid feature detection traces |
| `ref:c6c5bb6895` | Dynamic analysis platform | within the dynamic detonation window there are no sample-derived processes, no memory dump candidates and no sample-related network events |
| `telemetry:2d443cae` | Dynamic telemetry | dynamic telemetry recorded: 103 process/file events from monitoring components; 22 tool/system noise entries filtered |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
