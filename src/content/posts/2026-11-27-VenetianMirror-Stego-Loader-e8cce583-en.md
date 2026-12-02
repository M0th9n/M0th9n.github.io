---
title: "Malware Sample Analysis: VenetianMirror Stego Loader (PE · exe · e8cce583)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: medium): VenetianMirror Stego Loader · loader/dropper · difficulty hard · dynamic sandbox + static decompilation"
tags: ["VenetianMirror Stego","loader","dropper","PE"]
family: "VenetianMirror Stego"
behaviors: ["loader","dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-VenetianMirror-Stego-Loader-e8cce583"
---

> [!WARNING]
> **Verdict: malicious** · Family **VenetianMirror Stego Loader** (uncertain) · Confidence **medium**
> 
> Aliases: ISLC Edited Loader, SokobanLoader, Murano Mirror Dropper
> 
> On the surface the file is a .NET WinForms "Venetian Mirror Foundry" mirror-crafting simulator (Tagalog UI, XML report export), but its startup flow is hijacked: the overridden SuspendLayout calls Kv3Runner.Run(Resources.Grok, 71680) during form initialization, reads the R/G/B channels of a 155x155 32bpp BMP column by column to rebuild a 71,680-byte PE, then converts it to a byte array via Enumerable.ToArray<byte>, loads it reflectively with Assembly.InvokeMember("Load", ...), and instantiates a type from the hidden assembly. The rebuilt stage 2 is a legitimate 32-bit .NET DLL (module name ISLC Edited.dll) whose metadata masquerades as Wagnardsoft's ISLC tool, while the actual content contains a Sokoban game form, string encryption, anti-debugging (throws "Debugger Detected" when Debugger.IsAttached) and an unused set of native API resolution / memory write wrappers. The sample has covert delivery and in-memory loading capability, making it loader/dropper-class malware; no network, child process or persistence was observed in the dynamic window.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **VenetianMirror Stego Loader** · Aliases ISLC Edited Loader, SokobanLoader, Murano Mirror Dropper · _uncertain_ |
| Confidence | **medium** |
| Behavior class | loader · dropper |
| Difficulty | hard |
| First seen | 2026-11-26 14:08:21 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake mirror simulator</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Payload hidden in bitmap</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decodes pixel payload at startup</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Reflectively loads stage 2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Single process stays resident in sandbox</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd` |
| MD5 | _Not recorded_ |
| Size | 2,565,120 bytes (2.4 MB) |
| Type | PE · `exe` |

## Behavior Analysis

There are **9** behaviors in total, each backed by evidence; **7** are statically available and **2** were obtained through dynamic analysis.

### 1. Fake mirror simulator

`T1036` · Confidence **high** · Static

The outer layer is a .NET WinForms "Venetian Mirror Foundry" simulator (Tagalog UI, XML/XSD report export) with complete normal business logic; the malicious loading logic is hidden in the SuspendLayout override of the form-initialization chain, so it triggers as soon as the application starts.

> **Evidence**: version info FileDescription='Venetian Mirror Foundry'; FoundryForm.InitializeComponent @RVA 0x5ba0, FoundryForm.SuspendLayout @RVA 0x7884
> 
> **Source**: `ref:c78e69f4df` · `ref:dd8ac1f094`

### 2. Payload hidden in bitmap

`T1027.003` · Confidence **high** · Static

"Grok" in .rsrc's .resources is a 155x155 32bpp BMP (96,154 bytes) whose pixel channels carry 71,680 bytes of executable data; the high entropy of .text (7.952) mainly comes from this large, incompressible bitmap resource.

> **Evidence**: Grok BMP @ file off 0x14fd8, 96154 bytes, 155x155x32bpp; .text entropy 7.952
> 
> **Source**: `ref:d48c61b95d` · `ref:ab7558e1c1`

### 3. Decodes pixel payload at startup

`T1140` · Confidence **high** · Static

FoundryForm.SuspendLayout calls Kv3Runner.Run(Resources.Grok, 71680), traversing the bitmap pixels in column-major order and taking R/G/B by slot%3 into a List<byte>, yielding 71,680 bytes of data (starting with MZ/PE, e_lfanew=0x80).

> **Evidence**: RVA 0x7884: call Kv3Runner.Run(Resources.Grok,71680) -> stfld jqjq; Kv3Runner.Resolve/Pick @RVA 0xcf28/0xcf4c
> 
> **Source**: `ref:ab7558e1c1` · `ref:c86d30285b`

### 4. Reflectively loads stage 2

`T1620` · Confidence **high** · Static

In InitializeComponent, jqjq is converted to byte[] via Enumerable.ToArray<byte>, Type.InvokeMember("Load", BindingFlags.InvokeMethod, ...) calls Assembly.Load, then GetExportedTypes[1] is taken and Activator.CreateInstance is called with the arguments "4F6F595A", "64786B", "VenetianMirror" to instantiate the form type in the hidden assembly.

> **Evidence**: RVA 0x5ba0 IL_0ce7: ldtoken Assembly / ldstr "Load" / call Type.InvokeMember; IL_0d1d GetExportedTypes; IL_0d56 Activator.CreateInstance
> 
> **Source**: `ref:ab7558e1c1` · `ref:c86d30285b`

### 5. Payload disguised as ISLC

`T1036` · Confidence **high** · Static

The stage-2 assembly metadata calls itself "Intelligent Standby List Cleaner (ISLC) Edited", company Wagnardsoft, version 1.0.3[.]8, but the module actually contains a Sokoban game form (the default type mx.g0's 3-string constructor, level strings, "Advanced Sokoban" prompt) and protector/anti-debug runtime code.

> **Evidence**: stage2 assembly attrs 'ISLC Edited'/'Wagnardsoft'/1.0.3[.]8; user strings 'Advanced Sokoban','Level Complete','Debugger Detected'
> 
> **Source**: `ref:e2d21f8f9a` · `ref:8367f0ff0e`

### 6. Anti-debug self-protection

`T1622` · Confidence **high** · Static

The stage-2 mx.g0 constructor calls jTg.ET2.ln5; that method checks Debugger.IsAttached and, when true, throws a "Debugger Detected" exception to terminate execution. Protector code for string encryption, DynamicMethod/ILGenerator, and resource XOR/reordering is also present.

> **Evidence**: stage2 RVA 0x82b4 ln5: call Debugger.get_IsAttached / newobj Exception("Debugger Detected") / throw; mx.g0..ctor @0x2128 call ln5
> 
> **Source**: `ref:e2d21f8f9a` · `ref:c86d30285b`

### 7. Built-in injection primitives not triggered

`T1106` · Confidence **medium** · Static

Stage 2 contains delegate wrappers that dynamically resolve VirtualAlloc, VirtualProtect, WriteProcessMemory, OpenProcess and CloseHandle via kernel32!LoadLibrary/GetProcAddress, plus an AES-256-CBC resource decryption function with hardcoded key/IV; however, the static call graph shows no call sites for these wrappers on the sample's execution path, making them dormant/protector residual capabilities.

> **Evidence**: jTg.ET2.Cne/mnE/Bnh/WnO/Qnc @0x866c/0x86c8/0x8730/0x878c/0x87e8; onH @0x8904 AES key/IV; no callers for each method in IL
> 
> **Source**: `ref:c86d30285b` · `ref:e2d21f8f9a`

### 8. Sandbox single-process resident

`T1204.002` · Confidence **high** · Dynamic

The sample really executed in an isolated Windows dynamic sandbox and stayed resident after process pid 1080 was created; within the observation window there were 2 scheduled memory dumps (t0/t3, 18 files, including the process dmp and clr.dll modules), whole-disk monitoring-component scans produced 0 hits, and the timeline contains only this one process event with no child processes.

> **Evidence**: watch timeline: candidate_count=1, pid=1080, det_dump_files=18, events=1; no child processes
> 
> **Source**: `ref:dfc249262a`

### 9. Same-process CLR load residency

`T1620` · Confidence **medium** · Dynamic

The two process memory dumps contain the process_1080 sample dump plus clr.dll and its import table, showing the .NET runtime was loaded and resident inside the sample process, consistent with "reflectively load stage 2, then instantiate a hidden type in the same process"; no new host process was created during this period.

> **Evidence**: watch timeline detonator_dumps: 1080/t0 and 1080/t3 sample.*.dmp + process_1080/7ffe763f0000.clr.dll(.imports.txt)
> 
> **Source**: `ref:dfc249262a` · `ref:e57cb5d02b`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end of this report).
:::

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `stage2_carrier` | `Resources.Grok: 155x155 32bpp BMP, 96154 bytes, embedded in .rsrc .resources at file offset 0x14fd8` | Yes | Static |
| `stage2_decode` | `Kv3Runner.Run(bmp, 71680): slot=0..71679, pixelIndex=slot/3, channel=slot%3, GetPixel(pixelIndex/height, pixelIndex%height), R/G/B selected by channel` | Yes | Static |
| `stage2_sha256` | `ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e` | Yes | Static |
| `stage2_module` | `ISLC Edited.dll (PE32 .NET DLL, 71680 bytes, 3 sections)` | Yes | Static |
| `loader_ctor_args` | `4F6F595A / 64786B / VenetianMirror (passed to stage2 mx.g0(string,string,string))` | No | Static |
| `encryption_algo` | `AES-256-CBC with embedded key/IV (stage2 jTg.ET2.onH, present but not invoked on observed path)` | No | Static |
| `c2_hosts` | `none observed (no network APIs in either stage; no sample-originated traffic in dynamic window)` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge that process injection, credential theft or ransomware was carried out merely because stage 2 contains AES/Rijndael and API names such as VirtualAlloc/WriteProcessMemory — these wrappers have no call sites in the static call graph, and no injection or memory writes were observed in the dynamic window.
- Do not claim C2 or data exfiltration: neither stage has System.Net/socket dependencies, and the dynamic network-monitoring log contains no domain resolution or connection initiated by the sample process.
- Do not assert persistence: no registry, service, scheduled task or startup-item writes were observed; this dynamic collection obtained no telemetry diff and cannot prove persistence.
- Do not treat "ISLC Edited / Wagnardsoft" as a real vendor program or attribute it to a known family on that basis — the metadata is a disguise, and stage 2 is actually Sokoban game code and protector code.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e`) |

**Limitations and pending verification**

1. The dynamic-sandbox collection-stage zip was not retrieved (collect failed); only the host-side live timeline and the network-monitoring log were obtained; prep_baseline/collect_state telemetry is unavailable, so whether registry/file/service-level writes occurred cannot be confirmed.
2. The memory dump files are under the guest C:\dyn\out; collection failed and the instance has been rolled back, so the dump contents could not be reviewed on the host; only the paths, sizes and hashes from the timeline can be cited.
3. Stage 2 contains AES decryption, kernel32 API resolution and process memory write wrappers, but there are no call sites in the static call graph and none were observed dynamically, so it cannot be asserted that injection/encrypted exfiltration was performed.
4. No multi-engine/public sandbox intelligence was obtained; the family name is a candidate name based on our own evidence, and there is a three-way naming conflict of "simulator — ISLC — Sokoban".
5. Neither the static imports of the two stages nor the dynamic window show any network behavior, so no C2 can be given; if an untriggered deeper payload exists, this report does not cover it.

## Evidence Index

<details>
<summary>Expand 6 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | Outer sha256=e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd, size=2565120 |
| `ev-000004` | Sample triage | Two sections; .text entropy 7.952, 0 imports, packing likelihood 0.6 |
| `ev-000005` | String extraction | Outer strings: VenetianMirror.Forms.*, Kv3Runner, XML/XSD, Tagalog UI; no external URL/network strings |
| `ev-000006` | String extraction | Stage-2 strings: ISLC Edited.dll, AES/Rijndael, Debugger Detected, Sokoban, Read/Write Memory, etc. |
| `ev-000007` | evidence.record | Script reproduced the pixel decoding: Grok BMP -> 71680-byte PE (.NET DLL), sha256=ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e |
| `ev-000008` | evidence.record | Dynamic sandbox: pid 1080 really executed and stayed resident, t0/t3 two dumps of 18 files, no child processes, network monitoring no sample egress |

</details>

---

_The sample in this report is not public, IOCs have been defanged, and this is for security research only._
