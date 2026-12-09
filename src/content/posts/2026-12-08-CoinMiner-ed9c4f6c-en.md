---
title: "Malware Sample Analysis: CoinMiner (PE · exe · ed9c4f6c)"
listTitle: "CoinMiner · ed9c4f6c"
published: 2026-12-08
draft: false
description: "Malicious (medium confidence): CoinMiner · miner · difficulty easy · dynamic sandbox + static decompilation"
tags: ["CoinMiner", "miner", "PE"]
family: "CoinMiner"
behaviors: ["miner"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-CoinMiner-ed9c4f6c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **CoinMiner** (uncertain) · Confidence **Medium**
> 
> Aliases: PyInstaller CoinMiner, Python coin miner
> 
> The public malware sample repository marks this SHA-256 as CoinMiner (tags include CoinMiner); the file itself is a typical PyInstaller onefile bootstrapper (containing complete bootstrapper strings such as _MEIPASS, PyMarshal_ReadObjectFromString, and pyi-runtime-tmpdir), consistent with delivering a mining payload via Python packaging. However, the file is truncated midway through .rdata, and neither the import table nor the PyInstaller archive is inside the file, so mining or outbound behavior cannot be reproduced locally; the malicious verdict is therefore based on external signatures and the packaging form, with medium confidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **CoinMiner** · aliases PyInstaller CoinMiner, Python coin miner · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | miner |
| Difficulty | easy |
| First seen | 2026-12-07 01:35:36 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ed9c4f6cc35cae6db5849f86cc5a317bce359cbd66f2290492c49972f16f9ed4/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">PyInstaller onefile packaging</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Unpack to temp directory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Deserialize Python bytecode</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">CRC32 archive verification</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">No process created after drop</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `ed9c4f6cc35cae6db5849f86cc5a317bce359cbd66f2290492c49972f16f9ed4` |
| MD5 | _Not recorded_ |
| Size | 139,264 bytes (136.0 KB) |
| Type | PE · `exe` |
| IMPHASH | _Not computed_ |
| TLSH | `T1CFD38D76A480C071C5B724784579CBF6AE7CAA711728E2CBC3B86C709F305E1667A1DE` |
| Compile time | 2018-09-04 14:43:33 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.65 (`.text`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**8** behaviors in total, each backed by evidence; **6** are statically available and **2** were obtained through dynamic analysis.

### 1. PyInstaller onefile packaging

`T1027.002` · Confidence **High** · Static

This PE is a PyInstaller onefile bootstrapper responsible for loading the Python runtime and packaged scripts from the archive at its own tail.

> **Evidence**: .rdata strings include _MEIPASS @0x20494, pyi-runtime-tmpdir @0x20568, PyInstaller identifiers @0x2065c/0x20680; entry RVA 0x79D3 is the CRT/bootstrapper startup stub.
> 
> **Source**: `ref:744c60d39b` · `ref:823c1741f4` · `ref:2779f8606c`

### 2. Unpack to temp directory

`T1027.002` · Confidence **High** · Static

At runtime it creates a _MEI<random> directory under %TEMP%, extracts the embedded Python runtime into that directory, and loads it.

> **Evidence**: strings _MEIPASS @0x20494, P_MEI%d @0x20568, base_library.zip @0x20394, pyi-runtime-tmpdir @0x20568.
> 
> **Source**: `ref:744c60d39b`

### 3. Deserialize Python bytecode

`T1059.006` · Confidence **High** · Static

It deserializes and executes the packaged Python bytecode through interfaces such as PyMarshal_ReadObjectFromString and PyImport_ExecCodeModule.

> **Evidence**: strings PyMarshal_ReadObjectFromString @0x20028, PyImport_ExecCodeModule @0x1FF30, PyEval_EvalCode @0x1FFAC.
> 
> **Source**: `ref:744c60d39b`

### 4. CRC32 archive verification

`T1140` · Confidence **Medium** · Static

Uses CRC32 to verify the integrity of archive members, which is routine zlib/PyInstaller archive handling logic.

> **Evidence**: CRC32 reflected polynomial 0xEDB88320 @0x21518; CRC32 table first entry 0x77073096 @0x2131C.
> 
> **Source**: `ref:833e1effa2`

### 5. Windowless GUI startup

`T1564.003` · Confidence **High** · Static

Built for the Windows GUI subsystem, it shows no console window on normal startup, facilitating silent residency.

> **Evidence**: PE Optional Header subsystem=2 (WINDOWS_GUI), entry RVA 0x79D3.
> 
> **Source**: `ref:823c1741f4`

### 6. Import table outside the file

`T1027.002` · Confidence **High** · Static

The PE import directory RVA 0x2A85C corresponds to file offset 0x2985C, which is past the file end 0x22000, so the loader cannot resolve imports; emulation stopped at RVA 0x2ACC8 due to accessing missing memory.

> **Evidence**: pe_parse: IMPORT rva=0x2A85C/off=0x2985C; emu_run: invalid_mem@0x2ACC8 (after 18 instructions), the RVA corresponds to file offset 0x29C68 which is also out of bounds.
> 
> **Source**: `ref:823c1741f4` · `ref:a5eaad81b0` · `ref:a740c2171e` · `ref:5cba0c8d7f`

### 7. No process created after drop

`T1059.006` · Confidence **High** · Dynamic

After the sample was dropped into the dynamic sandbox, the candidate process count was 0 within the 474-second, 824-poll observation window, and the system event log recorded no process creation for this sample image, indicating the executable failed to start.

> **Evidence**: dynamic sandbox watch record: candidate_count=0, dumped_pids=[], timeline events=[]; system process events contain only analysis tools and system processes.
> 
> **Source**: `ref:a7484335b9` · `ref:5cba0c8d7f`

### 8. No outbound connection in observation window

`T1071` · Confidence **High** · Dynamic

Network monitoring recorded no DNS, HTTP, or TCP requests initiated by the sample process within the observation window; only system services accessed Windows Update and certificate update endpoints, and no mining pool or C2 channel was established.

> **Evidence**: dynamic sandbox network log contains only svchost system update and certificate requests to ctldl[.]windowsupdate[.]com / g[.]live[.]com; no connections related to the sample image.
> 
> **Source**: `ref:a7484335b9`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (reason see "Analysis Method and Limitations" at the end).
:::

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `%TEMP%\_MEI<random>` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `packer` | `PyInstaller onefile (MSVC 2017 bootloader, 32-bit GUI)` | Yes | Static |
| `payload_archive` | `absent: PE truncated at 0x22000, PyInstaller CArchive cookie missing` | Yes | Static |
| `runtime_extract_path` | `%TEMP%\_MEI<random>` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes of `%TEMP%\_MEI<random>` and its parent-process chain, to determine whether it is a sample drop or persistence location.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not claim mining or mining-pool communication was observed in the dynamic environment: the sample failed to create a process, and there is no sample-side traffic in the network monitoring.
- Do not claim the file can run standalone: the import table and PyInstaller archive both lie beyond the end of the file, so the Windows loader cannot complete import resolution.
- Do not judge the CRC32 constant, cpuid instruction, or PEB access as ransomware encryption or anti-VM techniques: the former is for zlib/PyInstaller archive verification, and the latter two are routine code patterns of the MSVC CRT and bootstrapper.
- Do not provide specific mining pool addresses, wallets, or campaign identifiers: the Python archive is missing and the file contains no extractable configuration.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The file ends at 0x22000, midway through .rdata; the second half of .rdata, .data, .gfids, .rsrc, .reloc, the import table, and the PyInstaller CArchive are all missing, so the Python payload, configuration, mining pool, or wallet cannot be extracted.
2. After being dropped into the dynamic sandbox the sample process was never created (0 candidate processes), so runtime behavior, memory dumps, or network sessions could not be obtained, and thus back-substitution verification could not be performed.
3. Family attribution relies on the public sample repository's CoinMiner signature and the PyInstaller packaging form; the mining logic could not be independently confirmed in the local payload, hence uncertain=true.
4. It cannot be ruled out that this file is an incomplete copy of the original sample or a truncated decoy/honeypot drop.

## Evidence Index

<details>
<summary>Expand 13 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:7323a62746` | Sample triage | Hash, section table, entropy, and packing score; import symbols 0, 8 anomalies. |
| `ref:823c1741f4` | PE structure parsing | PE header: 32-bit GUI, entry RVA 0x79D3, IMPORT RVA 0x2A85C; multiple section raw regions cross EOF. |
| `ref:744c60d39b` | String extraction | PyInstaller bootstrapper strings: _MEIPASS, PyMarshal_ReadObjectFromString, pyi-runtime-tmpdir, P_MEI%d, etc. |
| `ref:2779f8606c` | disasm.function | Entry 0x79D3: call 0x7F0E (__security_init_cookie) then jmp 0x786B. |
| `ref:f73ef9e1fb` | disasm.function | 0x786B is the CRT/startup initialization flow, including indirect calls through the IAT. |
| `ref:833e1effa2` | Cryptographic constant identification | Only CRC32 constants hit (0xEDB88320 / 0x77073096); no AES/TEA or other crypto constants. |
| `ref:83b75374cb` | Import table parsing | Import table empty (dll_count=0, symbol_count=0) because the import directory falls beyond EOF. |
| `ref:858f90c411` | addr.translate | IMPORT RVA 0x2A85C corresponds to file offset 0x2985C (section .rdata). |
| `ref:a5eaad81b0` | emu.run | Emulation stopped after 18 instructions at RVA 0x2ACC8 due to invalid memory. |
| `ref:a7484335b9` | Dynamic analysis platform | Real dynamic drop: 474 seconds, 824 polls, 0 candidate processes, no dumps; no sample traffic in network logs. |
| `ev-000022` | evidence.record | Self-written script re-checks PE truncation: file 0x22000, multiple section raw ends out of bounds, CArchive cookie absent. |
| `ev-000021` | evidence.record | External public sample repository metadata: signature CoinMiner, tags CoinMiner/exe/honeypot. |
| `telemetry:ed9c4f6c` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 105; filtered tool/system noise 23 |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
