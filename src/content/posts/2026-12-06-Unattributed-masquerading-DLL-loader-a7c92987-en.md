---
title: "Malware Sample Analysis: Unattributed masquerading DLL loader (PE · exe · a7c92987)"
listTitle: "loader/dropper · a7c92987"
published: 2026-12-06
draft: false
description: "Malicious (low confidence): Unattributed masquerading DLL loader · loader/dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["loader", "dropper", "PE"]
behaviors: ["loader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-Unattributed-masquerading-DLL-loader-a7c92987"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed masquerading DLL loader** (doubtful) · Confidence **Low**
> 
> This DLL has an empty import table, yet embeds ntdll.dll, kernel32.dll and 23 API names at the tail of .rdata, and resolves them one by one through native interfaces during load initialization (including VirtualAlloc, VirtualProtect, CreateProcessW, CreateProcessA, WriteFile, GetTempPathW). The export table masquerades as libcurl.dll with 54 curl_* names, while the version resource claims imecore.dll / Clipboard History Host / Litware Devices, three mutually contradictory identities. The ~10MB .rdata and the tfevavxr section are inflated with cyclic pseudoword text interleaved with random bytes. This combination matches the evasion and loading tradecraft of a masquerading loader/dropper, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed masquerading DLL loader** · _doubtful_ |
| Confidence | **Low** |
| Behavior class | loader · dropper |
| Difficulty | medium |
| First seen | 2026-12-06 13:50:48 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/a7c92987558f477c83636364c86f6022ab6b3f7eea84c34948e447c5197480c4/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Resolves 23 APIs at load time</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Resolves process-create and file-write APIs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Forged libcurl export table</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Version resource spoofs IME component</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Embedded API name resolution table</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `a7c92987558f477c83636364c86f6022ab6b3f7eea84c34948e447c5197480c4` |
| MD5 | _not recorded_ |
| Size | 10,295,160 bytes (9.8 MB) |
| Type | PE · `exe` |
| IMPHASH | _not computed_ |
| TLSH | _not collected_ |
| Compile time | 2026-12-06 12:01:34 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.51 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**8** behaviors in total, each backed by evidence; **6** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Resolves 23 APIs at load time

`T1106` · Confidence **High** · Dynamic

During module initialization it resolves 23 Win32 APIs one by one by name through ntdll!LdrGetProcedureAddress, with the call site at pc=0x18001cd51, i.e. dynamic API resolution that does not rely on the import table.

> **Evidence**: dyn.run recorded 23 ntdll.LdrGetProcedureAddress calls; the API name table is located at .rdata off 0x9A6DF8 onward
> 
> **Source**: `ref:a45a105fd8` · `ref:5a4af1451b`

### 2. Resolves process-creation and file-write APIs

`T1105` · Confidence **Medium** · Dynamic

The resolution list includes GetTempPathW, CreateFileW, WriteFile, CloseHandle, CreateProcessW, CreateProcessA, WaitForSingleObject, giving it the capability to write data to disk and launch child processes; this run observed only the resolution action, not actual calls.

> **Evidence**: the 23 names returned by dyn.run include CreateProcessW/CreateProcessA/WriteFile/GetTempPathW; the corresponding name table is at the tail of .rdata
> 
> **Source**: `ref:a45a105fd8` · `ref:8c2ca2d8fd`

### 3. Forged libcurl export table

`T1036.005` · Confidence **High** · Static

The export table declares the DLL name libcurl.dll and exports 54 curl functions such as curl_easy_*, curl_multi_*, and curl_share_*, used to disguise the file as a legitimate networking library.

> **Evidence**: pe.exports: dll_name=libcurl.dll, count=54, first export curl_easy_cleanup RVA 0x15F70
> 
> **Source**: `ref:f82db2daf5` · `ref:721b4b1027`

### 4. Version resource spoofs IME component

`T1036.005` · Confidence **High** · Static

The version resource declares CompanyName=Litware Devices, FileDescription=User-mode helper library, InternalName=imecore, OriginalFilename=imecore.dll, ProductName=Clipboard History Host, FileVersion=3.8.15069.646, conflicting with the export table naming.

> **Evidence**: VS_VERSION_INFO fields parsed at .rsrc raw data offset 10293760
> 
> **Source**: `ref:2c34d946db` · `ref:621a76355a`

### 5. Embedded API name resolution table

`T1027` · Confidence **High** · Static

The tail of .rdata stores contiguous wide strings for ntdll.dll and kernel32.dll plus 23 API names (VirtualProtect, LoadLibraryA, GetProcAddress, VirtualAlloc, VirtualFree, HeapAlloc, HeapFree, GetProcessHeap, LocalAlloc, LocalFree, GetTempPathW, GetTickCount, lstrcpyW, lstrcatW, lstrlenW, CreateFileW, WriteFile, CloseHandle, CreateProcessW, CreateProcessA, WaitForSingleObject, Sleep, CreateThread), used together with the zero import table.

> **Evidence**: contiguous ASCII name table from .rdata off 0x9A6DF8; pe.imports returned 0 imported symbols
> 
> **Source**: `ref:8c2ca2d8fd` · `ref:5a4af1451b` · `ref:95bcdd2694`

### 6. Control-flow obfuscation and indirect jumps

`T1027` · Confidence **High** · Static

FUN_18001b380 and its neighboring region use heavy meaningless arithmetic, always-true/always-false opaque predicates, and jmp rdx to jump into the next instruction block, concealing the real control flow.

> **Evidence**: imul/shr/and/sete combinations appear from the 0x1B380 area and jmp rdx at 0x1B3F0; 0x1BF40 is the CRT startup routine
> 
> **Source**: `ref:b6275cd02a` · `ref:92d03f36c6`

### 7. 10MB text-padding inflation

`T1027.001` · Confidence **High** · Static

The ~10MB .rdata is padded with readable pseudoword text in a 192-byte cycle (e.g. oemcx ozzoanq ecllxeq chmzq) alternating with random bytes; the tfevavxr section of 167,424 bytes has the same structure and carries a tfevavxr marker inside the padding stream, used for binary inflation and to hinder analysis.

> **Evidence**: scan.triage: .rdata 10,008,576 bytes, tfevavxr 167,424 bytes; padding cycle 192; tfevavxr marker appears near off 0x31EC0
> 
> **Source**: `ref:04a3f7786b` · `ref:1d25b4d1ca` · `ref:621a76355a`

### 8. Zero import table delivery

`T1027` · Confidence **High** · Static

The PE import directory has RVA/Size of 0, the file declares no static imported DLLs, and everything relies on runtime resolution, evading detection based on the import table and imphash.

> **Evidence**: pe.parse: IMPORT rva=0 size=0; pe.imports: dll_count=0, symbol_count=0, imphash empty
> 
> **Source**: `ref:95bcdd2694` · `ref:721b4b1027`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `export_dll_name` | `libcurl.dll` | No | Static |
| `resource_original_filename` | `imecore.dll` | No | Static |
| `resource_product_name` | `Clipboard History Host` | No | Static |
| `api_resolver` | `ntdll!LdrGetProcedureAddress + 23-entry kernel32 API name table` | Yes | Static |
| `padding_section` | `tfevavxr (167424 bytes) + .rdata ~10MB, 192-byte-cycle pseudoword text padding` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOC directly usable for blocking; hunting is recommended using the static fingerprints and behavioral characteristics in "Sample Identification", with re-verification in an isolated environment.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- The mere presence of CreateProcessW/CreateProcessA/WriteFile in the resolution table does not prove the sample wrote files or launched child processes; this dynamic observation recorded no such calls.
- Exporting curl_* does not make this a legitimate libcurl library: the export names contradict the version resource and file name, and there is a zero import table, control-flow obfuscation, and dynamic API resolution.
- It must not be reported as a specific family such as ransomware, stealer, or banker: no file encryption, browser/credential theft, or credential access was found.
- It cannot be asserted that network egress or C2 exists: no URL, domain, or IP strings were found in the file.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. When the DLL was directly submitted to the real sandbox, no new process was created and there were no file or network events (timeline candidates=0, events=[]); no landing behavior could be obtained, reproduced=false.
2. Dynamic API resolution was observed only in user-mode emulation; whether CreateProcess/WriteFile and others are actually called could not be proven, and the related capabilities are judged at medium confidence.
3. No C2, URL, domain, or IP was found; no decrypted second-stage payload was observed, and the tfevavxr and .rdata padding data were not fully reversed.
4. No vendor-engine, YARA, or public-sandbox comparison was performed; the family is an unattributed description, and confidence is low.

## Evidence Index

<details>
<summary>Expand 22 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:04a3f7786b` | Sample triage | Hash/section entropy/anomaly/packing score: .rdata 10,008,576 bytes, imported symbols 0, packing 0.25 |
| `ref:95bcdd2694` | Import table parsing | dll_count=0, symbol_count=0, imports=[], imphash empty |
| `ref:721b4b1027` | PE structure parsing | AMD64 DLL, entry RVA 0x16B40, IMPORT/EXPORT directories and 6-section layout |
| `ref:f82db2daf5` | pe.exports | dll_name=libcurl.dll, 54 curl_* exports and their RVAs |
| `ref:10e7fa9e49` | String extraction | ASCII/UTF16 strings and flag regex hits; the bulk is cyclic pseudoword text |
| `ref:1c43ceee3f` | disasm.function | Entry 0x16B40: cmp edx,1 / DLL_PROCESS_ATTACH branch and calls CRT startup |
| `ref:9cb2227bfb` | disasm.function | Exported curl_easy_cleanup (0x15F70) implementation snippet |
| `ref:7f9fd87250` | decompile.symbols | 114 functions and string view, confirming export implementations and padding text |
| `ref:d1de9c1602` | script | Locates libcurl/LoadLibrary/VirtualAlloc markers, tfevavxr section header, and zip contents |
| `ref:8c2ca2d8fd` | script | Extracts the 23-entry API name table and libcurl.dll string from the .rdata tail |
| `ref:1d25b4d1ca` | script | Confirms PE timestamp, MZ as a false positive inside padding, 192-byte padding cycle |
| `ref:5a4af1451b` | script | Dumps the .rdata tail: ntdll/kernel32 wide strings, API table, binary blob, and export directory |
| `ref:b6275cd02a` | disasm.function | 0x1B380 region: heavy arithmetic/comparison and jmp rdx indirect jumps |
| `ref:92d03f36c6` | disasm.function | 0x1B3F0 opaque predicates and an indirect jump to the next block |
| `ref:22a91ad572` | disasm.function | 0x1BF40 CRT startup routine: copies initialization bytes item by item and calls the startup function |
| `ref:a45a105fd8` | dyn.run | User-mode emulation observed 23 ntdll.LdrGetProcedureAddress calls, pc=0x18001cd51, no file/network events |
| `ref:e70270c5cd` | Dynamic analysis platform | Real sandbox submission: candidates=0, dumped_pids=[], timeline events=[], no child process produced |
| `ref:2c34d946db` | script | Parses the .rsrc version resource: Litware Devices / imecore.dll / Clipboard History Host / 3.8.15069.646 |
| `ref:621a76355a` | script | Dumps the tfevavxr marker in the padding stream near 0x31EC0 and .rsrc resource strings |
| `ref:705269c467` | script | Lists the 48 members and sizes of the sandbox artifact zip |
| `ref:c4a320717b` | script | Reads the watch timeline, hollows summary, and network monitoring log: no sample process or session |
| `telemetry:a7c92987` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 101; filtered tool/system noise 22 |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
