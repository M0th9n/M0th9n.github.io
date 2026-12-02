---
title: "Malware Sample Analysis: Unknown Go station-logistics simulator with Defender MpClient export masquerade (PE · exe · 19a702f6)"
published: 2026-11-29
draft: false
description: "Gray/PUA (low confidence): Unknown Go station-logistics simulator with Defender MpClient export masquerade · benign · difficulty hard · dynamic sandbox + static decompilation"
tags: ["PE"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-Unknown-Go-station-logistics-simulator-with-Defender-MpClient-export-masquerade-19a702f6"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **Unknown Go station-logistics simulator with Defender MpClient export masquerade** (doubtful) · Confidence **low**
> 
> The sample is a heavily obfuscated Go shared library whose export table deliberately masquerades as the interfaces of Windows Defender's MpClient components, showing clear signs of disguise and anti-analysis evasion; however, static decompilation and pure emulated execution show that its visible functionality is a station/freight inventory simulation (initializing stations, recording freight, computing inventory and auditing), and no file, registry, network, persistence, or injection behavior was observed. It is therefore judged a potentially unwanted program rather than malware with proven functionality.

## Quick overview

| Item | Content |
|:--|:--|
| Family | **Unknown Go station-logistics simulator with Defender MpClient export masquerade** · _doubtful_ |
| Confidence | **low** |
| Behavior class | benign |
| Difficulty | hard |
| First seen | 2026-11-29 06:40:23 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Defender export masquerade</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Obfuscated Go symbols and module names</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Shared library awaiting host load</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Init on load and create threads</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Emit station simulation text</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a` |
| MD5 | _Not recorded_ |
| Size | 5,821,832 bytes (5.6 MB) |
| Type | PE · `exe` |

## Behavior analysis

**8** behaviors in total, each backed by evidence; **6** were obtained statically and **2** through dynamic analysis.

### 1. Defender export masquerade

`T1036` · Confidence **high** · Static

The sample's export table contains interfaces with the same names as Windows Defender MpClient components, such as MpAllocMemory, MpClientUtilExportFunctions, and MpConfigOpen/MpConfigGetValue/MpConfigSetValue, but the exported DLL name is the generic file.exe, not MpClient.dll.

> **Evidence**: PE export directory .edata: MpConfigOpen rva 0x2b7d00, MpAllocMemory rva 0x2b7c40; exported DLL name file.exe
> 
> **Source**: `ref:f47bb68ca7` · `ref:365a480530`

### 2. Obfuscated Go symbols and module names

`T1027` · Confidence **high** · Static

The binary was built with Go 1.25.4, main package function names were replaced with random identifiers (such as main.kvolu, main.Ozpttjg.Saicnzv), the module path is the random string YukgvKfLRDaiDlQeF, and it was built with -trimpath and c-shared enabled.

> **Evidence**: Go buildinf: path YukgvKfLRDaiDlQeF, build -trimpath=true -buildmode=c-shared; main.* randomly named in pclntab
> 
> **Source**: `ref:3ed7ec0669` · `ref:68115b8667` · `ref:d44102ccf3`

### 3. Shared library awaiting host load

`T1574.002` · Confidence **medium** · Static

The PE header is marked IMAGE_FILE_DLL, the entry point is DllMainCRTStartup, and the build mode is c-shared; it is designed to be loaded by an external host, which then runs the Go main logic. No specific host or side-loading landing point was found this time.

> **Evidence**: characteristics=IMAGE_FILE_DLL; entry rva 0x1350 DllMainCRTStartup; build -buildmode=c-shared
> 
> **Source**: `ref:1d99bcc175` · `ref:3ed7ec0669`

### 4. Initialization and thread creation at load time

`T1106` · Confidence **high** · Dynamic

During emulated execution it initializes critical sections, allocates TLS, creates runtime threads, and dynamically loads bcryptprimitives.dll, then enters the main logic.

> **Evidence**: Dynamic emulation: InitializeCriticalSection / TlsAlloc / CreateThread / LoadLibraryExW(bcryptprimitives.dll)
> 
> **Source**: `ref:c03b8c3e01`

### 5. Output of station simulation text

`T1106` · Confidence **high** · Dynamic

The main logic writes a large amount of station/freight simulation strings to standard output via WriteFile (such as STATION OVERVIEW, Orbital freight ... complete, Inventory ... after moves), then calls ExitProcess(2) to end the process.

> **Evidence**: Dynamic emulation: GetStdHandle/WriteFile about 100 times, ExitProcess(2) at the end
> 
> **Source**: `ref:c03b8c3e01`

### 6. Anti-debug probing characteristics

`T1622` · Confidence **low** · Static

The static feature scan hit the GetThreadContext import as well as rdtsc, int 2Dh, and cpuid instruction fragments, which may indicate debugger/virtual-machine probing capability, but these may also be code generated by the Go runtime and compiler.

> **Evidence**: Static scan: GetThreadContext import; rdtsc @rva 0x2d259; int 2Dh @rva 0xca0af; cpuid @rva 0x2c28
> 
> **Source**: `ref:d0e81fc250`

### 7. Maintaining a commodity inventory ledger

`T1106` · Confidence **high** · Static

Ybusadii looks up a commodity by name in the structure table and accumulates inventory; when stock would go negative it returns the error movement rejected: negative stock for, and generates movement records in the form %s %s %+d -> %d.

> **Evidence**: Decompiled main.(*Ozpttjg).Ybusadii: strings "movement rejected: negative stock for ", format "%s %s %+d -> %d"
> 
> **Source**: `ref:974fbbbdf6`

### 8. Sorting the inventory structure

`T1106` · Confidence **high** · Static

Saicnzv copies the commodity structure slice and sorts it with sort.Slice using a comparator, and the result is passed back to the reporting/audit logic.

> **Evidence**: Decompiled main.(*Ozpttjg).Saicnzv: runtime.growslice + sort.Slice + comparator func1
> 
> **Source**: `ref:a216c73c5d`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis method and limitations" at the end for the reason).
:::

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `embedded_station_id` | `SID-ORBITAL-VAULT-7F3A91` | No | Static |

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; please take note when citing this report.

- The presence of MpAllocMemory/MpClientUtilExportFunctions/MpConfig* in the export table alone does not establish that the sample will tamper with or disable Windows Defender—no Defender configuration access, registry writes, or related call chains were observed.
- Go symbol obfuscation, the c-shared form, and anti-debug instruction fragments alone cannot justify classifying the sample as a malicious loader or injector—no injection, persistence, or network behavior was observed.
- The station/freight text written to standard output during emulation must not be taken as C2 communication or encrypted configuration—both the string semantics and the code logic point to a local logistics simulation.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is an IMAGE_FILE_DLL shared library and was not detonated by being loaded through a host in a real Windows sandbox; reproduced=false; dynamic behavior comes only from emulated execution.
2. The main function is very large (the single-file main.go exceeds 17,000 lines), so only the sorting, inventory movement, C export wrappers, and part of the main flow were decompiled and checked; not every function was exhausted line by line.
3. In the emulation environment the standard output handle is invalid, the console text suffers from pointer-resolution errors and truncation, and the program ends with exit code 2, so the full semantics of the output content cannot be completely reconstructed.
4. No vendor engine, signature, or public sandbox intelligence was obtained, so family can only be given as a candidate description and the specific family cannot be confirmed.

## Evidence index

<details>
<summary>Expand 15 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:3d384b1160` | Sample triage | Hash, section entropy, import/export scale and packing score (not packed) |
| `ref:1d99bcc175` | PE structure parsing | PE64 DLL structure: 19 sections, entry rva 0x1350, IMAGE_FILE_DLL |
| `ref:f47bb68ca7` | pe.exports | 13 exports, including MpAllocMemory/MpClientUtilExportFunctions/MpConfig*, dll_name=file.exe |
| `ref:3d4ea6d919` | Import table parsing | Only KERNEL32/msvcrt, 80 imports in total, including GetThreadContext/VirtualAlloc/VirtualProtect etc. |
| `ref:3ed7ec0669` | script | Parsed Go buildinf: go1.25.4, path YukgvKfLRDaiDlQeF, -buildmode=c-shared, -trimpath=true |
| `ref:68115b8667` | script | Parsed pclntab, located main.main and main package function RVAs; main.main rva 0x13bf60 |
| `ref:8f7f89874b` | script | String scan hit SID-ORBITAL-VAULT-7F3A91, STATION OVERVIEW, Orbital freight etc. |
| `ref:77a14da6ac` | String extraction | 11857 ASCII strings, no flag hits; theme is station/freight simulation |
| `ref:325bcc32f8` | Cryptographic constant identification | No AES/SHA/MD5/TEA/CRC/base64 constants hit |
| `ref:d0e81fc250` | unpack.antidebug | Static hits for GetThreadContext, rdtsc, int 2Dh, cpuid fragments |
| `ref:c03b8c3e01` | dyn.run | Emulated execution: created threads, loaded bcryptprimitives.dll, about 100 WriteFile outputs of simulation text, ExitProcess(2); no file/network/registry events |
| `ref:0a139657b8` | unpack.detect | No packing found, packing score 0 |
| `ref:974fbbbdf6` | decompile.function | main.(*Ozpttjg).Ybusadii: commodity inventory accumulation and negative-stock error |
| `ref:a216c73c5d` | decompile.function | main.(*Ozpttjg).Saicnzv: copies slice and sorts with sort.Slice |
| `ref:365a480530` | decompile.function | MpConfigOpen: cgo crosscall2 wrapper, calls the Go-side MpConfigOpen callback |

</details>

---

_The sample in this report is not public; IOCs are defanged and intended for security research only._
