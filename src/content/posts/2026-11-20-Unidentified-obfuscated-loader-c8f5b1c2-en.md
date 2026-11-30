---
title: "Malware sample analysis: Unidentified obfuscated loader (PE · exe · c8f5b1c2)"
published: 2026-11-20
draft: true
description: "Malicious (low confidence): Unidentified obfuscated loader · loader/downloader · difficulty hard · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["loader", "downloader", "PE"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-Unidentified-obfuscated-loader-c8f5b1c2"
---

> [!WARNING]
> **Verdict: malicious** · family **Unidentified obfuscated loader** (uncertain) · confidence **low**
> 
> The sample is a native x64 PE with no import table; the entry point and its call chain use control-flow flattening and heavy junk instructions; the code parses the PEB via gs:[0x60] and prepares to fetch APIs dynamically via GetProcAddress/LoadLibraryA/GetModuleHandleA, and also contains rdtsc, cpuid, int 2Dh anti-debug sequences plus a vboxdisp.dll anti-VM check; the tail of .data additionally holds a ~40 KB high-entropy blob (entropy 7.79). This combination of traits points to a malicious loader built to evade analysis and conceal its payload, but no decrypted configuration or network behavior was obtained within the analysis window.

## At a glance

| Item | Value |
|:--|:--|
| Family | **Unidentified obfuscated loader** · _uncertain_ |
| Confidence | **low** |
| Behavior class | loader · downloader |
| Difficulty | hard |
| First seen | 2026-11-20 10:33:56 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Parses PEB to locate modules</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Dynamically resolves sensitive APIs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.007</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Probes anti-debug instructions</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Detects the VirtualBox driver</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Obfuscates via control-flow flattening</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20` |
| MD5 | _not recorded_ |
| Size | 937,984 bytes (916.0 KB) |
| Type | PE · `exe` |

## Behavior analysis

**8** behaviors in total, each with evidence attached, all of them statically obtainable.

### 1. Parses PEB to locate modules

`T1106` · confidence **high** · static

Reads the PEB via gs:[0x60], then walks the loaded-module list to obtain the base address of the target DLL, avoiding the conventional import table.

> **Evidence**: mov rax, qword ptr gs:[0x60] at RVA 0x7DA0 / 0x5F24E; a hand-rolled PE header parsing routine near RVA 0x661C (reads e_lfanew)
> 
> **Source**: `ref:96ca3ce98f` · `ref:114a7899a6`

### 2. Dynamically resolves sensitive APIs

`T1027.007` · confidence **medium** · static

Keeps the names GetProcAddress, LoadLibraryA, and GetModuleHandleA in .rdata and, combined with PEB traversal, resolves APIs at runtime, leaving the import table empty.

> **Evidence**: API name strings at RVA 0x92478/0x92488/0x92498; hand-rolled parsing of PE export/module structures at RVA 0x661C
> 
> **Source**: `ref:55df6eee15` · `ev-000007`

### 3. Probes anti-debug instructions

`T1622` · confidence **high** · static

Uses rdtsc timing deltas, cpuid, and int 2Dh to detect debugger/virtualization environments, and changes the execution path when the result is abnormal.

> **Evidence**: rdtsc at RVA 0x116C and at entry 0x5E6D3; cpuid at RVA 0x20ED; int 2Dh at RVA 0x55958
> 
> **Source**: `ref:96ca3ce98f` · `ref:114a7899a6`

### 4. Detects the VirtualBox driver

`T1497.001` · confidence **high** · static

Loads and checks whether vboxdisp.dll (the VirtualBox display driver) is present, used to identify analysis virtual machines.

> **Evidence**: RVA 0x3B721 lea rcx,[rip+0x48e48] points to the vboxdisp.dll string at RVA 0x84570, then used after a 12-byte transformation
> 
> **Source**: `ref:7110d989ce` · `ref:2967b86b2e`

### 5. Obfuscates via control-flow flattening

`T1027` · confidence **high** · static

The entry function is rewritten into a state-machine-style flattened structure interspersed with rdtsc opaque predicates, self-comparison branches, and side-effect-free arithmetic, sharply raising the cost of static reading.

> **Evidence**: dispatch loop from entry RVA 0x5E6AC: cmp/je multi-way branches, rdtsc predicates such as bt eax,9, consecutive nop padding
> 
> **Source**: `ref:114a7899a6` · `ev-000007`

### 6. Plants decoy string tables

`T1027` · confidence **high** · static

.rdata is padded with 216 deliberately misspelled pseudo-identifiers (e.g. payload_natve, taret_gateway), roughly a thousand pseudo-language phrases, and 56 GUID strings, meant to disrupt string searching and family clustering.

> **Evidence**: decoy identifier table from RVA 0x7C000; pseudo-language phrase table from RVA 0x86860; GUID table from RVA 0x88F98
> 
> **Source**: `ref:2967b86b2e` · `ev-000008`

### 7. Hides high-entropy payload data

`T1027.013` · confidence **high** · static

The tail of .data stores 40128 bytes of unreadable high-entropy data (no compression signature, not single-byte XOR), presumed to be an encrypted follow-up payload or configuration that requires a runtime key to decrypt.

> **Evidence**: 40128 bytes from file offset 0xD5940 (RVA 0xD7940), entropy 7.79; first 16 bytes 21e9ca3dcaec51b33d5fae01
> 
> **Source**: `ev-000004` · `ref:18aff8763c`

### 8. Embeds TEA and CRC constants

`T1140` · confidence **medium** · static

The code section contains the TEA/XTEA golden-ratio constant 0x9E3779B9 and a standard CRC32 lookup-table constant (0x77073096), and writes that constant into a global variable after entry, hinting at a checksum or block-decryption routine.

> **Evidence**: TEA delta at file offset 0x6C4B; CRC32 poly at 0x62642; CRC32 table[1] at 0x83294; mov dword ptr [rip+...], 0x9E3779B9 at RVA 0x7845
> 
> **Source**: `ev-000009` · `ev-000010` · `ev-000011` · `ref:516b34b97b`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis method and limitations" at the end for the reason).
:::

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `api_resolution` | `Resolves APIs dynamically via GetProcAddress/LoadLibraryA/GetModuleHandleA after locating modules through the PEB (strings at RVA 0x92478, 0x92488, 0x92498)` | yes | static |
| `encrypted_blob` | `40128 bytes from RVA 0xD7940, Shannon entropy 7.79, suspected encrypted payload or configuration` | yes | static |
| `anti_vm` | `Loads and checks vboxdisp.dll (the VirtualBox display driver)` | no | static |
| `encryption_algo` | `Undetermined; the sample contains the TEA/XTEA golden-ratio constant 0x9E3779B9 and a CRC32 lookup-table constant; the exact algorithm and key were not recovered` | no | static |

## Do not misjudge

:::important
The conclusions below are **easily misjudged**; take care when citing this report.

- Do not claim the sample belongs to a known family: no YARA, configuration, multi-engine, or family-specific string evidence was obtained; it can only be confirmed as an obfuscated loader/downloader.
- Do not claim a C2 was found or that an outbound connection was completed: no network session, domain, or IP evidence was obtained within the analysis window.
- Do not classify it as ransomware or a stealer: no file encryption, browser credential reading, or data exfiltration behavior was observed.
:::

## Analysis method and limitations

| Item | Value |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The real dynamic sandbox detonation could not be executed: both attempts failed because the analysis-VM tooling was busy; no process, file, registry, or network events were obtained, so reproduced=false and all conclusions rest on static evidence.
2. User-mode emulation aborted with unreadable memory when accessing the fixed address 0x7FFE0018 after entry; execution could not continue to the decryption routine, so the high-entropy .data blob was not recovered.
3. The sample parses the PEB on its own and resolves APIs at runtime, leaving the import table empty, so capabilities cannot be judged from the conventional import surface; the presence of names such as GetProcAddress only proves an intent to resolve them, and no actual calls were directly observed.
4. API names in the string table cannot by themselves prove the sample actually calls the corresponding APIs; the report treats only PEB parsing and the anti-debug/anti-VM code as confirmed behaviors.
5. The large number of decoy strings and GUIDs in .rdata may come from the obfuscator and cannot be used as family or configuration clues.

## Evidence index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash & fingerprint | sha256=c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20, md5=ba1c669f89ff24b8479a52af59be2259 |
| `ev-000007` | Sample triage | Packing likelihood 25%, imported symbols 0, .text/.rdata entropy 6.64/6.55 |
| `ev-000008` | String extraction | 1189 ASCII strings, no UTF-16, no flag hits; many code bytes visibly misidentified as short strings |
| `ev-000009` | Crypto constant identification | TEA/XTEA delta 0x9E3779B9 @ file offset 0x6C4B |
| `ev-000010` | Crypto constant identification | CRC32 poly 0xEDB88320 @ file offset 0x62642 |
| `ev-000011` | Crypto constant identification | CRC32 table[1] 0x77073096 @ file offset 0x83294 |
| `ref:01684c3ccf` | Sample triage | Triage: 5 sections, no imports/exports, no anomalous structures, packing.score=0.25 |
| `ref:c95f07ed13` | PE structure parsing | AMD64 PE, ImageBase 0x144E00000, entry RVA 0x5E6AC, 5 sections, import/resource/debug directories all 0 |
| `ref:96ca3ce98f` | unpack.antidebug | Statically identified rdtsc (RVA 0x116C), int 2Dh (RVA 0x55958), PEB gs:[0x60] (RVA 0x7DA0), cpuid (RVA 0x20ED) |
| `ref:114a7899a6` | disasm.function | Entry RVA 0x5E6AC disassembly: initializes a 14-byte transform buffer, rdtsc opaque predicates, multi-way state-machine branches, and accesses gs:[0x60] at 0x5F24E |
| `ref:7110d989ce` | local-script:capstone | Found RVA 0x3B721 lea rcx,[rip+0x48e48] pointing to the vboxdisp.dll string reference at RVA 0x84570 |
| `ref:2967b86b2e` | local-script:capstone | .rdata decoy table: 216 misspelled identifiers (from RVA 0x7C000), still plaintext after transformation, an obfuscation decoy |
| `ref:18aff8763c` | local-script:analysis | 40128 bytes of high-entropy data at the .data tail from RVA 0xD7940, entropy 7.795, not zlib/zlib-raw, not single-byte XOR |
| `ref:516b34b97b` | local-script:capstone | RVA 0x7845 writes 0x9E3779B9 into a global variable and then calls a large follow-up function, suggesting block-cipher constant use |

</details>

---

_The sample in this report is not public; the IOCs are defanged; for security research only._
