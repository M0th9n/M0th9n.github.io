---
title: "Malware Sample Analysis: Mirai (ELF · elf · 5dded68e)"
listTitle: "Mirai · 5dded68e"
published: 2026-12-02
draft: false
description: "Malicious (confidence low): Mirai · loader · difficulty hard · instruction-level emulation + static decompilation"
tags: ["Mirai", "loader", "ELF"]
family: "Mirai"
behaviors: ["loader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Instruction-level emulation + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Mirai-5dded68e"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Mirai** (uncertain) · Confidence **Low**
>
> Alias: Mirai-lineage IoT botnet
>
> The file has a legitimate ELF header (MIPS 32-bit big-endian, ET_EXEC, statically linked), but all 62020 bytes after the header reach an entropy of 7.997 bit/byte, the high-6-bit distribution of big-endian/little-endian 32-bit words is close to uniform, and no MIPS instruction can be decoded; the header itself is also inconsistent: PT_LOAD declares filesz/memsz=0x14264 (82532) while the actual file is only 0xF2F4 (62100), the second PT_LOAD has filesz=memsz=0, e_shoff=0 with no section header table at all, e_flags=0x1007 lacks the MIPS arch bits (inconsistent with normal gcc output), and the entry e_entry=0x112fe8 falls beyond the end of the file. This combination of "handwritten/forged header + fully encrypted payload + out-of-bounds entry point" is the typical form of an IoT malicious payload wrapped by a packer/loader, and an actual MIPS user-mode emulation test immediately triggered a bus error (exit code 135), confirming the on-disk file is not a complete directly runnable program. Combined with the MIPS big-endian embedded target positioning, it is judged malicious (a packed payload awaiting decryption by an external loader). All of the above is direct structural/byte evidence; no runtime behavior was obtained.

## Overview

| Item | Content |
|:--|:--|
| Family | **Mirai** · alias Mirai-lineage IoT botnet · _uncertain_ |
| Confidence | **Low** |
| Behaviors | loader |
| Difficulty | hard |
| First seen | 2026-12-02 14:54:01 |
| Analysis method | Instruction-level emulation + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/5dded68e07d9752506b6b5577197df6a310f5ecdb5e87a51a1cbd01d549ee5a1/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fully encrypted payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.013</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Forged ELF header fields</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Entry point outside the file</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Sections and symbols stripped</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.008</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Emulation hits bus error at start</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `5dded68e07d9752506b6b5577197df6a310f5ecdb5e87a51a1cbd01d549ee5a1` |
| MD5 | _Not recorded_ |
| Size | 62,100 bytes (60.6 KB) |
| Type | ELF · `elf` |
| TLSH | _Not collected_ |

## Behavior Analysis

There are **5** behaviors in total, each backed by evidence, and all are available statically.

### 1. Fully encrypted payload

`T1027.013` · Confidence **High** · Static

All 62020 bytes from 0x74 to the end of the file have an entropy of 7.997 bit/byte, with each 4KB window's entropy stable at 7.95~7.96; counting big-endian/little-endian 32-bit words, the high-6-bit distribution spans 64 values appearing 219~303 times per 15496 words, close to uniform, indicating this data is not disassemblable MIPS code but an encrypted/randomized payload, and no instruction or string can be recovered statically.

> **Evidence**: scan.entropy whole_file_entropy=7.996; 4KB window entropy from 0x74 is 7.951~7.961; XOR period test from ev-000004
>
> **Source**: `ref:859e0afc14` · `ev-000003` · `ev-000004`

### 2. Forged ELF header fields

`T1027.002` · Confidence **High** · Static

The ELF header declares PT_LOAD filesz/memsz=0x14264 (82532), 20432 bytes larger than the actual file 0xF2F4 (62100); the second PT_LOAD has filesz and memsz both 0; e_shoff=0 and e_shnum=0 (no section header table at all); e_flags=0x1007 contains only NOREORDER|PIC|CPIC|ABI_O32 and lacks the MIPS arch bits, inconsistent with normal gcc toolchain output. The header does not match the file contents, consistent with a packer/loader crafting its own container header.

> **Evidence**: p_filesz/memsz=0x14264 @0x44/0x48; p_offset=0 @0x38; e_flags=0x1007 @0x24; e_shoff=0 @0x20
>
> **Source**: `ref:0517ece205` · `ev-000003`

### 3. Entry point outside the file

`T1140` · Confidence **High** · Static

e_entry=0x112fe8, while the file length is only 0xF2F4 (62100), so the corresponding file offset 0x12FE8 is already past EOF; at kernel load time this address can only fall in the zero-filled region, so execution is possible only after an external loader decrypts and fills in the memory image first; the sample itself is not a self-decrypting stub.

> **Evidence**: e_entry=0x112fe8 @0x18; actual file 62100 bytes; PT_LOAD#0 offset=0 vaddr=0x100000
>
> **Source**: `ref:0517ece205` · `ev-000003`

### 4. Sections and symbols stripped

`T1027.008` · Confidence **High** · Static

The image has no section header table, no .symtab/.dynsym, no DT_NEEDED, and no imported/exported symbols (symbol_count=0, import_count=0, function_count=0); it is a static image stripped of metadata, further narrowing the static analysis surface.

> **Evidence**: elf.symbols symbol_count=0/import_count=0/function_count=0; elf.sections sections=[]
>
> **Source**: `ref:02c3942122` · `ref:71e83b847f`

### 5. Emulation hits bus error at start

`T1027` · Confidence **High** · Static

After loading the ELF under MIPS user-mode emulation, the process immediately received a bus error (MIPS signal 10) with exit code 135, empty stdout, and no syscall-level output, showing the on-disk image is inconsistent with the executable image declared by the header; the file cannot be run directly, and its execution depends on a decryption/loading stage not yet obtained.

> **Evidence**: emulation exit code 135; stderr 'uncaught target signal 10 (Bus error)'; no stdout
>
> **Source**: `ev-000002`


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
| `encryption_algo` | `Unidentified; except for the ELF header the whole file is strongly encrypted/equivalently random data: entropy 7.997 bit/byte, repeating-key XOR for periods 1..8192 shows no signature (zero-byte ratio peak 0.00498, baseline 0.0039), zlib/gzip/bz2/lzma all fail to decompress from multiple starting points, no repeated 16-byte blocks` | yes | static |
| `target_arch` | `MIPS 32-bit big-endian (EM_MIPS=8, EI_DATA=2), ET_EXEC, statically linked, image base 0x100000` | yes | static |
| `c2_hosts` | `-` | no | static |

## Detection and Mitigation Recommendations

- This report recovered no IOC directly usable for blocking; hunting is recommended using the static fingerprints in "Sample Identification" and the behavioral characteristics, with review in an isolated environment.

> The above is a draft of handling recommendations based on this report's evidence; verify in the target environment before deploying blocking/alerting rules.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- Do not assert the sample has specific botnet capabilities such as DDoS, port scanning, or Telnet/SSH credential brute-forcing — the payload is fully encrypted, and this analysis has no code or behavioral evidence for any of them.
- Do not confirm the family as Mirai or a specific variant — there is only morphological similarity of a MIPS big-endian static ELF plus encrypted container, with no code-level fingerprint, string, or configuration to corroborate it.
- Do not claim any C2 communication, download address, or dropped file was observed — no network session or file behavior was obtained.
- Do not claim unpacking was completed or stage2 was recovered — no usable decryption stub or key was found; high entropy does not mean unpackable.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Instruction-level emulation + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The payload is fully encrypted from 0x74 onward, so code, plaintext strings, configuration, and C2 cannot be recovered statically; all 746 extracted ASCII strings are random 4~8 character fragments with no flag/URL/path-type content.
2. The header declares p_filesz=0x14264, larger than the actual file 0xF2F4; it is impossible to distinguish "file truncated during download/collection" from "packer deliberately wrote a false size", both of which cause the out-of-bounds entry.
3. This tier did not enable the isolated dynamic channel and used only MIPS user-mode emulation; the sample hits a bus error immediately on start, so no runtime behavior, file drops, or network events were obtained, and runtime validation is impossible.
4. No vendor engine, YARA, or public sandbox naming was obtained; the family is only a morphological candidate and the specific variant is unknown.
5. There is no network environment or fake-net log, and all C2 fields are empty; this does not mean the sample has no C2, but that it cannot be recovered from the encrypted payload.

## Evidence Index

<details>
<summary>Expand 8 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 746 ASCII strings / 0 UTF16LE strings, all random 4~8 character fragments, 0 flag hits, no plaintext configuration or URL; consistent with the fully encrypted assessment. |
| `ref:0517ece205` | ELF structure parsing | class=32, endian=big, machine=MIPS(8), e_type=EXEC, entry=0x112fe8, image_base=0x100000, two PT_LOAD (R-X offset0 filesz=82532; RW filesz=0), interp=null, needed=[], symbols=0. |
| `ref:71e83b847f` | elf.sections | The program header table contains only two PT_LOAD entries, the section table is empty (sections=[]), and there is no section header table to parse. |
| `ref:02c3942122` | elf.symbols | symbol_count=0, function_count=0, import_count=0 — symbols and dynamic imports are completely stripped. |
| `ref:859e0afc14` | scan.entropy | whole_file_entropy=7.996 (>7.0 high-entropy threshold), no section-level entropy can be computed, indicating full-file encryption/packing. |
| `ev-000002` | emu.qemu | MIPS user-mode emulation: exit=135, SIGBUS (signal 10), no stdout, network isolated; proves the on-disk image is not directly executable. |
| `ev-000003` | evidence.record | Custom script parsed the ELF header/program headers, verifying p_filesz=0x14264 > the 0xF2F4 file, second segment filesz=0, e_flags=0x1007, no section table, entry 0x112fe8 out of bounds; also counted a near-uniform high-6-bit distribution of 32-bit words (64 values). |
| `ev-000004` | evidence.record | Custom script ran cryptographic feature tests: whole-file entropy 7.996, no repeating-key XOR signature for periods 1..8192, zlib/gzip/bz2/lzma decompression failed, no ECB repeated blocks, no second ELF magic. |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
