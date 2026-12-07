---
title: "Malware Sample Analysis: Hajime (ELF · elf · 9c5cebb0)"
listTitle: "Hajime · 9c5cebb0"
published: 2026-12-06
draft: false
description: "Malicious (medium confidence): Hajime · botnet · difficulty hard · instruction-level emulation + static decompilation"
tags: ["Hajime", "botnet", "ELF"]
family: "Hajime"
behaviors: ["botnet"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Instruction-level emulation + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-Hajime-9c5cebb0"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Hajime** (uncertain) · Confidence **Medium**
> 
> Aliases: Hajime IoT botnet, Hajime P2P botnet, Hajime worm
> 
> The file is a 32-bit big-endian MIPS ELF dropper: from offset 0x74 onward it is uniformly high-entropy, with no readable strings, imported symbols, section table, or cryptographic constants; the declared R-X image is 82532 bytes while the actual file is only 48008 bytes, and entry 0x112FE8 lies 34524 bytes beyond the end of the file. It is wholly encrypted/packed, stripped of metadata, and has a non-executable entry, consistent with a malicious drop format targeting IoT devices. Public sample intelligence labels its signature as Hajime, and the file name .i matches Hajime's drop naming; because the code and configuration are not visible, the maliciousness judgment relies mainly on vendor signatures and structural features, and no runtime behavior was observed.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Hajime** · aliases Hajime IoT botnet, Hajime P2P botnet, Hajime worm · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | botnet |
| Difficulty | hard |
| First seen | 2026-12-06 12:51:04 |
| Analysis method | Instruction-level emulation + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/9c5cebb0eca4e26839558e46d6e1656ba5529bb3a063dbf0858b9a3fc1bc4c07/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Whole-file encryption hides payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Entry point beyond end of file</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Strip section and symbol tables</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Forged zero-length writable segment</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Emulated entry hits bus error</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `9c5cebb0eca4e26839558e46d6e1656ba5529bb3a063dbf0858b9a3fc1bc4c07` |
| MD5 | _Not recorded_ |
| Size | 48,008 bytes (46.9 KB) |
| Type | ELF · `elf` |
| TLSH | `T13F23028623A63F72D52148F5D7FCEF85A14A7D94AFE6140E7C227698B47135C28C8C1E` |

## Behavior Analysis

**5** behaviors in total, each with attached evidence, all statically obtainable.

### 1. Whole-file encryption hides the payload

`T1027.002` · Confidence **High** · Static

The file from 0x74 onward is uniformly high-entropy data, with per-4KB entropy of 7.888–7.962 and whole-file entropy of 7.995; only the ELF header and program headers are plaintext, and no readable strings, cryptographic constants, or plaintext configuration were found, leading to the judgment that the payload is wholly encrypted or packed.

> **Evidence**: whole_file_entropy=7.995; 4KB block entropy from 0x74 of 7.888–7.962; all 210 ASCII strings are random short strings; cryptographic constant hits 0
> 
> **Source**: `ref:d7d1f14583` · `ref:dc8fc46b02` · `ref:4f2228fc57`

### 2. Entry point beyond end of file

`T1027.002` · Confidence **High** · Static

The ELF header declares entry 0x112FE8, which maps to file offset 77800 under the first PT_LOAD; the actual file is only 48008 bytes, the entry lies 34524 bytes after EOF, and the entry machine code is not present in the sample, so it cannot execute as-is.

> **Evidence**: e_entry=0x112FE8; addr_translate(rva 0x12FE8)=off 77800; file_size=48008; disassembly from entry 0x112FE8 returns 0 instructions
> 
> **Source**: `ref:ffd610d4db` · `ref:50f4657308` · `ref:3dec989fbe`

### 3. Stripped section and symbol tables

`T1027` · Confidence **High** · Static

The ELF has e_shoff=0 and e_shnum=0, with no section table; symbol_count=0, import_count=0, interp=null, no .symtab/.dynsym, no dynamic dependencies or interpreter, and only two program headers retained, making it a minimally stripped embedded dropper.

> **Evidence**: elf_parse: sections=[], symbol_count=0, import_count=0, interp=null; elf_sections: sections=[]
> 
> **Source**: `ref:ffd610d4db` · `ref:b9f8b4fecf`

### 4. Forged zero-length writable segment

`T1027.002` · Confidence **High** · Static

The second program header is an RW- segment (offset=0xA6C0), but both filesz and memsz are 0, which does not match normal linker output, suggesting the ELF header was produced by a packer or hand-crafted assembly.

> **Evidence**: segments[1]: flags=RW-, offset=42688 (0xA6C0), filesz=0, memsz=0
> 
> **Source**: `ref:b9f8b4fecf`

### 5. Emulated entry immediately hits a bus error

`T1027.002` · Confidence **High** · Static

The sample was loaded under MIPS user-mode emulation in an isolated, networkless environment; the process triggered a bus error at the entry point due to the missing target code, exited with code 135, produced no standard output, showed no file, network, or process behavior, and no malicious actions were observed.

> **Evidence**: MIPS user-mode emulation exit=135, stderr=uncaught target signal 10 (Bus error), stdout empty
> 
> **Source**: `ref:c0e531ea3e` · `ref:3dec989fbe`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `architecture` | `MIPS32 big-endian (e_machine=8, EI_DATA=2)` | Yes | Static |
| `payload_encryption` | `Whole-file high-entropy encryption/packing layer, algorithm unidentified (no cryptographic constants)` | Yes | Static |
| `entry_point` | `0x112FE8 (file offset 77800, 34524 bytes beyond EOF)` | No | Static |
| `declared_image_size` | `0x14264 (82532 bytes); actual file 48008 bytes, 34524 bytes missing` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOCs directly usable for blocking; hunting is recommended using the static fingerprints and behavioral features in "Sample Identification", with review in an isolated environment.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- No C2, mutex, installation path, or persistence item was recovered; no specific network or host IOC may be given.
- High entropy must not be directly judged as a specific algorithm such as AES: no cryptographic constants were found, and the encryption algorithm is unidentified.
- Do not assert that it has specific DDoS commands, Telnet scanning, or P2P modules based solely on the MIPS architecture or Hajime signature: the signature is only used for candidate family attribution.
- Do not claim it has been truly detonated or that runtime malicious behavior was observed: it was only loaded under user-mode emulation, and it exited with a bus error at the entry point.
- Do not classify it as ransomware, stealer, or miner: there is no evidence from related strings, algorithm constants, or file behavior.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Instruction-level emulation + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is truncated by 34524 bytes; the declared 82532-byte image is incomplete, entry 0x112FE8 lies after EOF, and the entry code and main payload are missing, so it cannot be unpacked, decompiled, or have its configuration recovered.
2. From 0x74 onward is uniformly high-entropy data with no plaintext strings, imported symbols, section table, or cryptographic constants, so the encryption algorithm, C2, mutex, or installation path cannot be statically identified.
3. Only MIPS user-mode emulation was performed; the entry is not executable, the process exited with a bus error, and no file, network, process, or memory telemetry was obtained.
4. Family attribution comes from public sample intelligence signatures and consistency with same-origin fragments, lacking code-level evidence and multi-engine cross-validation, and is marked as uncertain.
5. It is impossible within this sample to distinguish between a packer layout and collection truncation; both paths lead to the same result: the entry and payload are not in the file.
6. A real dynamic sandbox channel was not enabled for this format, limiting verification of runtime behavior.

## Evidence Index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 210 ASCII strings and 0 UTF-16 strings, 0 flag hits; all are random short strings with no meaningful tokens. |
| `ev-000002` | emu.qemu | MIPS user-mode emulation started in an isolated networkless environment, exit=135, signal 10 bus error, stdout empty. |
| `ev-000003` | evidence.record | Read-only statistics and same-origin comparison: entry out of bounds by 34524 bytes, declared image 82532 bytes, block entropy 7.888–7.962, chi-square 345.4, lag-1 autocorrelation 0.005; two same-header fragment prefixes match byte-for-byte. |
| `ref:d7d1f14583` | scan.entropy | Whole-file entropy 7.995, exceeding the packing/encryption threshold. |
| `ref:4f2228fc57` | Cryptographic constant identification | No hits for cryptographic constants such as AES/SHA/MD5/TEA/CRC/base64, hit_count=0. |
| `ref:ffd610d4db` | ELF structure parsing | ELF32 big-endian MIPS ET_EXEC; entry=0x112FE8, image_base=0x100000, size_of_image=82532, no section table/symbols/imports/interpreter. |
| `ref:b9f8b4fecf` | elf.sections | No section table; two LOAD segments, first R-X filesz=memsz=82532, second RW- offset=0xA6C0 with filesz=memsz=0. |
| `ref:3dec989fbe` | disasm.function | Disassembly from entry RVA 0x12FE8 returns 0 instructions, confirming the entry is not within the file mapping. |
| `ref:50f4657308` | addr.translate | RVA 0x12FE8 translates to file offset 77800, VA 1126376, within the first LOAD segment; that offset exceeds the actual file length. |
| `ref:ff75cc6687` | Hashing and fingerprinting | MD5 4ff16a34b7c1c4333004803ced724fc5, SHA1 ea3a4bed8b9f63c73e63b5e4e3f5df5ad2d0bb11, SHA256 matches the sample statement, size=48008. |
| `ref:681e59f9b9` | script | Scanned same-header ELFs in the isolated directory: found two fragments of 62100 and 71390 bytes, both with entry 0x112FE8 and MIPS big-endian, same origin as this sample. |
| `ref:95227ca72e` | script | Read public sample metadata: signature=Hajime, tags=[elf,Hajime], file_name=.i, file_type=elf, size=48008; recorded truncation flags elf_truncated=true, elf_beyond_eof=34524. |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
