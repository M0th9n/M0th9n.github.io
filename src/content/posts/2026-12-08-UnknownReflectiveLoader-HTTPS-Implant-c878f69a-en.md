---
title: "Malware Sample Analysis: UnknownReflectiveLoader-HTTPS-Implant (PE · exe · c878f69a)"
listTitle: "implant/rat/loader · c878f69a"
published: 2026-12-08
draft: false
description: "Malicious (medium confidence): UnknownReflectiveLoader-HTTPS-Implant · implant/rat/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["implant", "rat", "loader", "PE"]
behaviors: ["implant", "rat", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-UnknownReflectiveLoader-HTTPS-Implant-c878f69a"
---

> [!WARNING]
> **Verdict: Malicious** · Family **UnknownReflectiveLoader-HTTPS-Implant** (suspected) · Confidence **medium**
> 
> Aliases: VRM-token HTTPS beacon, custom reflective PE loader
> 
> Static decompilation shows a custom reflective PE loader: inside its own tudkipt section it locates the encrypted payload by the magic 0x814BCEC3F684A76E, extracts ciphertext at 240 bytes of data per 240-byte interval, then uses a runtime-derived BCrypt AES-256-CBC and XPRESS-Huffman to decrypt the inner image, and manually performs memory mapping, relocations, import resolution by hash, protection changes, thread creation, and entry invocation, after which it wipes the ciphertext. In the real dynamic analysis, an unregistered MEM_PRIVATE PE of 2.89 MB with 8 sections at 0x140000000 appeared and executed within the same process; the process then continuously sent encrypted heartbeats carrying a fixed token and campaign identifier to /sync on 95wormbiggan[.]net and 95catsharkboss[.]net over port 443. The combination of loader + memory implant + remote heartbeat is judged a malicious remote-control implant, with high confidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **UnknownReflectiveLoader-HTTPS-Implant** · aliases VRM-token HTTPS beacon, custom reflective PE loader · _suspected_ |
| Confidence | **Medium** |
| Behavior class | implant · rat · loader |
| Difficulty | medium |
| First seen | 2026-12-06 20:03:30 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Locate embedded encrypted payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Strided ciphertext extraction</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Dynamically decrypt API names</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Derive key and decrypt image</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Implant unregistered PE in memory</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91` |
| MD5 | _Not recorded_ |
| Size | 5,367,296 bytes (5.1 MB) |
| Type | PE · `exe` |
| IMPHASH | `fd6b7ebcad0acc799a0aabb505b81c37` |
| TLSH | `T1A8462382B7D125E8E5B3913907424255E7BAF4288B24EFEF06904B75BF277D51C3AB02` |
| Compile time | 2020-08-21 15:59:35 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.51 (`.pdata`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence; **7** are statically available and **4** were obtained through dynamic analysis.

### 1. Locate embedded encrypted payload

`T1027` · Confidence **high** · Static

Walks its own section table and takes the section whose raw size is greater than 0x4F and whose first 8 bytes equal 0x814BCEC3F684A76E (tudkipt in the sample, file offset 174592) as the encrypted payload container.

> **Evidence**: 0x140002D10 section scan; tudkipt start magic 0x814BCEC3F684A76E
> 
> **Source**: `ev-000017` · `ev-000001`

### 2. Strided ciphertext extraction

`T1027` · Confidence **high** · Static

Following the rule of taking every 0xF0 bytes of data and then skipping 0xF0 bytes, it extracts 0x279B20 bytes of ciphertext from the payload region, increasing the difficulty of direct extraction.

> **Evidence**: 0x140003000 loop: memcpy(min(size-dst,0xF0)) then src += 0xF0*2
> 
> **Source**: `ev-000015` · `ev-000033`

### 3. Dynamically decrypt API names

`T1027` · Confidence **high** · Static

Restores strings such as bcrypt.dll, AES, and ChainingModeCBC byte by byte with UTF-16 XOR, then resolves the required crypto APIs at runtime, avoiding plaintext imports.

> **Evidence**: 0x140003880: DAT_14001C530^0x29 → bcrypt.dll; DAT_14001C550^0xF1 → ChainingModeCBC
> 
> **Source**: `ev-000019` · `ev-000024`

### 4. Derive key and decrypt image

`T1140` · Confidence **high** · Static

Uses xorshift32(seed=0x8F64369F) to XOR the 32-byte payload header and 16-byte material block by block, deriving the AES-256 key and IV; BCryptDecrypt with PKCS7 decrypts 0x279B1F bytes of compressed data.

> **Evidence**: 0x140003FE0 derives the 32-byte key; 0x140003E10 derives the 16-byte IV; BCryptGenerateSymmetricKey/BCryptDecrypt
> 
> **Source**: `ev-000020` · `ev-000019` · `ev-000033`

### 5. Decompress serialized image

`T1140` · Confidence **high** · Static

Finds kernel32 via module-name hash 0xB8D35B10, then resolves RtlGetCompressionWorkSpaceSize and RtlDecompressBufferEx by hash (format 4, XPRESS-Huffman), restoring the decrypted data into an image structure with a config magic.

> **Evidence**: 0x140004220 calls FUN_140001000(0xB8D35B10) then an RtlDecompressBufferEx-style function (fmt=4)
> 
> **Source**: `ev-000018` · `ev-000016`

### 6. Manually map and execute the PE

`T1620` · Confidence **high** · Static

Parses the config header (magic 0x3E8F4A71C62B9D05, ImageBase 0x140000000, 8 sections), allocates RWX memory, applies relocations, resolves imports by hash, sets section protections, creates a thread, and calls the image entry directly.

> **Evidence**: 0x140004C50: VirtualAlloc → relocations → import hash resolution → VirtualProtect → CreateThread → call entry
> 
> **Source**: `ev-000023` · `ev-000021` · `ev-000025`

### 7. Wipe the embedded payload

`T1070` · Confidence **high** · Static

After loading completes, it makes the tudkipt section writable, zeroes its contents, and restores read-only protection, erasing the ciphertext and decryption traces.

> **Evidence**: 0x1400059B0: VirtualProtect(blob,size,4) → zero → VirtualProtect(blob,size,1)
> 
> **Source**: `ev-000022`

### 8. Implant unregistered PE in memory

`T1620` · Confidence **high** · Dynamic

In the dynamic sandbox, a 2,890,160-byte x64 PE with 8 sections appeared within the same process, base address 0x140000000, mapping type MEM_PRIVATE, and not in the loaded module list; memory forensics judged it an implanted PE and successfully dumped it.

> **Evidence**: Dynamic sandbox: pid 8032 dumped module 140000000, module_size=0x2BE000, MEM_PRIVATE, is_listed_module=0, implanted_pe=1
> 
> **Source**: `863aeb4b9c`

### 9. HTTPS heartbeat to C2

`T1071.001` · Confidence **high** · Dynamic

Process 8032 sends POST /sync to 95wormbiggan[.]net over port 443, with fixed headers X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1, X-Campaign-ID: main, X-Ts, and a body of 133 bytes of hexadecimal data prefixed with EK:, repeating periodically.

> **Evidence**: Network monitoring log: pid 8032 TCP 192.0.2[.]123:443, POST /sync, Host: 95wormbiggan[.]net, X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1
> 
> **Source**: `863aeb4b9c`

### 10. Switch to backup C2 domain

`T1008` · Confidence **high** · Dynamic

Later in execution the same process switches to 95catsharkboss[.]net, continuing to send heartbeats with the same /sync, token, and campaign identifier, appearing as primary/backup C2 switching.

> **Evidence**: Network monitoring log: from 02:24:11 pid 8032 POST /sync, Host: 95catsharkboss[.]net, X-Campaign-ID: main
> 
> **Source**: `863aeb4b9c`

### 11. Implant crypto and probe surface

`T1573.002` · Confidence **medium** · Dynamic

The inner PE imports BCrypt key-pair generation, SecretAgreement, DeriveKey, encryption/decryption, and hash interfaces, plus ImpersonateSelf/RevertToSelf, GetUserNameW, registry queries, temporary files, file mapping, and statically linked SQLite, providing session asymmetric encryption, environment probing, and local data storage capabilities.

> **Evidence**: Memory dump import table: bcrypt.BCryptSecretAgreement/GenerateKeyPair/DeriveKey/Encrypt, advapi32.ImpersonateSelf, SQLite strings
> 
> **Source**: `ev-000027` · `863aeb4b9c`


## IOC (Defanged)

### Network

> Rating basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic Observation" column indicates whether verification has been performed in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://95wormbiggan[.]net/sync` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | Dynamic | Observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Dropped paths**

- `%TEMP%` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net,95catsharkboss[.]net` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/sync` | Yes | Dynamic |
| `http_method` | `POST` | Yes | Dynamic |
| `auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | Yes | Dynamic |
| `campaign_id` | `main` | Yes | Dynamic |
| `beacon_body_prefix` | `EK:` | No | Dynamic |
| `user_agent` | `Rotating Chrome/Edge/Firefox UA` | No | Dynamic |
| `payload_magic` | `0x814BCEC3F684A76E` | Yes | Static |
| `config_magic` | `0x3E8F4A71C62B9D05` | Yes | Static |
| `loader_encryption` | `AES-256-CBC (BCrypt) + XPRESS-Huffman` | Yes | Static |
| `implant_crypto` | `BCrypt ECDH/ECIES (GenerateKeyPair/SecretAgreement/DeriveKey)` | No | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://95wormbiggan[.]net/sync`, `hxxps://95catsharkboss[.]net/sync` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writes under `%TEMP%` and the parent process chain, confirming whether it is the sample's drop or persistence location.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Cannot judge it as ransomware: no mass file encryption/rewriting, extension changes, or ransom notes were observed; BCrypt is used for session key exchange and payload decryption.
- Cannot assert persistence: telemetry shows no service creation, scheduled task, or autorun registry write by this process; the imported Reg* interfaces appear only for queries.
- Cannot assert family attribution: there is no vendor naming, digital signature, or homology comparison evidence; the family field is a candidate.
- Cannot assert the C2's real IP or the real server-side command set: the domains were resolved only in the isolated network, and responses were generated by the fake-net environment.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `12b5e02e70f78f09f68f35fe2ac6e9ab879499bd9581ba81bfb9625c9357053a`) |

**Limitations and To Be Verified**

1. Full XPRESS-Huffman decompression of the embedded payload did not completely run through in the local script (differences in bitstream boundaries and length-extension details), but the config header, magic, ImageBase, and 8-section table were successfully recovered and are consistent with the static code; the payload body was reconstructed from memory forensics and is a realigned image whose hash does not match the original on-disk file.
2. No persistence (service/scheduled task/autorun registry) or file drop was observed in the dynamic window; the registry and temporary-file APIs in the import table are not grounds to assert that writes occurred.
3. C2 responses were generated by the isolated fake net; the real server's command set, follow-on modules, and real IP are unknown; the domain IOCs are trustworthy, the IPs are not.
4. During execution, system updates and browser components generated substantial background network noise; IOCs were attributed after filtering by the sample PID 8032.
5. The inner PE statically links SQLite and other third-party libraries, so string noise is high; family-level code homology comparison was not completed.

## Evidence Index

<details>
<summary>Expand 20 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and file size 5,367,296 |
| `ev-000002` | scan.imphash | imphash=fd6b7ebcad0acc799a0aabb505b81c37 |
| `ev-000010` | scan.entropy | tudkipt section 5,191,680 bytes, entropy 4.981 (contains much zero padding, not wholly encrypted) |
| `ev-000015` | decompile.ghidra | main(0x140003000): locate section, strided extraction, call decryption/mapping |
| `ev-000016` | decompile.ghidra | 0x140001000: walk the PEB module list and find modules by hash |
| `ev-000017` | decompile.ghidra | 0x140002D10: scan sections for magic 0x814BCEC3F684A76E |
| `ev-000018` | decompile.ghidra | 0x140004220: after AES decryption, decompress and verify 0x3E8F4A71C62B9D05 |
| `ev-000019` | decompile.ghidra | 0x140003880: BCryptOpenAlgorithmProvider/SetProperty/GenerateSymmetricKey/Decrypt |
| `ev-000020` | decompile.ghidra | 0x140003FE0: xorshift32 derives the 32-byte AES key |
| `ev-000021` | decompile.ghidra | 0x140005AB0: batch-resolve 13 exports by hash |
| `ev-000022` | decompile.ghidra | 0x1400059B0: locate the payload section and VirtualProtect/zero/restore protection |
| `ev-000023` | decompile.ghidra | 0x140004C50: VirtualAlloc, relocations, import resolution, VirtualProtect, CreateThread, entry call |
| `ev-000024` | decompile.ghidra | 0x140003E10: derive the 16-byte IV after 8 pre-iterations |
| `ev-000025` | decompile.ghidra | 0x1400014C0: djb2 variant (×0x21, final XOR 0x51C9F641) hash |
| `ev-000027` | String extraction | Inner payload string extraction (including SQLite signatures) |
| `ev-000033` | evidence.record | Self-written script: strided extraction + AES-256-CBC decryption + XPRESS-Huffman table parsing, yielding config header/ImageBase/8-section table |
| `863aeb4b9c` | Dynamic analysis platform | Real dynamic: pid 8032 memory-implants a 2.89MB PE at 0x140000000; port 443 POST /sync to 95wormbiggan[.]net and 95catsharkboss[.]net, carrying a fixed token and campaign |
| `c2_evidence:c878f69a` | Connection evidence extraction | Dynamic network monitoring recorded 21 connection attempts to 95catsharkboss[.]net:443, 95wormbiggan[.]net:443; no complete session captured |
| `telemetry:c878f69a` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 146; ETW short-lived process events 1; filtered tool/system noise 23 |
| `etw:c878f69a:8032` | Process event monitoring | Short-lived process event: c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91.exe (pid 8032; MD5=0815A5A5263FC0DD3BB6F847FD4083E0,SHA256=C878F69A52E287FD866DFCE75E383E1A22B15213E190E400A001ECB3CC684A91,IMPHASH=FD6B7EBCAD0ACC799A0AABB505B81C37) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
