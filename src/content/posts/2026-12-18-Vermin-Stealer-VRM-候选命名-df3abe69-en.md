---
title: "Malware Sample Analysis: Vermin Stealer (VRM, provisional name) · (PE · exe · df3abe69)"
listTitle: "Vermin Stealer（VRM，候选命名） · df3abe69"
published: 2026-12-18
draft: false
description: "Malicious (low confidence): Vermin Stealer (VRM, provisional name) · stealer/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Vermin Stealer（VRM，候选命名）", "stealer", "injector", "PE"]
family: "Vermin Stealer（VRM，候选命名）"
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-18-Vermin-Stealer-VRM-候选命名-df3abe69"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Vermin Stealer (VRM, provisional name)** (doubtful) · Confidence **low**
> 
> Aliases: VRM, VRM Stealer
> 
> The sample is a multi-layer packed infostealer: the outer packer stores the inner payload in the xzaxyod section using interleaved storage + AES-256-CBC + XPRESS_HUFF compression, and at runtime unpacks a 2.85MB inner PE in private executable memory and applies a second XOR pass to decrypt .text; the inner payload has stealer capabilities covering browser cookies/credentials, Telegram tdata, Steam sessions, crypto wallet mnemonics/private keys, and clipboard monitoring. In the dynamic sandbox the sample actually executes and spawns an msedge.exe process, replaces that process's memory image with its own image and keeps running, then continuously sends HTTPS POST /sync requests to port 443 of the two rotating domains 45mousestripdog[.]net and 45dogcatmouse[.]net (30 times within the analysis window; the request body is encrypted data prefixed with EK:, with X-Auth-Token and X-Campaign-ID: main headers). Both the maliciousness and the stealer/C2 behavior are backed by dual evidence from static unpacking and dynamic behavior.

## Overview

| Item | Content |
|:--|:--|
| Family | **Vermin Stealer (VRM, provisional name)** · Aliases VRM, VRM Stealer · _Doubtful_ |
| Confidence | **Low** |
| Behavioral class | stealer · injector |
| Difficulty | hard |
| First seen | 2026-12-16 07:50:07 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded encrypted payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Map inner PE in memory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Replace msedge process image</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Rotating-domain C2 comms</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Steal browser cookies</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5` |
| MD5 | _Not recorded_ |
| Size | 5,945,856 bytes (5.7 MB) |
| Type | PE · `exe` |
| IMPHASH | `efb4b0135f69d21698fc0eb5cd843dcb` |
| TLSH | `T149563369B5A401F6C07B50758A621C2BE7B234268BB1A2EF43B503726E33DD14D7FB15` |
| Compile time | 2022-02-08 23:14:38 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.47 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**10** behaviors in total, each linked to evidence; **7** are available statically and **3** were obtained through dynamic analysis.

### 1. Decrypt embedded encrypted payload

`T1140` · Confidence **high** · Static

The outer packer extracts 0x27a110 bytes of ciphertext from the xzaxyod section in 0x90/0xb0 interleaved form; it uses xorshift32(0x47adeece) to generate a keystream and XORs it with the section-header +0x8/+0x28 bytes to derive a 32-byte AES-256 key and a 16-byte IV, decrypts with AES-256-CBC and calls XPRESS_HUFF to decompress into a 0x2ae837-byte container, then rebuilds the inner PE from the container header and 7 section descriptors.

> **Evidence**: 0x1400024e0 locates the xzaxyod section by magic 0x3b8ed4ef545b8683; 0x140003e90 calls 0x140003830 (BCryptDecrypt/AES-CBC) and ntdll!RtlDecompressBufferEx; 0x140003cd0/0x140004310 generate the xorshift32 keystream; unpacking script result ev-000053
> 
> **Sources**: `ev-000017` · `ev-000019` · `ev-000022` · `ev-000023` · `ev-000053`

### 2. Map inner PE in memory

`T1620` · Confidence **high** · Dynamic

The decompressed container is used to rebuild 7 sections in private executable memory according to the PE header, fix relocations and imports, and jump to the inner OEP for execution; the inner image is not in the module chain and has no file on disk.

> **Evidence**: 0x140004e20 copies sections, processes relocations and imports, and creates a thread; dynamic memory forensics found a 0x2bd000 private PE at 0x140000000 (7 sections, not a loaded module, protection 0x40)
> 
> **Sources**: `ev-000021` · `call:call_5ad1873afe4d42a88ffde1d0` · `call:call_3834633310154a2a891563a3`

### 3. Replace msedge process image

`T1055.012` · Confidence **high** · Dynamic

Spawns msedge.exe (command line --browser=edge --no-first-run --no-default-browser-check --no-startup-window), replaces its memory image with the sample's own outer PE image (8 sections, includes xzaxyod/.retplne, entry 0x6390), and runs the decrypted stealer payload inside that process to continue C2 communication.

> **Evidence**: the process creation record shows msedge.exe PID 1792; memory forensics shows the PE header/section table of module 0x2d791720000 was replaced and the entry is 0x6390; the process minidump contains VRM- metadata templates and X-Auth-Token/X-Campaign-ID header strings; subsequent /sync requests came from msedge.exe (1792)
> 
> **Sources**: `call:call_bda97dec511843a2b1793379` · `call:call_5ad1873afe4d42a88ffde1d0` · `call:call_8182c464339240e1ac3a34d8` · `call:call_68ff8fef85404f46a798c94b`

### 4. Rotating-domain C2 communication

`T1071.001` · Confidence **high** · Dynamic

Sends HTTPS POST /sync to port 443 of 45mousestripdog[.]net and 45dogcatmouse[.]net; request headers include X-Auth-Token (VRM- prefix), X-Ts, and X-Campaign-ID: main; the UA rotates across multiple Chrome/Edge/Opera versions, and the request body is a 133-byte EK:04 hexadecimal ciphertext; 30 requests were observed in total within the analysis window (18 + 12).

> **Evidence**: network monitoring logs repeatedly record POST /sync HTTP/1.1, Host: 45mousestripdog[.]net/45dogcatmouse[.]net, X-Campaign-ID: main, Content-Length: 133 and an EK:04 ciphertext body; process audit shows DNS resolution came from the sample process PID 4436 and the replaced msedge.exe PID 1792
> 
> **Sources**: `call:call_bad18a6b028e4f54a05c132c` · `call:call_417c4b3c8c7c494ba933099d` · `call:call_c3554c2c2771441db1287894` · `call:call_5ad1873afe4d42a88ffde1d0`

### 5. Steal browser cookies

`T1539` · Confidence **high** · Static

Enumerates the Chrome/Edge/Brave/Opera/Opera GX user data directories, reads \Local State and the Cookies/login databases plus LevelDB log files, decrypts Chromium-encrypted keys, and extracts session cookies.

> **Evidence**: decrypted strings include Chrome, Edge, Brave, Opera, Opera GX, \Local State, .log/.ldb/LOG, ReadCookie/SetCookie, [DPAPI failed], [AES-GCM failed], [no AES key]; the inner layer imports bcrypt.dll's BCryptOpenAlgorithmProvider/BCryptDecrypt/BCryptDeriveKey/BCryptImportKeyPair etc.
> 
> **Sources**: `ev-000053` · `call:call_f8bb4e6b34ba423084e86836` · `call:call_ae306b2f2ae746b6b67e3db6`

### 6. Extract Telegram sessions

`T1555` · Confidence **high** · Static

Recursively traverses the Telegram Desktop tdata directory (tdata, cache, mediaCache, emoji_cache, user_data, stickers, dumps, temp, etc.) and extracts session and key material.

> **Evidence**: the string "tdata\\" and UTF-16 path entries tdata/cache/emoji_cache/mediaCache/user_data/stickers/dumps/temp; together with DPAPI/AES-GCM decryption code paths
> 
> **Sources**: `call:call_f8bb4e6b34ba423084e86836` · `call:call_f1ce3ec3fe6d4fdc8386f3f8` · `ev-000053`

### 7. Parse Steam account tokens

`T1555` · Confidence **high** · Static

Reads Steam loginusers.vdf and the local ConnectCache, parsing the steamid, account, web_secure and token fields to steal Steam account session credentials.

> **Evidence**: the strings "# diag: loginusers", "steamid: ", "account: ", "web_secure: ", "token: ", "ConnectCache", "# diag: account_no_token: "
> 
> **Sources**: `call:call_f8bb4e6b34ba423084e86836` · `call:call_f1ce3ec3fe6d4fdc8386f3f8`

### 8. Extract crypto wallet mnemonics

`T1555` · Confidence **high** · Static

Collects wallet seeds/private keys from browser extensions and local storage (Phantom vault seed, vault/vaultMap, vaultV2), organizes them with SEED_PHRASE|0x / PRIVATE_KEY|0x markers, and constructs balance, staking, and rewards query paths.

> **Evidence**: the strings ".phantom-labs.vault.seed.", "vault/vaultMap", "vaultV2", "SEED_PHRASE|0x", "PRIVATE_KEY|0x", "/balances/", "/delegations/", "/accounts/", "/unbonding_delegations/", "/rewards/"
> 
> **Sources**: `call:call_f8bb4e6b34ba423084e86836` · `ev-000053`

### 9. Register clipboard listener window

`T1115` · Confidence **medium** · Static

Creates a window and calls AddClipboardFormatListener to register for clipboard change notifications, continuously receiving clipboard updates through a GetMessageW message loop.

> **Evidence**: USER32 imports AddClipboardFormatListener/RemoveClipboardFormatListener/CreateWindowExW/GetMessageW/DispatchMessageW
> 
> **Sources**: `call:call_ae306b2f2ae746b6b67e3db6` · `ev-000038`

### 10. Hash-resolved system APIs

`T1027` · Confidence **high** · Static

Walks the PEB loaded-module list, computes export-name hashes with hash=0x1505*0x21^c^0x99002e10, locates kernel32/ntdll/kernelbase/bcrypt and the required APIs on demand (LoadLibraryA/W, GetProcAddress, BCrypt*, RtlDecompressBufferEx, etc.), and dynamically loads winhttp.dll to avoid static import clues.

> **Evidence**: 0x140001490/0x1400014c0 compute export-name hashes; 0x140001280 resolves and forwards api-/ext- modules; 0x140001440 fetches modules by hash; dynamic memory forensics shows winhttp.dll is delay-loaded
> 
> **Sources**: `ev-000028` · `ev-000029` · `ev-000025` · `ev-000024` · `ev-000030` · `call:call_3834633310154a2a891563a3`


## IOCs (Defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated a TCP connection to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://45mousestripdog[.]net/sync` | 443 | c2 | dynamic | observed |
| http | `hxxps://45dogcatmouse[.]net/sync` | 443 | c2 | dynamic | observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `%LOCALAPPDATA%\Google\Chrome\User Data` (context)
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State` (context)
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` (context)
- `%APPDATA%\Opera Software\Opera Stable` (context)
- `%APPDATA%\Telegram Desktop\tdata` (context)
- `%APPDATA%\Steam\config\loginusers.vdf` (context)
- `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` (context)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `45mousestripdog[.]net; 45dogcatmouse[.]net` | yes | dynamic |
| `c2_port` | `443` | yes | dynamic |
| `c2_uri` | `/sync` | yes | dynamic |
| `campaign_id` | `main` | yes | dynamic |
| `auth_token` | `VRM-x9k4p2Q8… (prefix retained, truncated)` | yes | dynamic |
| `user_agent_rotation` | `Chrome 134/135/136, Edge 135, Opera 120 and other browser UAs rotated` | no | dynamic |
| `request_body_format` | `POST body 133 bytes: "EK:04" + 64-byte hex ciphertext (same length for every request)` | no | dynamic |
| `loader_encryption` | `AES-256-CBC + XPRESS_HUFF container; key/IV derived by XORing xorshift32(0x47adeece) with section-header bytes; .text decrypted by a second XOR pass with the xorshift32 stream` | no | static |
| `browser_crypto` | `DPAPI + AES-GCM (Chromium Local State/key and local-storage vault decryption)` | no | static |
| `exfil_metadata` | `VRM-%04d%02d%02d directory/metadata template; _meta.json contains file_count/timestamp/competition_id/build_id/hwid/module fields` | no | static |
| `target_browsers` | `Chrome, Edge, Brave, Opera, Opera GX` | no | static |
| `target_apps` | `Telegram Desktop tdata, Steam loginusers/ConnectCache, Phantom and other browser wallet vaults` | no | static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://45mousestripdog[.]net/sync` and `hxxps://45dogcatmouse[.]net/sync` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: `%LOCALAPPDATA%\Google\Chrome\User Data`, `%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State`, and `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` are affected/environment paths, for investigation context only; confirm whether they were used by correlating file timestamps and process trees.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easily misjudged**; take care when citing this report.

- Do not conclude the sample is legitimate software based only on the Shure Incorporated / MOTIV App / SHUREMotiv.exe strings in version resources; such resource information can be forged or misused.
- No ransomware encryption, wiping, worm propagation, or large-scale lateral movement was observed this time; it should not be labeled ransomware/wiper/botnet.
- In the analysis window every C2 request body was 133 bytes of EK: encrypted data, and the test environment was clean; one cannot claim on this basis that a specific scale of successful browser/wallet data exfiltration was observed.
- No registry Run keys, services, scheduled tasks, or dropped files on disk were observed; it should not be claimed that the sample established persistence.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | Yes (stage2 `036e1b2043916e424a7bba1825953f1a8119e4e4a69df93928d4305af2e13054`) |

**Limitations and items to verify**

1. The dynamic sandbox was a clean environment with no browser, Telegram, Steam, or wallet data pre-seeded, so the theft targets and decryption capabilities are mainly substantiated by static strings, import tables, and code paths; actual bulk sensitive-data exfiltration content was not observed.
2. The C2 request bodies are uniformly 133-byte EK: ciphertexts, with no decryptable plaintext or panel business response body obtained; it was only confirmed that the sample and the replaced msedge process in the real sandbox completed HTTPS POST /sync requests to the two C2 domains.
3. The .text in the package is decrypted by a second pass with the runtime xorshift stream; this time the image and key strings were fully recovered, but not all 4642 functions were decompiled one by one, so some details (such as the specific upload packaging logic) are downgraded according to evidence strength.
4. No registry persistence, services, scheduled tasks, or dropped files on disk were observed; whether other stages are triggered in a non-sandbox environment cannot be ruled out from this observation.
5. In the process audit the parent-process field of msedge.exe (1792) was truncated; it was determined to be spawned by the sample and image-replaced based on the timeline, image content (8 sections and entry 0x6390 matching the sample), and the source of subsequent C2 communication.

## Evidence Index

<details>
<summary>Expand 34 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | Sample sha256=df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5, size 5945856 |
| `ev-000002` | scan.imphash | Outer imphash=efb4b0135f69d21698fc0eb5cd843dcb |
| `ev-000015` | decompile.ghidra | __scrt_common_main_seh decompilation, locating the user main function FUN_140002a30 |
| `ev-000016` | decompile.ghidra | Main function FUN_140002a30 decompilation: parses the xzaxyod section and calls unpacking/decryption functions |
| `ev-000017` | decompile.ghidra | FUN_1400024e0 locates the xzaxyod section by magic 0x3b8ed4ef545b8683 |
| `ev-000019` | decompile.ghidra | FUN_140003e90 calls AES-CBC decryption and RtlDecompressBufferEx and parses the container |
| `ev-000022` | decompile.ghidra | FUN_140003cd0 xorshift32 keystream XOR to generate a 32-byte key |
| `ev-000023` | decompile.ghidra | FUN_140003830 resolves bcrypt.dll APIs to perform AES-CBC (BCryptDecrypt) |
| `ev-000021` | decompile.ghidra | FUN_140004e20 rebuilds the inner PE in memory, fixes imports/relocations, and jumps to execute |
| `ev-000028` | decompile.ghidra | FUN_140001490 export-name hash function: 0x1505*0x21^c^0x99002e10 |
| `ev-000029` | decompile.ghidra | FUN_1400014c0 UTF-16 export-name hash function |
| `ev-000025` | decompile.ghidra | FUN_140001280 resolves module exports by hash and supports api-/ext- forwarding |
| `ev-000024` | decompile.ghidra | FUN_140001440 fetches module handles by hash / calls exports |
| `ev-000030` | decompile.ghidra | FUN_140001080 corrects module names and computes module hashes |
| `ev-000031` | decompile.ghidra | FUN_1400056c0 resolves functions via ntdll/kernelbase (including RtlUserThreadStart, NtContinue, etc.) |
| `ev-000052` | decompile.ghidra | Inner image entry WinMainCRTStartup @ 0x14020b0a4 (rva 0x20b0a4) |
| `ev-000053` | evidence.record | Python reproduction of the unpacking chain, yielding stage2/stage3/stage4 image hashes and the stealer string set |
| `call:call_ae306b2f2ae746b6b67e3db6` | Import table parsing | Inner rebuilt PE import table: KERNEL32/USER32/ADVAPI32/SHELL32/ole32/OLEAUT32/bcrypt, including clipboard monitoring and BCrypt asymmetric/symmetric APIs |
| `call:call_f1ce3ec3fe6d4fdc8386f3f8` | String extraction | Inner .rdata plaintext strings: tdata, Phantom vault, Steam loginusers and other stealer indicators |
| `call:call_f8bb4e6b34ba423084e86836` | bash | Decrypted string scan: Chrome/Edge/Brave/Opera, Local State, tdata, vault, SEED_PHRASE\|0x, etc. |
| `call:call_5ad1873afe4d42a88ffde1d0` | Dynamic analysis platform | Dynamic sandbox execution: candidate process PID 4436; memory forensics found the inner PE at 0x140000000; later captured DNS/process/memory dump artifacts |
| `call:call_b2fea041352d4adb8b5db908` | bash | Read the dynamic sandbox artifact manifest and timeline (zip contains memory dumps, network logs, telemetry) |
| `call:call_3834633310154a2a891563a3` | bash | Memory scan report and module list: private 7-section PE implanted at 0x140000000; winhttp.dll loaded on demand |
| `call:call_bad18a6b028e4f54a05c132c` | bash | Network monitoring log parsing: captured HTTPS POST /sync and X-Auth-Token/X-Campaign-ID headers initiated by the sample process |
| `call:call_c3554c2c2771441db1287894` | bash | Network log summary: 45mousestripdog[.]net 18 requests, 45dogcatmouse[.]net 12 requests |
| `call:call_417c4b3c8c7c494ba933099d` | bash | Per-request verification: 30 POST /sync requests, all Content-Length 133, body EK:04 + 64-byte hex ciphertext |
| `call:call_08e56aa4eaee4211819d03ea` | bash | System telemetry and DNS event parsing: sample process 4436 and msedge.exe 1792 resolve the two C2 domains |
| `call:call_bda97dec511843a2b1793379` | bash | Process creation event: msedge.exe PID 1792 started at 00:38:13 with --no-startup-window |
| `call:call_8182c464339240e1ac3a34d8` | bash | X-Campaign-ID, X-Auth-Token, and VRM- metadata templates appear in the msedge process minidump, confirming the payload runs inside that process |
| `call:call_68ff8fef85404f46a798c94b` | bash | The msedge process module dump is the sample's outer image (8 sections including xzaxyod/.retplne, entry 0x6390) |
| `dynamic_plan:df3abe69` | PE structure parsing | Pure-byte precheck type pe_exe, recommended tier windows_sandbox, anti-debug grade crt_runtime_boilerplate |
| `c2_evidence:df3abe69` | Connection evidence extraction | Dynamic network monitoring recorded 30 connection attempts to 45dogcatmouse[.]net:443, 45mousestripdog[.]net:443; no complete session was captured |
| `telemetry:df3abe69` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 154; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:df3abe69:4436` | Process event monitoring | Short-lived process event: df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5.exe (pid 4436; MD5=5CE96790BB359D31027327FFD1DE6758,SHA256=DF3ABE694EB4987E116FA495CC0498397F58F8A6F21375223571FCD8162E3CF5,IMPHASH=EFB4B0135F69D21698FC0EB5CD843DCB) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
