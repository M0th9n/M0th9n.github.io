---
title: "Malware Sample Analysis: Lumma Stealer (PE · exe · a7f02027)"
listTitle: "Lumma Stealer · a7f02027"
published: 2026-12-04
draft: false
description: "Malicious (low confidence): Lumma Stealer · stealer/rat · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Lumma Stealer", "stealer", "rat", "PE"]
family: "Lumma Stealer"
behaviors: ["stealer", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-Lumma-Stealer-a7f02027"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Lumma Stealer** (doubtful) · Confidence **Low**
> 
> Aliases: LummaC2, Lumma
> 
> Static decompilation and real sandbox execution corroborate each other: the sample employs heavy obfuscation such as CRC32 hash-based API resolution, per-function control-flow flattening, and inline XOR strings; it dynamically loads System32\winhttp.dll and exfiltrates data to hxxps://buggergame[.]onl with a ChaCha20-encrypted request body; it also possesses stealer capabilities covering Outlook mail files, browser SQLite databases, DPAPI/CNG credential decryption, screen capture, and hidden-desktop operations, and the decrypted Outlook data directory has already appeared in process memory during execution.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Lumma Stealer** · aliases LummaC2, Lumma · _doubtful_ |
| Confidence | **Low** |
| Behavior class | stealer · rat |
| Difficulty | hard |
| First seen | 2026-12-04 15:20:49 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/a7f02027858161472bd03189db883120022236a4b4fc357f031985c245df8f53/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded config strings</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Hash-based system API resolution</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Detect sandbox and debugger</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Dynamically load WinHTTP</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">ChaCha20-encrypted exfiltration</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1573.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `a7f02027858161472bd03189db883120022236a4b4fc357f031985c245df8f53` |
| MD5 | _not recorded_ |
| Size | 251,947 bytes (246.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `74419e816fb8adcc46a9a58589f72522` |
| TLSH | _not collected_ |
| Compile time | 2026-12-03 17:24:23 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.37 (`.rdata`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **8** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Decrypt embedded config strings

`T1027` · Confidence **High** · Static

At runtime, a 16-bit XOR loop with (i+1)*constant restores the UTF-16 strings in .rdata, yielding configuration such as the C2 domain, HTTP method, UA, and request headers.

> **Evidence**: 0x140002180 entry decrypts the 32-byte "winhttp.dll"; 0x140007990 decrypts the URL and POST; 0x140005170 decrypts the UA and chunked header
> 
> **Source**: `ref:36aebcfe17` · `ref:f0be828990` · `ref:e8a0fc85ec`

### 2. Hash-based system API resolution

`T1027` · Confidence **High** · Static

Walks the PEB module linked list, matches module names with a CRC32 variant hash (0xc6444f6d=ntdll, 0xe37f2eda=kernel32), then fetches function addresses by export-table hash, stealthily calling APIs such as LoadLibraryExW, GetProcAddress, and WinHTTP.

> **Evidence**: 0x140030d10 module-name hash resolution; 0x140031360 export-table hash resolution; 0x140030590 resolution result cache
> 
> **Source**: `ref:c36aee3cc2` · `ref:d74e339c50` · `ref:5027460697`

### 3. Detect sandbox and debugger

`T1497.001` · Confidence **High** · Static

Compares the hashes of PEB-loaded module names against a list of 18 DLLs (including sbiedll.dll, snxhk.dll, cmdvrt32.dll, wpcap.dll, pstorec.dll, etc.), exiting on a hit; also contains rdtsc timing-difference, int 2Dh, and cpuid anti-debugging probes.

> **Evidence**: 0x14002d220 module hash comparison; the 18 hashes at 0x140035cb0; rdtsc@0x11f9c, int 2Dh@0x1cd7f, cpuid@0x2d09b
> 
> **Source**: `ref:65b7523e0d` · `ref:b03e74b982`

### 4. Dynamically load WinHTTP

`T1071.001` · Confidence **High** · Dynamic

Loads C:\Windows\System32\winhttp.dll with LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32), resolves functions including WinHttpCrackUrl/Open/Connect/OpenRequest/SendRequest, and sends POST data to hxxps://buggergame[.]onl:443.

> **Evidence**: 0x140002180 calls LoadLibraryExW("winhttp.dll",0,0x800); 0x140005170 WinHTTP call chain; both the module table and memory of sandbox process 4424 contain winhttp.dll
> 
> **Source**: `ref:36aebcfe17` · `ref:7e2bb0ba47` · `ref:35c005911b` · `ref:7ecd7f912c`

### 5. ChaCha20-encrypted exfiltration

`T1573.001` · Confidence **High** · Static

Initializes the ChaCha20 state with the "expand 32-byte k" constant to encrypt the POST request body, and sets Content-Type: application/octet-stream and Transfer-Encoding: chunked.

> **Evidence**: 0x140004880 writes 0x61707865/0x3320646e/0x79622d32/0x6b206574; 0x140007990 assembles the random prefix and ciphertext
> 
> **Source**: `ref:a540d1f8e2` · `ref:e8a0fc85ec` · `ref:f0be828990`

### 6. Steal Outlook data

`T1005` · Confidence **High** · Dynamic

Concatenates the %UserProfile%\Documents\Outlook Files directory and enumerates and packages the mail data files within; the expanded C:\Users\analyst\Documents\Outlook Files appears in sandbox process memory.

> **Evidence**: 0x14002d600/0x14002d220 decrypt the path template; the minidump of pid 4424 hits C:\Users\analyst\Documents\Outlook Files
> 
> **Source**: `ref:65b7523e0d` · `ref:761d544186` · `ref:7ecd7f912c`

### 7. Decrypt browser and credential data

`T1555.003` · Confidence **Medium** · Static

Resolves CryptUnprotectData and NCryptOpenKey/NCryptDecrypt to decrypt DPAPI/CNG-protected data, and uses winsqlite3 to read browser SQLite databases (Login Data, Cookies, etc.).

> **Evidence**: export hashes 0x88dd60cc=CryptUnprotectData, 0x27665114=NCryptDecrypt; export names such as sqlite3_open are visible in process memory
> 
> **Source**: `ref:f0be828990` · `ref:761d544186`

### 8. Screen capture and desktop enumeration

`T1113` · Confidence **High** · Static

Calls GetDC/BitBlt/GetDIBits to capture screen pixels, combines GetForegroundWindow, GetKeyboardLayout, and EnumDisplaySettingsW to collect foreground-window and display information, and uses CreateDesktopW/OpenDesktopW to operate on hidden desktops.

> **Evidence**: import table: BitBlt(IAT rva 0x36150), CreateCompatibleBitmap, GetDIBits, CreateDesktopW(IAT rva 0x360d8), OpenDesktopW, GetKeyboardLayout
> 
> **Source**: `ref:97dd2b48f1` · `ref:96719d79ae`

### 9. Collect host and security software information

`T1082` · Confidence **Medium** · Static

Calls GetComputerNameA/GetComputerNameExA/GetUserNameA and GetUserDefaultLocaleName to collect host fingerprints, and connects to WMI through COM (CoInitializeSecurity/CoCreateInstance/CoSetProxyBlanket + OLEAUT Variant) to query system and security software information.

> **Evidence**: import table: CoCreateInstance(IAT rva 0x360a0), CoInitializeSecurity, CoSetProxyBlanket, SysAllocString/VariantInit; hash 0x3af8b248=GetUserDefaultLocaleName
> 
> **Source**: `ref:97dd2b48f1` · `ref:f0be828990`

### 10. Create single-instance mutex

`T1480` · Confidence **Medium** · Static

Decrypts the \BaseNamedObjects\ named-object prefix and calls CreateMutexW for single-instance control, avoiding duplicate execution.

> **Evidence**: 0x140008380 decrypts "\\BaseNamedObjects\\"; export hash 0xa4e120da=CreateMutexW
> 
> **Source**: `ref:8e575d8341` · `ref:f0be828990`


## IOC (defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether each has been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://buggergame[.]onl` | 443 | c2 | Static | ⏳ Not observed |
| http | `hxxps://rpc[.]mevblocker[.]io` | 443 | other | Static | ⏳ Not observed |

### Host

> Auto-grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%UserProfile%\Documents\Outlook Files` (context)
- `%APPDATA%` (context)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `buggergame[.]onl` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `hxxps://buggergame[.]onl` | Yes | Static |
| `http_method` | `POST` | Yes | Static |
| `http_headers` | `Content-Type: application/octet-stream; Transfer-Encoding: chunked` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0[.]0 Safari/537.36` | Yes | Static |
| `campaign_id` | `90e20bfc124a03be1cddec2d4eebb375` | Yes | Static |
| `encryption_algo` | `ChaCha20 (request body) + stack-based XOR strings` | Yes | Static |
| `blockchain_rpc` | `hxxps://rpc[.]mevblocker[.]io` | No | Static |
| `named_object_prefix` | `\BaseNamedObjects\` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://buggergame[.]onl` and `hxxps://rpc[.]mevblocker[.]io` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: `%UserProfile%\Documents\Outlook Files` and `%APPDATA%` are affected/environment paths and serve only as investigation context; correlate file timestamps and the process tree to determine whether they were abused.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not classify it as ransomware: no file encryption, extension rewriting, or ransom note was observed (the sandbox-side ransom-note count is 0).
- Do not claim a confirmed C2 session or successful data exfiltration: the network logs contain no request to buggergame[.]onl or rpc[.]mevblocker[.]io, and the C2 comes only from static decryption.
- Do not claim confirmed persistence: no Run key, service, or scheduled task writes were observed; registry behavior is only an inference at the API-resolution level.
- Do not assert worm-like lateral movement capability on this basis: no self-replication, network-share, or credential-reuse behavior was seen.
- Do not treat it as a pure downloader: its main capability is local information theft, and no download-and-execute second-stage action was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The network monitoring logs contain no resolution or request for buggergame[.]onl / rpc[.]mevblocker[.]io; the C2 is visible only through static decryption and needs extended observation or satisfied trigger conditions before verification.
2. The mutex's final name, registry writes, and persistence actions were not captured in telemetry/memory; the related capabilities are inferred only from API resolution and decrypted strings.
3. rpc[.]mevblocker[.]io is a public Ethereum JSON-RPC endpoint; its specific use in the sample (wallet balance query or configuration retrieval) was not captured within the dynamic window.
4. The family naming is inferred from TTP similarity and lacks corroboration from vendor engines, signatures, YARA rules, or public sandbox reports.
5. Many runtime-decrypted strings in .rdata were not enumerated one by one, so the configuration may still have missing fields.

## Evidence Index

<details>
<summary>Expand 18 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and sample size |
| `ev-000002` | scan.imphash | imphash=74419e816fb8adcc46a9a58589f72522 |
| `ev-000007` | String extraction | Static string extraction; no plaintext C2/paths found (all are runtime-decrypted) |
| `ev-000008` | decompile.function | entry: hash-resolves ntdll/kernel32, decrypts winhttp.dll, loads winhttp, and performs anti-analysis checks |
| `ev-000010` | decompile.function | module-name CRC32 hash traverses the PEB to obtain module base addresses |
| `ev-000011` | decompile.function | resolves function addresses by export-table hash |
| `ev-000015` | decompile.function | resolution result cache and export-table traversal |
| `ev-000016` | decompile.function | sandbox/analysis-tool detection by comparing 18 module hashes |
| `ev-000022` | decompile.function | ChaCha20 state initialization (expand 32-byte k) |
| `ev-000023` | decompile.function | full WinHTTP call set: CrackUrl/Open/SetTimeouts/Connect/OpenRequest/SendRequest |
| `ev-000024` | decompile.function | exfiltration function: assembles a random prefix and build number, then POSTs to the decrypted URL |
| `ev-000027` | evidence.record | script restores C2/UA/headers/BuildID/Outlook path and API hash mappings |
| `ev-000028` | evidence.record | sandbox minidump restores the runtime Outlook path and winhttp.dll load |
| `ref:7ecd7f912c` | dynamic.sandbox | Windows dynamic sandbox detonation: pid 4424, module/memory dumps, no sample outbound traffic in network monitoring |
| `ref:35c005911b` | emulation | emulation observed LoadLibraryExW("winhttp.dll",0,LOAD_LIBRARY_SEARCH_SYSTEM32) |
| `ref:b03e74b982` | static.antidebug | statically identified rdtsc timing difference, int 2Dh, and cpuid anti-debugging |
| `telemetry:a7f02027` | Dynamic telemetry | dynamic telemetry recorded: 117 monitoring-component process/file events; 1 ETW short-lived process event; 20 filtered tool/system noise items |
| `etw:a7f02027:4424` | Process event monitoring | short-lived process event: a7f02027858161472bd03189db883120022236a4b4fc357f031985c245df8f53.exe (pid 4424; MD5=AB78681AE8F1455DD69522DF24F845A9,SHA256=A7F02027858161472BD03189DB883120022236A4B4FC357F031985C245DF8F53,IMPHASH=74419E816FB8ADCC46A9A58589F72522) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
