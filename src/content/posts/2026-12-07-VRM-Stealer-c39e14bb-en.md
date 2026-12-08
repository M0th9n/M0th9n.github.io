---
title: "Malware Sample Analysis: VRM Stealer (PE · exe · c39e14bb)"
listTitle: "VRM Stealer · c39e14bb"
published: 2026-12-07
draft: false
description: "Malicious (medium confidence): VRM Stealer · stealer/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["VRM Stealer", "stealer", "injector", "PE"]
family: "VRM Stealer"
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-VRM-Stealer-c39e14bb"
---

> [!WARNING]
> **Verdict: Malicious** · Family **VRM Stealer** (suspected) · Confidence **medium**
> 
> Aliases: VRM, vrm new
> 
> In the real sandbox, after decrypting its own code section, the sample sends POSTs carrying a sample-specific auth header to 95wormbiggan[.]net and 95catsharkboss[.]net on 443/sync; it then implants/replaces msedge.exe with its own PE and continues its outbound connections. Static analysis also confirms browser credential, wallet seed, and Steam/Telegram session collection capabilities, so it is judged a malicious stealer.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **VRM Stealer** · aliases VRM, vrm new · _suspected_ |
| Confidence | **Medium** |
| Behavior class | stealer · injector |
| Difficulty | hard |
| First seen | 2026-12-06 20:03:37 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt own code section</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Recover embedded C2 config</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Beacon to primary C2</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Switch to backup C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Replace msedge process</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c` |
| MD5 | _Not recorded_ |
| Size | 2,812,928 bytes (2.7 MB) |
| Type | PE · `exe` |
| IMPHASH | `5c90d3359635ed3a6d93f2f3aa40a270` |
| TLSH | `T1C7D52376E90B49C2E46285BCB91307524F01F9C20BD46B4D2B90DB0E7F9644B8F7AA6D` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 8.00 (`.text`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**9** behaviors in total, each backed by evidence; **5** are statically available and **4** were obtained through dynamic analysis.

### 1. Decrypt own code section

`T1027` · Confidence **high** · Static

The entry .init stub decrypts the entire .text with a rolling XOR algorithm (initial key 0xa031d56b, iteratively multiply by 0x3cbaaf05, subtract 0x24a0795d, XOR the high byte); after decryption entropy drops from 8.00 to 6.59 and control jumps to OEP 0x20A044.

> **Evidence**: entry rva 0x2BA000; XOR loop at 0x2BA0DC–0x2BA11E; OEP rva 0x20A044; .text entropy 8.00→6.59
> 
> **Source**: `ev-000003` · `ev-000028` · `ref:1fd6751927`

### 2. Recover embedded C2 configuration

`T1027` · Confidence **high** · Static

FUN_1400ee350 uses the constant seed 0xE9D35325 to drive a PRNG and XORs the 16-bit table in .rdata, recovering the wide-character host, port 443, and the two URIs /sync and /data; the main flow separately recovers the backup host 95catsharkboss[.]net.

> **Evidence**: FUN_1400ee350 @ 0x1400ee350; seed rva 0x296e48; host table rva 0x267010/0x267440; port 0x1bb
> 
> **Source**: `ev-000022` · `ev-000028`

### 3. Beacon to primary C2

`T1071.001` · Confidence **high** · Dynamic

After resolving the primary C2 it sends a POST to 95wormbiggan[.]net:443/sync with Content-Type text/plain, carrying X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1, an X-Ts timestamp, and X-Campaign-ID: main; the request body submits a hexadecimal public-key block starting with EK:04.

> **Evidence**: Dynamic network monitoring: 01:47:41 DNS 95wormbiggan[.]net, 01:47:50 POST /sync, Host: 95wormbiggan[.]net, X-Auth-Token: VRM-…, X-Campaign-ID: main
> 
> **Source**: `ref:2881062d28` · `ev-000028`

### 4. Switch to backup C2

`T1071.001` · Confidence **high** · Dynamic

After the primary C2 session, the sample switches to 95catsharkboss[.]net:443/sync and repeats the same POST and auth headers, indicating the configuration has built-in primary/backup C2 failover.

> **Evidence**: Dynamic network monitoring: from 01:49:19 DNS 95catsharkboss[.]net, followed by multiple POST /sync, with Host and X-Auth-Token as above
> 
> **Source**: `ref:2881062d28` · `ev-000028`

### 5. Replace msedge process

`T1055.012` · Confidence **high** · Dynamic

Memory forensics found implanted_pe=1 and is_pe_replaced=1 in the main module of msedge.exe (pid 5272), with both the PE header and section table rewritten; afterwards C2 POSTs were sent from the msedge process, indicating the sample implants/replaces its own image into the browser process and uses it for outbound connections.

> **Evidence**: Memory forensics scan_report: implanted_pe=1, is_pe_replaced=1, ep_modified=1, sec_hdr_modified=1; network monitoring shows msedge.exe(5272) sending the same POST to 95wormbiggan[.]net
> 
> **Source**: `ref:2881062d28`

### 6. Steal browser data

`T1555.003` · Confidence **medium** · Static

The code enumerates Chrome/Edge/Brave/Opera user directories and reads files such as Local State, Cookies, Login Data, and Web Data; it decrypts the browser master key via DPAPI, then decrypts credentials and cookies with BCrypt AES-GCM.

> **Evidence**: Strings: \Local State, Chrome, Edge, Brave, Opera/Opera GX, sqlite; imports: BCryptOpenAlgorithmProvider/BCryptDecrypt/RegGetValueW/SHGetKnownFolderPath/FindFirstFileW
> 
> **Source**: `ref:f81480e406` · `ev-000018` · `ev-000028`

### 7. Extract Phantom seeds

`T1555.003` · Confidence **high** · Static

Scans the .phantom-labs.vault.seed., vault/vaultV2, and keyRing structures in browser extension storage, decrypts according to the salt/nonce/iterations/digest/kdf fields in the JSON, and outputs seed phrases/private keys marked SEED_PHRASE|0x and PRIVATE_KEY|0x.

> **Evidence**: Strings .phantom-labs.vault.seed., SEED_PHRASE|0x, PRIVATE_KEY|0x; FUN_140191cd0 @ 0x140191cd0 does memcmp on the Phantom seed; FUN_140190c00 assembles the encrypted/nonce/salt/iterations/digest/kdf JSON
> 
> **Source**: `ev-000025` · `ev-000026` · `ev-000028`

### 8. Collect Steam and Telegram

`T1539` · Confidence **medium** · Static

Enumerates Steam's loginusers.vdf, ConnectCache, ssfn, and Telegram tdata, extracting session fields such as account/token/steamid/web_secure and reporting them as part of the stolen data.

> **Evidence**: Strings: tdata\, steamid:, token:, web_secure:, ConnectCache, loginusers, # diag: cookies/accounts
> 
> **Source**: `ev-000018` · `ev-000028`

### 9. Masquerade browser UA

`T1036.005` · Confidence **high** · Dynamic

Each /sync request randomly selects a User-Agent from multiple Firefox, Chrome, Edge, and Opera versions, blending C2 traffic into normal browser requests.

> **Evidence**: Dynamic network monitoring: the User-Agent of multiple POST /sync requests switched among Firefox/137.0, Chrome/134–136, Edge/136, OPR/120, with Host and auth headers unchanged
> 
> **Source**: `ref:2881062d28`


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
| http | `hxxps://95wormbiggan[.]net/data` | 443 | exfil | Dynamic | Observed |
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://95catsharkboss[.]net/data` | 443 | exfil | Dynamic | Observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Dropped paths**

- `%LOCALAPPDATA%\Google\Chrome\User Data` (context)
- `%LOCALAPPDATA%\Microsoft\Edge\User Data` (context)
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` (context)
- `%APPDATA%\Opera Software\Opera Stable` (context)
- `%APPDATA%\Telegram Desktop\tdata` (context)
- `%APPDATA%\Steam` (context)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net;95catsharkboss[.]net` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri_sync` | `/sync` | Yes | Dynamic |
| `c2_uri_data` | `/data` | Yes | Static |
| `http_auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | Yes | Dynamic |
| `campaign_id` | `main` | Yes | Dynamic |
| `api_key` | `X-API-Key: JmenoXkPunQs1Aui5k9Og` | No | Static |
| `encryption_algo` | `ECDH-P256 key exchange; AES-GCM payload encryption; PBKDF2/HMAC-SHA256; DPAPI for browser master keys` | Yes | Static |
| `user_agent` | `Each request randomly selects a browser UA from Firefox/Chrome/Edge/Opera` | No | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://95wormbiggan[.]net/sync`, `hxxps://95wormbiggan[.]net/data`, `hxxps://95catsharkboss[.]net/sync`, `hxxps://95catsharkboss[.]net/data` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: `%LOCALAPPDATA%\Google\Chrome\User Data`, `%LOCALAPPDATA%\Microsoft\Edge\User Data`, `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` are affected/environment paths, for investigation context only; combine file timestamps and the process tree to determine whether they were exploited.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Cannot judge it as ransomware merely because of BCrypt/AES-GCM and file traversal; this time no file encryption, extension rewriting, or ransom note was observed.
- Cannot interpret msedge's C2 requests as the browser's own updates or telemetry; the requests carry the sample-specific X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1 and X-Campaign-ID: main, and memory forensics shows the msedge main module was replaced.
- Cannot treat the brief unresponsiveness of 95catsharkboss[.]net as a failed compromise; the sample has primary/backup C2 switching and retry logic.
- Cannot attribute the WinDivert service installation seen in telemetry to the sample; that item is part of the analysis environment infrastructure.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes |

**Limitations and To Be Verified**

1. The statically decrypted .text image was used only for decompilation; the entry point was not patched back and the section table was not rebuilt, so it was not run again as a standalone executable.
2. The /data endpoint and X-API-Key header did not appear in this network monitoring session; they are recorded per the static decryption result and /data is marked pending dynamic confirmation.
3. No persistence behavior such as services, scheduled tasks, or Run keys was observed, nor any payload drop file, so the persistence items in host_iocs are left empty.
4. Browser credentials, Steam/Telegram collection, and clipboard monitoring are mainly supported by strings, imports, and decompilation paths; runtime file-read events could not be obtained item by item.
5. The family naming is based on the PDB project name vrm new and the VRM- prefix in dynamic request headers; no entry of the same name exists in public family libraries for cross-validation, so uncertainty remains.

## Evidence Index

<details>
<summary>Expand 15 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | SHA-256/MD5/SHA-1 and file size 2,812,928 bytes |
| `ev-000003` | scan.entropy | .text entropy 8.00, indicating the code section is encrypted/compressed |
| `ev-000012` | Sample triage | Packing likelihood 20%, writable and executable .text present |
| `ev-000018` | String extraction | Extracted 12,862 ASCII and 580 UTF-16LE strings |
| `ev-000021` | decompile | Main function FUN_1400eec60 contains config loading, retries, C2 client, and request assembly |
| `ev-000022` | decompile | FUN_1400ee350 decrypts the wide-character C2 host, port, and /sync, /data |
| `ev-000025` | decompile | FUN_140190c00 assembles encrypted/nonce/salt/iterations/digest/kdf JSON |
| `ev-000026` | decompile | FUN_140191cd0 matches .phantom-labs.vault.seed. wallet seeds |
| `ev-000028` | evidence.record | Self-written script recovered .text decryption, C2 config, and key strings |
| `ref:1fd6751927` | disasm.function | PE validation and rolling XOR decryption loop of the entry .init stub |
| `ref:f81480e406` | Import table parsing | BCrypt, DPAPI, RegGetValueW, clipboard, and file traversal import surface |
| `ref:2881062d28` | Dynamic analysis platform | Real sandbox detonation timeline, dual-C2 POST /sync network records, msedge.exe memory forensics and injection evidence |
| `c2_evidence:c39e14bb` | Connection evidence extraction | Dynamic network monitoring recorded 30 connection attempts to 95catsharkboss[.]net:443, 95wormbiggan[.]net:443; no complete session captured |
| `telemetry:c39e14bb` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 149; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:c39e14bb:7440` | Process event monitoring | Short-lived process event: c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c.exe (pid 7440; MD5=EF94464983398766DCFFF2412AF167F0,SHA256=C39E14BBC7212839981464487396FB6A92030F53A0991DB9D775FEC5992FDC3C,IMPHASH=5C90D3359635ED3A6D93F2F3AA40A270) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
