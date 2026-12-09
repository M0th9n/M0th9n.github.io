---
title: "Malware Sample Analysis: SmokeLoader (PE · exe · 6abd7352)"
listTitle: "SmokeLoader · 6abd7352"
published: 2026-12-08
draft: false
description: "Malicious (low confidence): SmokeLoader · loader/implant · difficulty hard · dynamic sandbox + static decompilation"
tags: ["SmokeLoader", "loader", "implant", "PE"]
family: "SmokeLoader"
behaviors: ["loader", "implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-SmokeLoader-6abd7352"
---

> [!WARNING]
> **Verdict: Malicious** · Family **SmokeLoader** (suspected) · Confidence **low**
> 
> Aliases: Smoke Loader, Smoking Loader, Dofoil
> 
> The sample is a UPX-packed 64-bit Windows GUI program; at runtime it self-decompresses an approximately 930KB original image into memory and continuously connects back over HTTPS to the /gate path on telegram[.]me and steamcommunity[.]com, with POSTs carrying build_id, hwid, and format=json host fingerprints. The payload has WinHTTP communication, bcrypt (AES) encryption/decryption, dynamic native API resolution, security software process probing, and anti-debugging features, making it a loader/implant that uses legitimate web services as dead-drop channels. Actual callbacks and in-memory unpacking were dynamically observed, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **SmokeLoader** · aliases Smoke Loader, Smoking Loader, Dofoil · _suspected_ |
| Confidence | **Low** |
| Behavior class | loader · implant |
| Difficulty | hard |
| First seen | 2026-12-08 15:28:19 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">UPX unpack and in-memory execution</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Parse dead-drop configuration</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Report host fingerprint</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Poll callback and retry</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Dynamically resolve system APIs</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00` |
| MD5 | _Not recorded_ |
| Size | 323,109 bytes (315.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | _Not collected_ |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 7.95 (`UPX1`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**9** behaviors in total, each backed by evidence; **4** are statically available and **5** were obtained through dynamic analysis.

### 1. UPX unpack and in-memory execution

`T1027` · Confidence **high** · Dynamic

The sample starts under a UPX packer and at runtime decompresses about 930,762 bytes (0xE33CA) of the original image into memory; after unpacking there are 1,865 patches in the code section, and it then jumps into the unpacked code to execute.

> **Evidence**: Dynamic timeline pid 1492; memory forensics code_scan unpacked_sections=1, patches=1865; static unpacking yields u_len=0xE33CA, with the unpacked image starting at RVA 0x1000.
> 
> **Source**: `ev-000008` · `ev-000016` · `ev-000021`

### 2. Parse dead-drop configuration

`T1102` · Confidence **high** · Dynamic

Sends HTTPS requests to Telegram/Steam pages to read dead-drop content and parses the C2 configuration from it using the "sepword" separator; a parse failure falls into the retry branch.

> **Evidence**: Memory strings 0xbfb50/0xbfd90 (two base URLs), 0xd6608 "Dead drop: sepword '%s'", 0xd6698; network monitoring recorded GET /mon0cot and GET /profiles/76561198602102832 at 03:23:10.
> 
> **Source**: `ev-000019` · `ev-000018`

### 3. Report host fingerprint

`T1082` · Confidence **high** · Dynamic

As an online heartbeat it sends multipart/form-data to /gate with fields build_id, hwid, and format=json, where hwid is assembled from volume serial number, hardware configuration, and other information.

> **Evidence**: Network monitoring recorded the complete bodies of POST /mon0cot/gate and POST /profiles/76561198602102832/gate (build_id=61480380…, hwid=EB58BBD0…, format=json); memory strings 0xd6ca8/0xd6cec/0xc0b50/0xc0f94.
> 
> **Source**: `ev-000018` · `ev-000019`

### 4. Poll callback and retry

`T1071.001` · Confidence **high** · Dynamic

Repeatedly connects back to the two /gate endpoints at intervals of a few seconds to a dozen-plus seconds; the failure branch prints "C2 unavailable, attempt %lu/%lu" and continues retrying.

> **Evidence**: Network monitoring timeline 03:23:10–03:25:40: the same process repeatedly requested port 443 dozens of times; memory string 0xd67e0.
> 
> **Source**: `ev-000018` · `ev-000019`

### 5. Dynamically resolve system APIs

`T1106` · Confidence **high** · Dynamic

Resolves exports of winhttp, bcrypt, advapi32, and ntdll by name via LoadLibraryA/GetProcAddress; the import table rebuilt from memory contains over 100 native APIs for file, process, memory, and registry operations.

> **Evidence**: Memory-rebuilt import table: winhttp.WinHttpOpen/Connect/SendRequest, bcrypt.BCryptDecrypt, ntdll.NtOpenProcess/NtReadVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx/NtOpenKey, etc.; memory strings 0xd8b78–0xd8e58 list API names.
> 
> **Source**: `ev-000017` · `ev-000012`

### 6. AES decrypt communication data

`T1140` · Confidence **medium** · Static

Uses bcrypt symmetric algorithms for message encryption/decryption and parses JSON responses; a 64-bit hexadecimal constant in memory is suspected to be an AES-256 key.

> **Evidence**: Imports bcrypt.BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptDecrypt/BCryptEncrypt; memory strings 0xd5bd8 "parse_response: invalid JSON", 0xd5e00 "Protocol v3", 0xd6d20 (64-bit hexadecimal constant).
> 
> **Source**: `ev-000017` · `ev-000019`

### 7. Probe security software processes

`T1518.001` · Confidence **medium** · Static

Embeds security software process names such as MsMpEng.exe and MpCmdRun.exe and combines module enumeration results to determine whether protection is present, outputting "AV: none detected".

> **Evidence**: Memory strings 0xd84c0/0xd84d0 (process names), 0xd8598 (AV: none detected), 0xd84e0 (dll: %s); imports Process32FirstW/Process32NextW/CreateToolhelp32Snapshot.
> 
> **Source**: `ev-000012` · `ev-000017`

### 8. Anti-debugging and environment detection

`T1497.001` · Confidence **medium** · Static

Disassembly shows rdtsc timing checks, int 2Dh, and cpuid probes, used to identify debuggers and virtualized environments.

> **Evidence**: Static anti-debug identification: rdtsc at RVA 0x971E6, int 2Dh at RVA 0xBE6B6, cpuid at RVA 0x978B1 (all in the UPX1 section).
> 
> **Source**: `ev-000014`

### 9. Read host identifiers

`T1012` · Confidence **medium** · Static

Reads volume information, hardware profile, screen parameters, and Explorer registry entries for generating the host fingerprint.

> **Evidence**: Imports kernel32.GetVolumeInformationA, advapi32.GetCurrentHwProfileA, user32.GetSystemMetrics; memory string 0xd6ba0 "Software\Microsoft\Windows\CurrentVersion\Explorer".
> 
> **Source**: `ev-000017` · `ev-000019`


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
| http | `hxxps://telegram[.]me/mon0cot/gate` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://steamcommunity[.]com/profiles/76561198602102832/gate` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://telegram[.]me/mon0cot` | 443 | other | Dynamic | Observed |
| http | `hxxps://steamcommunity[.]com/profiles/76561198602102832` | 443 | other | Dynamic | Observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Dropped paths**

- `C:\ProgramData\700fd3590` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer (read)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `telegram[.]me/mon0cot; steamcommunity[.]com/profiles/76561198602102832` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/gate` | Yes | Dynamic |
| `build_id` | `61480380ef58f120ef011d9e5105b2b1` | Yes | Dynamic |
| `hwid` | `EB58BBD087C9E80BDA85-2946089e-c3c4-CACDB74` | Yes | Dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | Yes | Dynamic |
| `install_path` | `C:\ProgramData\700fd3590` | No | Static |
| `aes_key_candidate` | `4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a` | No | Static |
| `protocol_version` | `Protocol v3` | No | Static |
| `dead_drop_parser` | `sepword` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://telegram[.]me/mon0cot/gate`, `hxxps://steamcommunity[.]com/profiles/76561198602102832/gate`, `hxxps://telegram[.]me/mon0cot`, `hxxps://steamcommunity[.]com/profiles/76561198602102832` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writes of `C:\ProgramData\700fd3590` and the parent process chain, confirming whether it is the sample's drop or persistence location.
- **Persistence check**: Check the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer (read)`, and compare it against the host service/scheduled task baseline.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Cannot assert that the sample performed process injection merely because NtWriteVirtualMemory/NtCreateThreadEx appear in the import table; no injection behavior was seen in the observation window.
- Cannot classify it as ransomware or a pure infostealer; no file encryption, credential reads, or data exfiltration content was observed.
- Cannot assert that the sample has established persistence; there are no sample-related changes in Run keys, services, or scheduled tasks.
- Cannot treat telegram[.]me / steamcommunity[.]com directly as attacker-owned infrastructure; they are used as dead-drop/callback channels that borrow legitimate services.
- Cannot claim a complete C2 list; besides the two /gate addresses, other C2s require a server response to parse.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `60be186bb4b40a274fb26af836d79cd8730e88ca895bd27db4b53ed5d871ce93`) |

**Limitations and To Be Verified**

1. No real C2 response was obtained within the dynamic window, and follow-on actions such as download, injection, and credential collection were not observed, so the related capabilities cannot be confirmed.
2. The dead-drop pages were redirected in the controlled network, so the full chain of parsing the real C2 via sepword could not be reproduced.
3. The AES key candidate and bcrypt usage come from static and memory inference; no actual encrypted/decrypted messages were captured.
4. The path C:\ProgramData\700fd3590 comes only from a memory string; no creation or write was observed.
5. Family attribution is based only on behavior and string features, lacking family-specific markers or multi-engine naming support.
6. The protection baseline had already been adjusted before execution (real-time monitoring disabled, etc.), so it cannot be used to judge whether the sample actively tampered with protection.

## Evidence Index

<details>
<summary>Expand 21 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | Sample sha256=6abd7352…e0d00, md5=22ec3bd40409abe020b48752f41129c7, sha1=a879efdd2f16b81b0b06e10863b7adf4b78bbd3e, size 323109 bytes. |
| `ev-000002` | scan.imphash | imphash=6ed4f5f04d62b18d96b26d6db7c18840, only 4 symbols imported from KERNEL32. |
| `ev-000003` | scan.entropy | UPX0 entropy 0.0, UPX1 entropy 7.946 (high), UPX2 entropy 1.372. |
| `ev-000006` | PE structure parsing | UPX0/UPX1 are simultaneously writable and executable (W^X), a typical packer trait. |
| `ev-000007` | PE structure parsing | Entry point RVA 0xE5660 is in the UPX1 section, image base 0x143BF0000. |
| `ev-000008` | Sample triage | Packing likelihood 85%: very few imported symbols, W^X sections, known packer section name UPX0. |
| `ev-000010` | String extraction | 712 strings in the original file, all fragments inside compressed data, with no readable configuration. |
| `ev-000011` | String extraction | String scan of the statically unpacked rebuilt image (899 strings), used to confirm unpacking validity. |
| `ev-000012` | String extraction | Runtime memory image strings: C2 URLs, User-Agent, build_id, hwid, AES constants, security software process names, and native API names. |
| `ev-000013` | unpack.detect | Packer detection: packer=upx, confidence 0.9, strategy upx_unpack. |
| `ev-000014` | unpack.antidebug | Static anti-debug: rdtsc timing (RVA 0x971E6), int 2Dh (RVA 0xBE6B6), cpuid (RVA 0x978B1). |
| `ev-000015` | dyn.run | Emulated execution observed only two VirtualProtect calls (near base 0x143BF0000) and did not get past the packer to finish unpacking, so dynamic conclusions rely on the sandbox memory dump. |
| `ev-000016` | Dynamic analysis platform | In the isolated environment the sample ran as pid 1492 and was memory-dumped: 1 unpacked section, 1,865 code patches; no child processes in the observation window; the artifact package includes network logs, memory dumps, and pre/post telemetry state. |
| `ev-000017` | Memory import table rebuild | Imports rebuilt from the running process memory: the full winhttp set, 7 bcrypt items, 40+ ntdll items (process/thread/memory/token/registry/file), plus advapi32 event writing and user32 system parameters. |
| `ev-000018` | Network monitoring log | pid 1492 repeatedly sent requests to 443 during 03:23:10–03:25:40: GET/POST hxxps://telegram[.]me/mon0cot/gate and hxxps://steamcommunity[.]com/profiles/76561198602102832/gate, with bodies containing build_id, hwid, format=json. |
| `ev-000019` | Memory image strings | From RVA 0xBFB50: hxxps://telegram[.]me/mon0cot; 0xBFD90: Steam profile page; 0xC0BD0: Steam /gate; 0xD6CA8/D6CEC/D6CF4: build_id/format//gate; 0xD6D20: 64-bit hexadecimal constant; 0xD6608: Dead drop parsing string. |
| `ev-000020` | Telemetry pre/post state comparison | Registry Run keys and protection configuration are consistent before and after; newly added services/certificates all belong to the analysis environment itself, with no sample-related persistence changes. |
| `ev-000021` | Self-written unpack script | Locates the compressed stream by the RIP-relative offset of the UPX entry stub (RVA 0x97025) and the destination address RVA 0x1000, emulates 8,489,383 instructions to complete decompression, output length 0xE33CA matching the u_len recorded in the packer header; rebuilt image sha256=686d92b9046f358c4de7beaeddd1a6ff819881eff4b1622272e823ca2a7e7da0. |
| `c2_evidence:6abd7352` | Connection evidence extraction | Dynamic network monitoring recorded 228 connection attempts to steamcommunity[.]com:443, telegram[.]me:443; no complete session captured |
| `telemetry:6abd7352` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 131; ETW short-lived process events 1; filtered tool/system noise 23 |
| `etw:6abd7352:1492` | Process event monitoring | Short-lived process event: 6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00.exe (pid 1492; MD5=22EC3BD40409ABE020B48752F41129C7,SHA256=6ABD73522864D85DE3570E5FB98B4D19DB737A5BF6B36703CEA831C4036E0D00,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
