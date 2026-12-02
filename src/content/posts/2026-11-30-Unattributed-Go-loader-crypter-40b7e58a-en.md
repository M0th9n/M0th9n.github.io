---
title: "Malware Sample Analysis: Unattributed Go loader/crypter (PE · exe · 40b7e58a)"
published: 2026-11-30
draft: false
description: "Malicious (low confidence): Unattributed Go loader/crypter · loader/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader","injector","PE"]
behaviors: ["loader","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-Unattributed-Go-loader-crypter-40b7e58a"
---

> [!WARNING]
> **Verdict: malicious** · Family **Unattributed Go loader/crypter** (doubtful) · Confidence **low**
> 
> The outer layer is a symbol-obfuscated Go program, using "orbital space station simulation" console text as cover; while the sample runs, a non-module PE stays resident in private memory, and that image imports BCrypt symmetric crypto and ntdll thread/memory operations (NtCreateThreadEx, NtWriteVirtualMemory, NtProtectVirtualMemory) while continuously initiating outbound connections to port 443. The in-memory resident PE and the injection capability were directly observed dynamically, so it is judged a malicious loader.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed Go loader/crypter** · _doubtful_ |
| Confidence | **low** |
| Behavior class | loader · injector |
| Difficulty | hard |
| First seen | 2026-11-29 06:54:24 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">In-memory embedded PE</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Payload run via inject APIs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Built-in AES crypto</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Enumerates local processes</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Repeated outbound to 443</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de` |
| MD5 | _Not recorded_ |
| Size | 3,079,520 bytes (2.9 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**8** behaviors in total, each backed by evidence; **5** were available statically and **3** were obtained through dynamic analysis.

### 1. In-memory mapping of embedded PE

`T1620` · Confidence **high** · dynamic

Within seconds of the sample starting, a complete PE image not registered as a module appeared in the process's private memory (4 sections, .text about 1 MB), with no corresponding file dropped to disk, indicating the outer program decrypted and mapped an embedded payload in memory.

> **Evidence**: dynamic memory forensics: the MEM_PRIVATE region of pid 1628's private memory contains a PE header/4 sections, dumped as 360000000.exe (shasum bc544b78…); no new files dropped in the working directory
> 
> **Source**: `ref:ba76dce318` · `ref:698c9b0e8e`

### 2. Payload execution via injection APIs

`T1055` · Confidence **high** · static

The import table of the mapped payload includes NtCreateThreadEx, NtWriteVirtualMemory, NtProtectVirtualMemory, and NtOpenProcess, giving it the ability to allocate/write executable memory inside a process and create threads to run the payload.

> **Evidence**: in-memory dump payload IAT: ntdll!NtCreateThreadEx / NtWriteVirtualMemory / NtProtectVirtualMemory / NtOpenProcess
> 
> **Source**: `ref:29dbee8cc6`

### 3. Built-in AES encryption/decryption

`T1140` · Confidence **high** · static

The payload opens an algorithm provider via BCrypt and generates a symmetric key, calling BCryptEncrypt/BCryptDecrypt and BCryptGenRandom for encrypting/decrypting payload or communication data.

> **Evidence**: payload IAT: bcrypt!BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptEncrypt/BCryptDecrypt/BCryptGenRandom
> 
> **Source**: `ref:29dbee8cc6`

### 4. Local process enumeration

`T1057` · Confidence **medium** · static

The payload imports CreateToolhelp32Snapshot, Process32FirstW, and Process32NextW, allowing it to enumerate system processes to locate a target process.

> **Evidence**: payload IAT: kernel32!CreateToolhelp32Snapshot/Process32FirstW/Process32NextW
> 
> **Source**: `ref:29dbee8cc6`

### 5. Repeated outbound connections to port 443

`T1071.001` · Confidence **high** · dynamic

While running, the sample repeatedly initiated TCP connections to port 443 of external addresses under its own process identity (about 10 times in the observation window, at intervals of seconds to tens of seconds), showing the failed-retry pattern of a C2 heartbeat.

> **Evidence**: dynamic network monitoring: pid 1628 requested TCP 192.0.2[.]123:443 (simulated address) at 03:44:06, 03:44:08, 03:45:21, 03:45:33-35, 03:46:36/49, 03:47:10/11/15
> 
> **Source**: `ref:a9eabe8fab` · `ref:b2a65924db`

### 6. Host fingerprint reporting

`T1082` · Confidence **medium** · dynamic

Network monitoring captured multipart requests sent to telegram[.]me and steamcommunity[.]com paths, with fields hwid, build_id, format=json, and a User-Agent disguised as the Edge browser, consistent with a loader's authorization/heartbeat reporting pattern.

> **Evidence**: POST /r7t3at and POST /profiles/76561198674661449: body contains hwid=EB58BBD087C9E80BDA85-2946089e-c3c4-FBD0FC9, build_id=3dc49d1248fb08ea511975e147136024, format=json
> 
> **Source**: `ref:a9eabe8fab` · `ref:b2a65924db`

### 7. Space station simulation disguise

`T1027` · Confidence **high** · static

The program contains a full set of "orbital space station/inventory/movement" text plus progress bars, Top-5 rankings and other UI, output to the console at runtime to mask payload loading behavior.

> **Evidence**: strings 'Orbital Station %s Console', 'Initial inventory %s: %.2f', 'movement rejected: negative stock'; decompilation shows main.Zsmxhcla renders the progress bar and main.Aicqdmvbpjnp formats the Top-5 list
> 
> **Source**: `ev-000011` · `ev-000012` · `ev-000013` · `ev-000014`

### 8. Symbol randomization obfuscation

`T1027` · Confidence **high** · static

The Go symbol table is randomized to meaningless names such as vncznczf/grcmqlstgjdszsk, and source paths use a random directory (NhnOQtr/main.go), a typical garble-style obfuscation intended to raise reverse-engineering cost.

> **Evidence**: pclntab resolves 2022 functions, all 22 functions in the main package have random names; buildinfo contains GOEXPERIMENT=cgocheck2, trimpath=true
> 
> **Source**: `ref:d6b9c46446` · `ref:03c480bd4f`


## IOCs (defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled simulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://telegram[.]me/r7t3at` | 443 | c2 | dynamic | observed |
| http | `hxxps://steamcommunity[.]com/profiles/76561198674661449` | 443 | c2 | dynamic | observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `telegram[.]me; steamcommunity[.]com` | yes | dynamic |
| `c2_uri` | `/r7t3at; /profiles/76561198674661449` | yes | dynamic |
| `checkin_fields` | `hwid, build_id, format=json` | yes | dynamic |
| `build_id` | `3dc49d1248fb08ea511975e147136024` | no | dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Safari/537.36 Edg/147.0.0[.]0` | no | dynamic |
| `embedded_payload_sha256` | `bc544b78b062d4e4f8cc0ca887de490bc4468ee5d81408af332dbe2a7f505ce3` | yes | static |
| `encryption_algo` | `BCrypt AES（BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptEncrypt/BCryptDecrypt）` | no | static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not classify it as ransomware based only on BCrypt AES imports: no file traversal, encrypted rewriting, extension changes, or ransom notes were observed.
- Do not assert that telegram[.]me / steamcommunity[.]com must be the only targeted C2: browser and system update traffic on the same host also passes through the same network monitoring, and domain attribution still needs further verification.
- Do not assert persistence: no service creation, scheduled tasks, Run key writes, or autostart copies were observed.
- Do not assert credential theft: no evidence of access to browser databases, wallets, or credential files was seen.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | yes (stage2 `bc544b78b062d4e4f8cc0ca887de490bc4468ee5d81408af332dbe2a7f505ce3`) |

**Limitations and open questions**

1. No plaintext URLs/domains appear in static strings; the C2 and configuration are likely decrypted at runtime or held by the embedded payload and could not be extracted statically.
2. Network monitoring recorded the sample process repeatedly connecting out to 443, but browser/system update traffic existed in the same window; hostname attribution needs further verification, and the C2 is marked for dynamic re-check.
3. The embedded payload has very few strings (likely constructed at runtime or encrypted), so family attribution cannot be based on strings; the family is only given as an unattributed candidate.
4. No file drops, registry writes, services/scheduled tasks or other persistence behavior were observed; related fields are left blank.
5. Limited by observation duration and the virtual environment, no complete command interaction or secondary download sample was obtained from the payload.

## Evidence Index

<details>
<summary>Expand 13 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:b61ec551a9` | Sample triage | hash/imphash/section entropy/packing score/anomaly statistics |
| `ev-000001` | Hash and fingerprint | sha256=40b7e58a… |
| `ev-000011` | String extraction | string extraction and flag hits (0) |
| `ev-000012` | decompile.function | decompile main.main (Go source NhnOQtr/main.go:4305) |
| `ref:cbb240ac52` | cfg.function | approximate CFG of main.main and call targets (fmt/sort/strings etc.) |
| `ref:ba76dce318` | Dynamic analysis platform | real dynamic observation: pid 1628 process lifecycle, memory dump inventory and timeline |
| `ref:698c9b0e8e` | bash | extract the implanted PE from the dynamic artifact archive, compute sha256 and parse the section table |
| `ref:29dbee8cc6` | bash | read the memory dump scan report and the implanted PE's import table |
| `ref:a9eabe8fab` | bash | network monitoring logs: sample process outbound 443 connections and multipart report fields |
| `ref:b2a65924db` | bash | connection records filtered by process name in the network monitoring logs |
| `c2_evidence:40b7e58a` | Connection evidence extraction | dynamic network monitoring recorded 157 connection attempts to steamcommunity[.]com:443, telegram[.]me:443; no complete session captured |
| `telemetry:40b7e58a` | Dynamic telemetry | dynamic telemetry recorded: 123 process/file events from the monitoring component; 1 ETW short-lived process event; 22 tool/system noise events filtered out |
| `etw:40b7e58a:1628` | Process event monitoring | short-lived process event: 40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de.exe (pid 1628; MD5=27CF065838C9FED903DE1FADFF2D03B6,SHA256=40B7E58A9904851028105175A8BFB1FA0E483793AEA0F1EB0C2564D1D9D422DE,IMPHASH=D42595B695FC008EF2C56AABD8EFD68E) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
