---
title: "Malware Sample Analysis: MixEleven Loader (PE · exe · a07f9b64)"
listTitle: "MixEleven Loader · a07f9b64"
published: 2026-12-17
draft: false
description: "Malicious (low confidence): MixEleven Loader · loader/downloader/dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["MixEleven Loader", "loader", "downloader", "dropper", "PE"]
family: "MixEleven Loader"
behaviors: ["loader", "downloader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-MixEleven-Loader-a07f9b64"
---

> [!WARNING]
> **Verdict: Malicious** · Family **MixEleven Loader** (suspected) · Confidence **Low**
> 
> The sample actually launched in the dynamic sandbox and issued DNS resolution and a complete HTTP GET request to the hardcoded Google Drive download address; static decompilation proves that it restores the embedded C2 configuration 185.156.73[.]98/service using a custom substitution table, and has a complete download-and-execute chain: fetch the response from C2, write to the system temp directory, drop with a random filename, execute the second hop via CreateProcessA/ShellExecuteA, and write to the HKCU registry. The dynamic window did not reach the second hop, so overall confidence is high but the second-stage behavior still awaits dynamic re-verification.

## Overview

| Item | Content |
|:--|:--|
| Family | **MixEleven Loader** · _suspected_ |
| Confidence | **Low** |
| Behaviors | loader · downloader · dropper |
| Difficulty | medium |
| First seen | 2026-12-17 14:02:16 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Restores C2 address in memory</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Delayed Google download request</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Fetches stage-2 payload from C2</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Drops executable in temp directory</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Creates process to run dropped payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350` |
| MD5 | _Not recorded_ |
| Size | 148,480 bytes (145.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `19abccfc67f3c5c9ee1339049bce8639` |
| TLSH | `T122E38D1175D3C4B2D1B6093108A4AAA58A7D7C210BA1AEBB37E46B2D0F343D1D973D7B` |
| Compile time | 2025-11-26 00:06:41 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.63 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior analysis

**7** behaviors in total, each backed by evidence; **5** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Restores C2 address in memory

`T1027` · Confidence **High** · Dynamic

At startup it decodes the embedded configuration through a custom substitution table, generates the C2 address 185.156.73[.]98 and path /service on the heap and copies them multiple times; the address is already present before the first outbound connection.

> **Evidence**: Memory forensics: a process memory dump about 24 seconds after sample startup already contains 185.156.73[.]98/service, earlier than the subsequent DNS request; static function FUN_000e37ee (0xe37ee) uses FNV-1a table lookup for character-by-character substitution decoding.
> 
> **Source**: `ev-000021` · `call_177e97253c7b4faa89dc3f55`

### 2. Delayed Google download request

`T1071.001` · Confidence **High** · Dynamic

After startup it first sleeps for a random 1–5 seconds, then resolves and connects to port 443 of drive[.]usercontent[.]google[.]com through WinINet, sending GET /download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t to download the next-stage content.

> **Evidence**: Dynamic sandbox network monitoring: about 35 seconds after process creation it resolves drive[.]usercontent[.]google[.]com and establishes a TCP 443 connection, then records the complete HTTP GET request (Host: drive[.]usercontent[.]google[.]com); the corresponding static function FUN_000e2575 (0xe2575) calls InternetOpenA/InternetConnectA(port 0x1bb)/HttpOpenRequestA/HttpSendRequestA.
> 
> **Source**: `call_177e97253c7b4faa89dc3f55` · `ev-000018`

### 3. Fetches stage-2 payload from C2

`T1105` · Confidence **Medium** · Static

After splitting the URL into host and path, FUN_000e23c4/FUN_000e2729 uses WinINet to send an HTTP GET to 185.156.73[.]98:80 and loops InternetReadFile to read the response body into a growable memory buffer for upper-layer validation and dropping.

> **Evidence**: FUN_000e23c4 (0xe23c4) calls InternetConnectA(port=0x50=80)/HttpOpenRequestA/HttpSendRequestA/InternetReadFile; FUN_000e2049 (0xe2049) calls InternetReadFile in 1000-byte units and dynamically grows the buffer; 185.156.73[.]98/service has been restored in memory.
> 
> **Source**: `ev-000015` · `ev-000020`

### 4. Drops executable in temp directory

`T1105` · Confidence **High** · Static

After verifying that the response length is greater than 0x800 bytes, FUN_000e151b gets the system temp directory with GetTempPathA, builds a filename from 9–13 random characters, and writes the downloaded content with CreateFileA/WriteFile, preparing it for execution.

> **Evidence**: FUN_000e151b (0xe151b) calls GetTempPathA (0xe14ee); FUN_000e1764/185e generates a 9–13 character random filename from the alphabet A6789STD...; writes with CreateFileA/WriteFile.
> 
> **Source**: `ev-000014`

### 5. Creates process to run dropped payload

`T1204.002` · Confidence **High** · Static

After dropping completes, it calls CreateProcessA to execute the temp file directly; if CreateProcessA fails, it falls back to ShellExecuteA("open", ...) to launch the same path, achieving second-hop payload execution.

> **Evidence**: FUN_000e151b calls CreateProcessA at 0xe1704 and ShellExecuteA("open") at 0xe172c; the execution path comes from the random filename and GetTempPathA.
> 
> **Source**: `ev-000014`

### 6. Writes HKCU registry entry

`T1112` · Confidence **Medium** · Static

With HKEY_CURRENT_USER(0x80000001) as the root, FUN_000e3742 calls RegCreateKeyExA, RegOpenKeyExA, RegSetValueExA and RegCloseKey to write string values to the registry; the key name and value name are constructed at runtime, and no write was observed dynamically this time.

> **Evidence**: FUN_000e3742 (0xe3742) decompiled code: RegCreateKeyExA(HKEY_CURRENT_USER,...) + RegOpenKeyExA + RegSetValueExA + RegCloseKey; import table includes ADVAPI32 registry APIs.
> 
> **Source**: `ev-000016`

### 7. Retry loop and time evasion

`T1497.003` · Confidence **Medium** · Static

FUN_000e368a loops at most 10–15 times, retrying outbound connection with Sleep(2000) each time and branching on the return value, combined with a random startup sleep to reduce the instantaneous hit rate in analysis environments.

> **Evidence**: FUN_000e368a (0xe368a) loops calling FUN_000e151b with Sleep(2000), count threshold 10/15; FUN_000e38f0 calls FUN_000e2c0d(1000,5000)+Sleep at the start and uses a 2000ms wait on the polling path.
> 
> **Source**: `ev-000022` · `ev-000017`


## IOC (defanged)

### Network

> Grading: all network targets are sample-specific addresses, treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated a TCP connection to this target (retried multiple times within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t` | 443 | download | Dynamic | Observed |
| http | `hxxp://185.156.73[.]98/service` | 80 | c2 | Static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `%TEMP%\<random 9-13 chars>.exe` (high confidence)

**Registry**

- `HKCU\<runtime-constructed subkey> (RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA, key name and value name to be recovered)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `185.156.73[.]98` | Yes | Static |
| `c2_port` | `80` | Yes | Static |
| `c2_uri` | `/service` | Yes | Static |
| `download_url` | `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t` | Yes | Dynamic |
| `mode_marker` | `mixeleven` | No | Static |
| `install_path` | `%TEMP%\<random 9-13 chars>.exe` | No | Static |
| `string_obfuscation` | `custom substitution table + FNV-1a table lookup` | No | Static |

## Detection and mitigation recommendations

- **Network side**: Block or closely monitor `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t` and `hxxp://185.156.73[.]98/service` (ports 443, 80); use DNS/proxy logs to trace historical resolution and connections to the same targets.
- **Host side**: Check the creation/writing of `%TEMP%\<random 9-13 chars>.exe` and its parent process chain to determine whether it is the sample's drop or persistence location.
- **Persistence check**: Inspect the registry `HKCU\<runtime-constructed subkey> (RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA, key name and value name to be recovered)` and compare it against the host service/scheduled task baseline.

> The above is a draft remediation recommendation based on the evidence in this report; validate in the target environment before deploying blocking/alerting rules.

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- A single Google Drive request within the current dynamic window must not be used to assert that second-hop payload execution has completed or persistence has been established: no connection to 185.156.73[.]98:80, temp file drop or registry write was observed this time.
- The connection to 185.156.73[.]98 must not be marked as dynamically verified: the address comes from startup-stage memory restoration and static configuration, and the dynamic sandbox saw no actual request to it.
- The sample must not be treated as ransomware or infostealer software: no file encryption, browser credential or keystroke logging behavior was found in the static imports and code.
- mixeleven/mixtwelve/mixthirt must not be directly identified as public family names; they are only pattern/branch strings inside the sample, and the family naming is only a low-confidence candidate.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and to-be-verified**

1. Within the analysis window, the dynamic sandbox observed only DNS resolution of drive[.]usercontent[.]google[.]com, the TCP 443 connection and the complete HTTP GET request; no subsequent connection to 185.156.73[.]98:80 was observed, the second-hop payload was not dropped or executed, and all related follow-on behavior is static evidence only, requiring re-verification in an environment that can return a valid Google Drive response.
2. No child process creation, temp directory file write or HKCU registry write event was observed; the execution chain described by FUN_000e151b and the registry operations described by FUN_000e3742 are both static decompilation conclusions, and pending_dynamic_verify remains true.
3. The target registry subkey name and value name are constructed at runtime and were not fully recovered statically; only the root key HKCU and the RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA call relationships were confirmed.
4. No external multi-engine verdicts or YARA fingerprints were obtained; the candidate naming in the family field is based only on in-sample pattern strings, has low confidence, and needs review with external intelligence.

## Evidence index

<details>
<summary>Expand 14 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000021` | decompile.function | Decompile FUN_000e37ee @ 0xe37ee: character-by-character substitution decoding based on FNV-1a table lookup |
| `ev-000018` | decompile.function | Decompile FUN_000e2575 @ 0xe2575: WinINet 443 download flow for the hardcoded Google Drive URL |
| `ev-000015` | decompile.function | Decompile FUN_000e23c4 @ 0xe23c4: parses URL then reads the response via HttpOpenRequestA/HttpSendRequestA/InternetReadFile |
| `ev-000020` | decompile.function | Decompile FUN_000e2049 @ 0xe2049: InternetReadFile loop with growing buffer reads the response body |
| `ev-000014` | decompile.function | Decompile FUN_000e151b @ 0xe151b: random filename, GetTempPathA, CreateProcessA/ShellExecuteA to execute the second hop |
| `ev-000016` | decompile.function | Decompile FUN_000e3742 @ 0xe3742: writes to the HKCU registry via RegCreateKeyExA/RegSetValueExA |
| `ev-000022` | decompile.function | Decompile FUN_000e368a @ 0xe368a: Sleep(2000) retry loop and threshold branching |
| `ev-000017` | decompile.function | Decompile FUN_000e38f0 @ 0xe38f0: main flow of startup delay, Google Drive download, pattern string comparison and /service concatenation |
| `ev-000013` | decompile.function | Decompile FUN_000e69db @ 0xe69db: main function passes the pattern string mixeleven and calls FUN_000e38f0 |
| `call_177e97253c7b4faa89dc3f55` | dynamic_sandbox | Dynamic sandbox timeline and memory dump/network log: process 7400 created; 01:52:32 resolves drive[.]usercontent[.]google[.]com, 01:52:40 records the complete GET /download?... request; 185.156.73[.]98 and /service appear in the memory dump |
| `dynamic_plan:a07f9b64` | PE structure parse | Pure-byte precheck type pe_exe, suggested tier windows_sandbox, anti-debug grade crt_runtime_boilerplate |
| `c2_evidence:a07f9b64` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to drive[.]usercontent[.]google[.]com:443; no complete session was captured |
| `telemetry:a07f9b64` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 186; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:a07f9b64:7400` | Process event monitoring | Short-lived process event: a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350.exe (pid 7400; MD5=32C6ED66AE8D516CD976458676A5C5D8,SHA256=A07F9B64F77B6F03FA604594515817AA96FC41DB5793D09E50952471A73C1350,IMPHASH=19ABCCFC67F3C5C9EE1339049BCE8639) |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
