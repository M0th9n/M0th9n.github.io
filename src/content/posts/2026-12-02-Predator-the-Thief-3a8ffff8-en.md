---
title: "Malware Sample Analysis: Predator the Thief (PE · exe · 3a8ffff8)"
listTitle: "Predator the Thief · 3a8ffff8"
published: 2026-12-02
draft: false
description: "Malicious (medium confidence): Predator the Thief · stealer/rat · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Predator the Thief", "stealer", "rat", "PE"]
family: "Predator the Thief"
behaviors: ["stealer", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Predator-the-Thief-3a8ffff8"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Predator the Thief** (doubtful) · Confidence **Medium**
> 
> Aliases: Predator, PredatorThief, Predator Stealer
> 
> Static analysis shows the sample has the full capability set of browser/email/FTP/Windows Vault credential theft, raw-input keylogging, desktop screenshots, remote command execution, payload download and execution, Run/Active Setup persistence, and batch-file self-deletion; in the isolated dynamic sandbox it was actually observed copying itself to %APPDATA%\Imgburn\Host.exe and creating a child process to execute it, while resolving the built-in C2 domain and periodically connecting to 20190/TCP. Static capabilities and dynamic behavior corroborate each other, and it is judged malicious with high confidence.

## Quick Overview

| Item | Details |
|:--|:--|
| Family | **Predator the Thief** · aliases Predator, PredatorThief, Predator Stealer · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | stealer · rat |
| Difficulty | hard |
| First seen | 2026-12-02 06:37:04 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">In-memory C2 config decryption</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Self-copies to AppData</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Polls C2 port</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Steals browser credentials</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Enumerates processes for FTP credentials</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1552.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c` |
| MD5 | _Not recorded_ |
| Size | 135,168 bytes (132.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `4e6ba17721530f6e9a509b1380c99995` |
| TLSH | `T1E9D3A419E66BD0F9FD472C7480DFF26F46386D00C534CF62DF953E02DA27921A129AA9` |
| Compile time | 2018-04-02 15:22:46 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.36 (`.reloc`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**12** behaviors in total, each with attached evidence; **10** are statically available and **2** were obtained through dynamic analysis.

### 1. In-memory C2 configuration decryption

`T1140` · Confidence **High** · Static

After startup, decrypts the configuration embedded in .data in memory with RC4, obtaining two C2 domains, port 20190, the install path, and the log path.

> **Evidence**: 0x40CB70 calls 0x4165EC (RC4 KSA) and 0x4166E1 (RC4 PRGA); the 16-byte key is at 0x41E604; the decrypted plaintext configuration appears in the memory dump.
> 
> **Source**: `ev-000031` · `ev-000035`

### 2. Self-copies to AppData

`T1036.005` · Confidence **High** · Dynamic

After running, writes itself to %APPDATA%\Imgburn\Host.exe and creates a child process to execute that path, forming an install copy under the user directory.

> **Evidence**: Dynamic timeline: the sample process creates %APPDATA%\Imgburn\Host.exe; the file then starts as a child process whose parent is the original sample.
> 
> **Source**: `ref:4b793422d0` · `ref:0ea09329bc`

### 3. Polls the C2 port

`T1095` · Confidence **High** · Dynamic

Resolves Wealthy2019[.]com[.]strangled[.]net and reconnects to 20190/TCP at roughly 60-second intervals; within the analysis window only connection attempts were seen, with no server response or complete session.

> **Evidence**: Dynamic network record: the Host.exe process initiates connections to the test address's 20190/TCP; DNS records show the target domain resolves successfully.
> 
> **Source**: `ref:4b793422d0` · `ref:0ea09329bc`

### 4. Steals browser credentials

`T1555.003` · Confidence **High** · Static

Enumerates Firefox/Thunderbird/SeaMonkey profiles and NSS databases, Chromium/Opera Login Data, IE InteliForms and Windows Vault, calling sqlite3, PK11/SDR, CryptUnprotectData, etc. to decrypt saved account passwords.

> **Evidence**: Decoded strings include signons.sqlite, logins.json, Login Data, wand.dat, PK11_GetInternalKeySlot, PK11_Authenticate, PL_Base64Decode, NSS_Init, VaultEnumerateItems; dynamically loads nss3.dll/softokn3.dll/mozglue.dll/sqlite3.dll/vaultcli.dll.
> 
> **Source**: `ev-000009` · `ev-000039`

### 5. Enumerates processes to obtain FTP credentials

`T1552.001` · Confidence **High** · Static

Uses GetExtendedTcpTable/GetExtendedUdpTable to enumerate local network connections and GetProcessImageFileNameA to correlate processes, extracting credentials saved or present in active sessions of FTP/email clients.

> **Evidence**: Decoded strings include GetExtendedTcpTable, GetExtendedUdpTable, GetProcessImageFileNameA, Listening/Established/Close Wait and other TCP state texts, and dynamically loads iphlpapi.dll/psapi.dll.
> 
> **Source**: `ev-000009` · `ev-000039`

### 6. Logs keystrokes and windows

`T1056.001` · Confidence **High** · Static

Registers raw input devices and reads raw keyboard data, records the foreground window title and keys, including special keys such as Backspace, Enter, and Print Screen, writing to a log.

> **Evidence**: Decoded strings include RegisterRawInputDevices, GetRawInputData and key names such as [Backspace]/[Enter]/[Print Screen]; dynamically loads user32.dll and calls the related functions.
> 
> **Source**: `ev-000009` · `ev-000039`

### 7. Captures desktop screenshots

`T1113` · Confidence **High** · Static

Uses GetDC, CreateCompatibleDC, CreateCompatibleBitmap, BitBlt, GetDIBits to grab the current desktop bitmap and encode it for exfiltration.

> **Evidence**: Import table includes BitBlt/CreateCompatibleBitmap/GetDIBits/SelectObject (IAT RVA starting at 0x29390), consistent with the desktop screenshot call chain.
> 
> **Source**: `ref:904f739e93`

### 8. Remote command execution

`T1059.003` · Confidence **High** · Static

The command dispatch loop parses server instructions, uses CreateProcessA to launch cmd.exe or batch files and returns the results, achieving remote command execution.

> **Evidence**: The command branch at 0x401092 calls 0x41C954; inside 0x41C954, CreateProcessA executes the passed command line and sends a 0x9E response.
> 
> **Source**: `ev-000014` · `ev-000032`

### 9. Downloads and executes payloads

`T1105` · Confidence **High** · Static

On receiving the 0x9C instruction, receives file content, builds a "%s\%s.exe" path from the TEMP environment variable, and creates a thread to execute it, serving as a downloader/update module.

> **Evidence**: case 0x9C at 0x401092: getenv("TEMP"), sprintf("%s\\%s.exe"), CreateThread(0x41CA8F); the configuration also contains the "%s\\%s.exe" format string.
> 
> **Source**: `ev-000014` · `ev-000035`

### 10. Writes Run autostart

`T1547.001` · Confidence **High** · Static

After reading the configuration switch, writes its own path under HKCU\Software\Microsoft\Windows\CurrentVersion\Run via RegCreateKeyExA/RegSetValueExA, with the value name "-".

> **Evidence**: 0x40C631 calls 0x416AE2(HKCU, Run path, "-", 1, path data); the string "SOFTWARE\Microsoft\Windows\CurrentVersion\Run\" is in .data.
> 
> **Source**: `ev-000016` · `ev-000037` · `ev-000009`

### 11. Active Setup persistence

`T1547.014` · Confidence **High** · Static

After reading the configuration switch, creates a component under HKLM\Software\Microsoft\Active Setup\Installed Components and writes a StubPath pointing to itself, so it executes again at logon.

> **Evidence**: The 0x10 branch of 0x40C631 uses 0x416AE2(HKLM, Active Setup path, StubPath, "\"%s\""); strings include Active Setup\Installed Components\%s and StubPath.
> 
> **Source**: `ev-000016` · `ev-000037` · `ev-000009`

### 12. Batch-file self-deletion

`T1070.004` · Confidence **High** · Static

Generates a self-deletion batch containing a ping delay, DEL /s, and start /b cmd /c del, and calls cmd.exe to execute it to remove dropped files.

> **Evidence**: Decoded strings include @echo off, ping 192.0.2[.]2 -n 1 -w %d, DEL /s "%s", :deleteSelf, start /b "" cmd /c del "%%~f0"; the path format is "%s\\%s.bat".
> 
> **Source**: `ev-000009` · `ev-000039`


## IOC (Defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamically Observed" column marks whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above were obtained from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `Wealthy2019[.]com[.]strangled[.]net` | 20190 | c2 | Static | ⏳ Not observed |
| tcp | `wealthyme[.]ddns[.]net` | 20190 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `-` (high confidence)

**Drop paths**

- `%APPDATA%\Imgburn\Host.exe` (context)
- `%APPDATA%\Logs\Imgburn\` (context)
- `%TEMP%\<name>.exe` (high confidence)
- `%TEMP%\<name>.bat` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\-` (high confidence)
- `HKLM\Software\Microsoft\Active Setup\Installed Components\<id>\StubPath` (high confidence)

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `Wealthy2019[.]com[.]strangled[.]net;wealthyme[.]ddns[.]net` | Yes | Static |
| `c2_port` | `20190` | Yes | Static |
| `install_path` | `%APPDATA%\Imgburn\Host.exe` | Yes | Dynamic |
| `log_path` | `%APPDATA%\Logs\Imgburn\` | No | Static |
| `encryption_algo` | `RC4 (16-byte key @0x41e604)` | Yes | Static |
| `rc4_key` | `b3a7efe580ae038124743efe628c5831` | No | Static |
| `mutex` | `-` | No | Static |
| `campaign_tag` | `sunshineslisa` | No | Static |
| `success_marker` | `sucess` | No | Static |
| `build_parts` | `065;001;005` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `Wealthy2019[.]com[.]strangled[.]net`, `wealthyme[.]ddns[.]net` (port 20190); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: Investigate the creation/writes and parent-process chains of `%TEMP%\<name>.exe`, `%TEMP%\<name>.bat` to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: Check the registry keys `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\-`, `HKLM\Software\Microsoft\Active Setup\Installed Components\<id>\StubPath` and compare against the host's service/scheduled-task baseline.
- **Detection clues**: Use the mutex `-` as a process/memory scan signature.

> The above is a draft response recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **prone to misinterpretation**; please note them when citing this report.

- Do not judge it as ransomware or a wiper merely because of the RC4-encrypted configuration, self-deletion batch, and file enumeration; the sample's core behavior is credential theft and remote control.
- This dynamic observation only saw C2 connection attempts; it cannot be claimed that a C2 session was established, credentials were successfully exfiltrated, or the panel received data.
- This telemetry did not capture registry events of the sample writing Run/Active Setup, so it cannot be claimed that persistence actually took effect; persistence is currently static code evidence.
- The presence of APIs such as GetExtendedTcpTable/GetProcessImageFileNameA cannot be directly equated with successful FTP password theft.
- Self-copying to %APPDATA% does not mean the sample gained administrator privileges or system-level persistence capability.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | No |

**Limitations and pending verification**

1. The dynamic sandbox's network emulation only recorded DNS queries for the C2 and TCP 20190 connection attempts, with no server response or complete request/response session; C2 availability and the real panel path could not be confirmed, so the C2 recovery level is marked static with dynamic verification pending.
2. Due to the runtime account privileges and telemetry rule limits, no registry events of the sample actually writing HKCU Run or HKLM Active Setup were captured within the analysis window; persistence capability is currently proven only by decompiled code.
3. Some RC4 configuration blocks appear in memory as short placeholders with random padding; details such as module switches and build options could not be fully recovered.
4. No successful actions of downloading and executing a second-stage payload, remote command execution, screenshots, or keylog exfiltration were observed in the dynamic environment; these are static capability evidence.
5. Family attribution is based on configuration, strings, persistence method, and feature combination, lacking independent confirmation from vendor engines or YARA; confidence is medium and marked uncertain.
6. The second C2 domain wealthyme[.]ddns[.]net was not queried during the analysis window and was recovered only from the static configuration.

## Evidence Index

<details>
<summary>Expand 21 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1 and file size |
| `ev-000002` | Hashing and fingerprinting | imphash=4e6ba17721530f6e9a509b1380c99995 |
| `ev-000003` | scan.entropy | .text entropy 5.475, no packing shown |
| `ev-000009` | String extraction | 672 ASCII strings, including obfuscated credential-theft/remote-control/persistence strings |
| `ev-000010` | Cryptographic constant identification | Standard base64 alphabet @0x1D3C0 |
| `ev-000011` | decompile.function | entry main loop: connect C2, read length, dispatch commands |
| `ev-000014` | decompile.function | 0x401092 command dispatch (0x97/0x9B/0x9C/0x9D/0x9F) |
| `ev-000016` | decompile.function | 0x40C631 persistence configuration branch (Run/Active Setup) |
| `ev-000029` | decompile.function | 0x4166E1 RC4 PRGA implementation |
| `ev-000031` | decompile.function | 0x40CB70 decrypts all configuration blocks with the 16-byte key at 0x41E604 |
| `ev-000032` | decompile.function | 0x41C954 CreateProcessA remote command execution |
| `ev-000034` | decompile.function | 0x40BB33 WinHTTP panel/proxy communication and www[.]yandex[.]com connectivity check |
| `ev-000035` | evidence.record | RC4 config decryption: C2 domains/port, install/log paths, build tag |
| `ev-000037` | decompile.function | 0x416AE2 RegCreateKeyExA + RegSetValueExA wrapper |
| `ev-000039` | evidence.record | Substitution-cipher string decoding: browser/email/FTP/keylogger plaintext |
| `ref:4b793422d0` | Dynamic analysis platform | Dynamic sandbox timeline: sample creates and executes %APPDATA%\Imgburn\Host.exe, reconnects to 20190/TCP |
| `ref:0ea09329bc` | Dynamic analysis platform | System telemetry: file creation, child process, DNS queries, and memory dump evidence |
| `ref:c90d1f1e73` | dyn.run | Emulation produced no API/network events (used to explain limitations) |
| `telemetry:3a8ffff8` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 110; ETW short-lived process events 2; filtered tool/system noise 22 |
| `etw:3a8ffff8:2528` | Process event monitoring | Short-lived process event: 3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c.exe (pid 2528; MD5=6087BF6AF59B9C531F2C9BB421D5E902,SHA256=3A8FFFF8485C9ED35DAE82574EA1A455EA2EAD532251CEBEA19149D78DFD682C,IMPHASH=4E6BA17721530F6E9A509B1380C99995) |
| `etw:3a8ffff8:3352` | Process event monitoring | Short-lived process event: Host.exe (pid 3352; MD5=6087BF6AF59B9C531F2C9BB421D5E902,SHA256=3A8FFFF8485C9ED35DAE82574EA1A455EA2EAD532251CEBEA19149D78DFD682C,IMPHASH=4E6BA17721530F6E9A509B1380C99995) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
