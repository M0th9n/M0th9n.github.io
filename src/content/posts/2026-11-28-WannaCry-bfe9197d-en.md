---
title: "Malware Sample Analysis: WannaCry (PE · exe · bfe9197d)"
published: 2026-11-28
draft: false
description: "Malicious (high confidence): WannaCry · ransomware/dropper/botnet · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["WannaCry","ransomware","dropper","botnet","PE"]
family: "WannaCry"
behaviors: ["ransomware","dropper","botnet"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-WannaCry-bfe9197d"
---

> [!WARNING]
> **Verdict: Malicious** · Family **WannaCry** · Confidence **High**
> 
> Aliases: WanaCrypt0r, WannaCrypt, WCry, WanaCrypt0r 2.0
> 
> The outer layer is a 64-bit DLL exporting PlayGame; decompilation shows it expands an embedded resource to C:\WINDOWS\mssecsvc.exe and executes it via CreateProcessA. The embedded second stage further carries WannaCry's tasksche module and password-encrypted resources; after decryption it yields 5 Tor hidden service addresses, three WannaCry Bitcoin addresses, the mssecsvc2.0 service name, and the WNcry@2ol7 password, forming a complete ransomware delivery chain.

## Overview

| Item | Value |
|:--|:--|
| Family | **WannaCry** · aliases WanaCrypt0r, WannaCrypt, WCry, WanaCrypt0r 2.0 |
| Confidence | **High** |
| Behavior class | ransomware · dropper · botnet |
| Difficulty | medium |
| First seen | 2026-11-26 00:15:30 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/bfe9197db6e12f0df5abc426e6abfbe675da160c99a63f394512b3083a5ed485/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drop and execute stage 2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Register system service for persistence</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decrypt Tor configuration</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Connect to hidden services</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Encrypt files for ransom</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1486</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `bfe9197db6e12f0df5abc426e6abfbe675da160c99a63f394512b3083a5ed485` |
| MD5 | _Not recorded_ |
| Size | 5,298,176 bytes (5.1 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**8** behaviors in total, each with attached evidence, and all are statically obtainable.

### 1. Drop and execute stage 2

`T1105` · Confidence **High** · Static

PlayGame builds C:\WINDOWS\mssecsvc.exe, reads a 3,723,264-byte PE from its own resource W/101 and writes it to that path, then launches it via CreateProcessA with CREATE_NO_WINDOW.

> **Evidence**: PlayGame @0x1800011a4 calls sprintf("C:\\%s\\%s","WINDOWS","mssecsvc.exe"), then calls 0x180001014 (FindResourceA/LoadResource/SizeofResource/CreateFileA/WriteFile) and 0x1800010f8 (CreateProcessA, STARTUPINFO.cb=0x68, creation flag 0x08000000)
> 
> **Source**: `ref:f0cedbad3d` · `ref:600c3a5ad2` · `ref:5a5e40b996` · `ref:80c65bd742` · `ref:7be34c4eaf`

### 2. Register a system service for persistence

`T1543.003` · Confidence **High** · Static

The second stage contains the mssecsvc2.0 service name, the display name Microsoft Security Center (2.0) Service, and the launch parameter "%s -m security", and imports service control APIs such as OpenSCManagerA/CreateServiceA/StartServiceA/StartServiceCtrlDispatcherA.

> **Evidence**: stage2 strings mssecsvc2.0 / Microsoft Security Center (2.0) Service / %s -m security; ADVAPI32 imports CreateServiceA, StartServiceA, StartServiceCtrlDispatcherA
> 
> **Source**: `ref:5af259caf0` · `ref:70b5931fa8`

### 3. Decrypt Tor configuration

`T1140` · Confidence **High** · Static

The stage-3 resource XIA/2058 is a ZipCrypto-encrypted archive; extracting it with WNcry@2ol7 yields c.wnry, which stores in plaintext the 5 Tor hidden service addresses and the Tor Browser 6.5.1 download URL, and provides ransom notes in 28 languages.

> **Evidence**: c.wnry from offset 0xE4 holds "gx7ekbenv2riucmf[.]onion;...;cwwnhwhlz52maqm7[.]onion;", from offset 0x1DE the Tor Browser download URL; r.wnry is the English ransom note
> 
> **Source**: `ref:d6484efe52` · `ref:b29d031289` · `ref:0799aefb3b`

### 4. Connect to hidden services

`T1090.003` · Confidence **Medium** · Static

The code imports WININET's InternetOpenA/InternetOpenUrlA and Winsock's socket/connect/send/recv; together with the 5 .onion addresses in the configuration, it has the capability to call back to hidden services through a Tor proxy, report, and fetch commands.

> **Evidence**: stage2 imports WININET.dll/WS2_32.dll; 5 .onion addresses in c.wnry; mssecsvc downloads Tor Browser 6.5.1 components
> 
> **Source**: `ref:70b5931fa8` · `ref:d6484efe52` · `ref:b29d031289`

### 5. Encrypt files for ransom

`T1486` · Confidence **Medium** · Static

The payload carries the r.wnry ransom note and WannaCry encryption and display resources such as b.wnry/c.wnry/t.wnry/s.wnry, giving it the capability to encrypt user files, show a ransom page, and demand Bitcoin.

> **Evidence**: resource XIA/2058 extracts r.wnry ("Ooops, your important files are encrypted..."), b.wnry (1,440,054 B), s.wnry, etc.; strings include b.wnry, c.wnry, t.wnry and three Bitcoin addresses
> 
> **Source**: `ref:0799aefb3b` · `ref:b29d031289` · `ref:5af259caf0`

### 6. SMB lateral movement

`T1210` · Confidence **Medium** · Static

The second stage contains the \\%s\IPC$ network share path, GetAdaptersInfo/GetPerAdapterInfo adapter enumeration, and Winsock raw socket capability, matching WannaCry's behavior of lateral movement across a LAN through SMB service vulnerabilities.

> **Evidence**: stage2 strings "\\%s\IPC$", "%d.%d.%d.%d"; imports iphlpapi.dll, WS2_32.dll
> 
> **Source**: `ref:5af259caf0` · `ref:70b5931fa8`

### 7. Hide the directory and loosen permissions

`T1564.001` · Confidence **High** · Static

It runs icacls . /grant Everyone:F /T /C /Q to grant Everyone full control on the current working directory, and uses attrib +h . to mark the directory hidden, reducing the chance of cleanup and blocked access.

> **Evidence**: stage2/stage3 strings "icacls . /grant Everyone:F /T /C /Q" and "attrib +h .", located near the WNcry@2ol7 password string
> 
> **Source**: `ref:5af259caf0` · `ref:b29d031289`

### 8. Mutex to prevent duplicate runs

`T1480` · Confidence **Medium** · Static

Uses the named mutex Global\MsWinZonesCacheCounterMutexA as a single-instance marker to avoid duplicate dropping and duplicate encryption on the same host.

> **Evidence**: stage2/stage3 strings "Global\MsWinZonesCacheCounterMutexA"; imports OpenMutexA
> 
> **Source**: `ref:5af259caf0` · `ref:70b5931fa8`


## IOC (Defanged)

### Network

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| other | `gx7ekbenv2riucmf[.]onion` | 80 | c2 | Static | ⏳ Not observed |
| other | `57g7spgrzlojinas[.]onion` | 80 | c2 | Static | ⏳ Not observed |
| other | `xxlvbrloxvriy2c5[.]onion` | 80 | c2 | Static | ⏳ Not observed |
| other | `76jdd2ir2embyv47[.]onion` | 80 | c2 | Static | ⏳ Not observed |
| other | `cwwnhwhlz52maqm7[.]onion` | 80 | c2 | Static | ⏳ Not observed |
| http | `hxxps://dist[.]torproject[.]org/torbrowser/6.5.1/tor-win32-0.2.9[.]10.zip` | 443 | download | Static | ⏳ Not observed |

### Host

**Mutex**

- `Global\MsWinZonesCacheCounterMutexA`

**Drop paths**

- `%WINDIR%\mssecsvc.exe`
- `C:\%s\qeriuwjhrf`
- `%WINDIR%\tasksche.exe`
- `<working directory>\c.wnry`
- `<working directory>\t.wnry`
- `<working directory>\b.wnry`
- `<working directory>\r.wnry`
- `<working directory>\s.wnry`

**Service**

- `mssecsvc2.0 (Microsoft Security Center (2.0) Service)`

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `gx7ekbenv2riucmf[.]onion;57g7spgrzlojinas[.]onion;xxlvbrloxvriy2c5[.]onion;76jdd2ir2embyv47[.]onion;cwwnhwhlz52maqm7[.]onion` | Yes | Static |
| `zip_password` | `WNcry@2ol7` | Yes | Static |
| `service_name` | `mssecsvc2.0` | Yes | Static |
| `service_display_name` | `Microsoft Security Center (2.0) Service` | Yes | Static |
| `install_path` | `%WINDIR%\mssecsvc.exe` | Yes | Static |
| `mutex` | `Global\MsWinZonesCacheCounterMutexA` | Yes | Static |
| `tor_browser_url` | `hxxps://dist[.]torproject[.]org/torbrowser/6.5.1/tor-win32-0.2.9[.]10.zip` | No | Static |
| `btc_addresses` | `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn;12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw;13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94` | No | Static |

## Avoid Misjudgment

:::important
The following conclusions are **prone to misjudgment**; please note them when citing this report.

- Do not judge it as a game launcher or legitimate program just because the outer layer is a launcher.dll exporting PlayGame: its resources actually contain WannaCry components.
- Do not assert that file encryption or lateral movement was completed on the host in this run: the sample is a DLL, direct dropping into the isolated sandbox produced no child process at all, and no encryption, disk writes, or SMB activity were observed.
- Do not treat WNcry@2ol7 as a C2 authentication password or a key unique to this sample: it is the generic extraction password for WannaCry's built-in encrypted archive.
- Do not assert that a C2 session occurred based on the .onion addresses: there were no DNS/TCP/HTTP requests to these addresses during the dynamic window; the addresses come from static configuration.
:::

## Analysis Method and Limitations

| Item | Value |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | Yes (stage2 `49f3483e380b28a088b9e94511d228d5ba72a23d4e4b6cd00a866c52a5368d16`) |

**Limitations and pending verification**

1. The sample is a DLL (exporting PlayGame); after direct dropping in the dynamic sandbox the candidate process count was 0, and no runtime behavior, memory dump, or network session was obtained; reproduced=false.
2. The 5 .onion C2s and the Tor Browser download URL were all derived by decrypting static resources, recoverability=static, pending_dynamic_verify=true; no DNS/TCP/HTTP connections were observed during the dynamic window.
3. In the stage3 resources, s.wnry could not be decompressed due to resource tail truncation; the encryption algorithm implementation and complete encryption flow of the final encryption module t.wnry/@WanaDecryptor@.exe were not verified function by function.
4. No real external network was enabled, and Tor hidden services were not actually connected; SMB lateral movement is a capability judgment based on imports and strings and was not reproduced in the sandbox.
5. Dynamic telemetry contains only host baseline, with no registry/service/scheduled task diff, so the service persistence conclusion comes from strings and the import table rather than runtime write evidence.

## Evidence Index

<details>
<summary>Expand 13 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:f0cedbad3d` | decompile.ghidra | Decompiles exported function PlayGame @0x1800011a4, showing sprintf C:\WINDOWS\mssecsvc.exe and two calls |
| `ref:600c3a5ad2` | Import table parsing | The outer layer imports only KERNEL32, including FindResourceA/LoadResource/SizeofResource/CreateFileA/WriteFile/CreateProcessA |
| `ref:5a5e40b996` | disasm.function | Disassembles PlayGame @rva 0x11A4, confirming calls to 0x1014/0x10F8 |
| `ref:80c65bd742` | disasm.function | Disassembles 0x1014, resource reading and file writing chain |
| `ref:7be34c4eaf` | disasm.function | Disassembles 0x10F8, CreateProcessA call and STARTUPINFO initialization |
| `ref:70b5931fa8` | Import table parsing | Second stage imports ADVAPI32/WS2_32/WININET/iphlpapi and resource R/1831 structure |
| `ref:5af259caf0` | String extraction | Key second-stage strings: mssecsvc2.0, service display name, %s -m security, C:\%s\qeriuwjhrf, IPC$, mutex, icacls/attrib, WNcry@2ol7, BTC address |
| `ref:d6484efe52` | String extraction | 5 .onion addresses and the Tor Browser download URL inside c.wnry |
| `ref:0799aefb3b` | String extraction | c.wnry/r.wnry contents: C2 list and English ransom note |
| `ref:b29d031289` | evidence.record | Resource extraction, ZipCrypto decryption and stage2/stage3 hash records |
| `ref:807bb9f77a` | Dynamic analysis platform | Dynamic sandbox polled 701 times, 0 candidate processes, no events; confirms the DLL was not executed by a host |
| `ref:3e3c32e58e` | String extraction | Outer-layer strings include C:\%s\%s, WINDOWS, mssecsvc.exe and resource import API names |
| `telemetry:bfe9197d` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 96; filtered tool/system noise 22 |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
