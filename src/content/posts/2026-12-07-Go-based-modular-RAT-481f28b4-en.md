---
title: "Malware Sample Analysis: Go-based modular RAT (PE · exe · 481f28b4)"
listTitle: "Go-based modular RAT · 481f28b4"
published: 2026-12-07
draft: false
description: "Malicious (low confidence): Go-based modular RAT · rat/backdoor · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Go-based modular RAT", "rat", "backdoor", "PE"]
family: "Go-based modular RAT"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-Go-based-modular-RAT-481f28b4"
---

> [!WARNING]
> **Verdict: malicious** · Family **Go-based modular RAT** (uncertain) · Confidence **low**
> 
> Aliases: GoRAT, Golang RAT
> 
> After the program runs in a real Windows dynamic environment, it maps inside its own process a 7.36 MB Go c-shared module that never touches disk (DLL name tcp_windows_386.dll), and decrypts in the heap a plaintext configuration pointing to 134.175.194[.]17:5432; on the network side, fully encrypted frames it sent with a length prefix were captured. The interfaces imported/resolved by the injected module cover screen capture, window enumeration, mouse/keyboard simulation, clipboard, and token/user enumeration, and it embeds a winpty interactive shell and the Alibaba Cloud OSS SDK, constituting typical remote control/backdoor capabilities; therefore it is judged malicious.

## Overview

| Item | Content |
|:--|:--|
| Family | **Go-based modular RAT** · Aliases GoRAT, Golang RAT · _uncertain_ |
| Confidence | **low** |
| Behavior classes | rat · backdoor |
| Difficulty | hard |
| First seen | 2026-12-06 12:01:12 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Memory-map Go module</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded config</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Send encrypted heartbeat frames</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095, T1571</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Built-in interactive shell</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Screen capture and window enumeration</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113, T1010</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca` |
| MD5 | _not recorded_ |
| Size | 4,649,984 bytes (4.4 MB) |
| Type | PE · `exe` |
| IMPHASH | `42e4699ccef35d7497261b7a3541dafb` |
| TLSH | `T14826E085FDAB14F1E503543144A762AF2330AD165F36CBC7D640BBAAACB39E50D33266` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 7.98 (`.data`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior analysis

A total of **8** behaviors, each backed by evidence; **2** are available statically and **6** were obtained through dynamic analysis.

### 1. Memory-map Go module

`T1620` · Confidence **high** · Dynamic

After startup, the program maps a 7.36 MB, 9-section 32-bit Go c-shared module (DLL name tcp_windows_386.dll, export _cgo_dummy_export) into MEM_PRIVATE memory at 0x68c80000 in its own process; the module never touches disk.

> **Evidence**: memory forensics scanning shows an implanted PE (implanted_pe=1), module=68c80000/size=704000/MEM_PRIVATE; the export name of the dump file 68c80000.dll is tcp_windows_386.dll, sha256=44b3bfbfc408163b3c299bea068c1cac177924b199a155ece53f467a557690dd
> 
> **Source**: `ref:57c426ced2` · `ref:15f32246a8` · `ref:ec246191a5` · `ev-000026`

### 2. Decrypt embedded config

`T1140` · Confidence **high** · Dynamic

At runtime, the plaintext configuration JSON is decrypted in the heap: server=134.175.194[.]17:5432, type=tcp, vkey/salt=qwe123qwe, l/e=false, d=30, h=10, with field labels such as system/nice, indicating the configuration is self-decrypted by the program before use.

> **Evidence**: complete JSON appears at offset 0x216cef2 in the t3 memory dump of process 6300; offset 0x205cb22 holds the field-name and default-value table for server/type/vkey/proxy/salt/l/e/d/h
> 
> **Source**: `ev-000026` · `ref:57c426ced2`

### 3. Send encrypted heartbeat frames

`T1095, T1571` · Confidence **high** · Dynamic

The sample sends fully encrypted frames to 134.175.194[.]17:5432 with a 4-byte little-endian length prefix (0x25=37 bytes); within the analysis window, two sessions sent 2 frames each (around 00:21:25 and 00:24:31), and 13 5432/TCP connections were initiated within 4 minutes, with no server response received.

> **Evidence**: raw TCP monitoring recorded `25 00 00 00` followed by 37 bytes of random ciphertext, with Connection timeout; process 6300 repeatedly requested TCP 134.175.194[.]17:5432
> 
> **Source**: `ref:57c426ced2` · `ev-000026`

### 4. Built-in interactive shell

`T1059.003` · Confidence **medium** · Static

The module carries winpty and its winpty.dll/winpty_spawn/winpty_open and conhost-related strings, and references C:\Windows\system32\cmd.exe and command-line related interfaces, able to provide an interactive command execution channel to the operator.

> **Evidence**: memory/module strings winpty_spawn, winpty_open, winpty/386/winpty.dll, winpty.dll, cmd.exe, conhost; the module import table contains kernel32 thread/console-related interfaces
> 
> **Source**: `ev-000026` · `ref:33fa2ae2f6`

### 5. Screen capture and window enumeration

`T1113, T1010` · Confidence **high** · Dynamic

The module imports user32/gdi32 interfaces such as EnumDisplayMonitors, GetMonitorInfoW, EnumWindows, GetWindowTextA, GetForegroundWindow, GetDIBits, CreateDCW and SelectObject, providing screen capture and foreground window identification capabilities.

> **Evidence**: 68c80000.dll import table user32.EnumDisplayMonitors/GetForegroundWindow/GetWindowTextA and gdi32.SelectObject/DeleteDC; memory contains the screen/goScreen.h path of robotgo v0.110.2
> 
> **Source**: `ref:33fa2ae2f6` · `ref:15f32246a8` · `ev-000026`

### 6. Mouse and keyboard remote control

`T1106` · Confidence **high** · Dynamic

Resolves interfaces such as SendInput, SetForegroundWindow, SetWindowPos, ShowWindow, VkKeyScanA and MapVirtualKeyA through robotgo, implementing mouse/keyboard simulation and window manipulation, forming remote-desktop-style control.

> **Evidence**: module import table user32.SendInput/SetForegroundWindow/VkKeyScanA/MapVirtualKeyA/SetWindowPos/ShowWindow; memory contains github[.]com/go-vgo/robotgo@v0.110.2
> 
> **Source**: `ref:33fa2ae2f6` · `ev-000026`

### 7. Clipboard and token enumeration

`T1115, T1033, T1134` · Confidence **high** · Dynamic

At runtime there are traces of GetClipboardData/SetClipboardData, as well as OpenProcessToken, LookupPrivilegeValueW, AdjustTokenPrivileges, GetTokenInformation, ConvertSidToStringSidW, LookupAccountSidW, NetUserGetInfo and other calls, able to read the clipboard and enumerate local users/token privileges.

> **Evidence**: near offset 0x2060A8A in the t3 memory dump, the above API names appear together with host name, local user and SID information such as S-1-5-21-373936378-1152747426-2788201126-1000
> 
> **Source**: `ev-000026`

### 8. Alibaba Cloud OSS channel

`T1567.002` · Confidence **medium** · Static

The module contains symbols of the Alibaba Cloud OSS Go SDK such as X-Oss-Err, aliyun_v4, SelectObjectIntoFile, GetBucketPolicy and UploadFile/DownloadFile, providing the ability to upload/download files via Alibaba Cloud object storage; no actual OSS requests were observed in this run.

> **Evidence**: OSS SDK strings such as aliyun_v4, X-Oss-Err, SelectObjectIntoFile, PutLiveChannelStatus, UploadLimitSpeed and Endpoint are visible in memory and 68c80000.dll
> 
> **Source**: `ev-000026`


## IOCs (defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `134.175.194[.]17` | 5432 | c2 | Dynamic | Observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `%TEMP%\log_de.log` (high confidence)
- `%TEMP%\log_de-0.log` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `134.175.194[.]17:5432` | Yes | Static |
| `c2_port` | `5432` | Yes | Static |
| `transport` | `tcp` | Yes | Static |
| `vkey` | `qwe123qwe` | Yes | Static |
| `salt` | `qwe123qwe` | Yes | Static |
| `flags` | `l=false,e=false,d=30,h=10` | No | Static |
| `module` | `tcp_windows_386.dll` | Yes | Dynamic |
| `encryption_algo` | `unknown (salt/vkey present; ChaCha20/Poly1305 constants in binary; wire frames are fully encrypted)` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `134.175.194[.]17` (port 5432); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writing of `%TEMP%\log_de.log` and `%TEMP%\log_de-0.log` and the parent process chain, to confirm whether they are sample drop or persistence locations.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules need to be validated in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assert that a usable C2 session has been established or that data was successfully returned: the network side only captured length-prefixed ciphertext frames sent by the sample, with no server response captured.
- Do not assert that persistence exists: telemetry found no new Run keys, services or scheduled tasks.
- Do not assert it is a keylogger merely because of robotgo/window APIs: no keyboard hook or keystroke collection implementation was observed.
- Do not assert that Alibaba Cloud OSS was used to exfiltrate data: only SDK symbols are visible, with no actual object storage requests.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `44b3bfbfc408163b3c299bea068c1cac177924b199a155ece53f467a557690dd`) |

**Limitations and pending verification**

1. For the C2 only ciphertext frames sent by the client and connection timeouts were captured, with no server response obtained; therefore the C2 entry is marked static and pending_dynamic_verify is retained.
2. This run did not trigger specific commands such as the interactive shell, screen capture or input control; the related capabilities are judged from the import table/strings of the module already loaded in memory.
3. The family name could not be verified against public vendor naming; the family is named after behavior and marked uncertain.
4. The Alibaba Cloud OSS SDK appears only in module symbols; no actual OSS network or storage behavior was observed.
5. Telemetry found no registry Run key, service or scheduled task changes, so persistence cannot be concluded on that basis.

## Evidence index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca; imphash=42e4699ccef35d7497261b7a3541dafb |
| `ref:80027d7d2a` | PE structure parsing | 32-bit I386 GUI PE, 9 sections, .data entropy 7.984, 2 imported DLLs, 1 export _cgo_dummy_export |
| `ref:88996bbbc3` | Import table parsing | Only KERNEL32.dll(64) and msvcrt.dll(31), consistent with the Go runtime import surface |
| `ref:2fa2f3f8d7` | unpack.antidebug | Statically identified GetThreadContext, rdtsc, cpuid and other anti-debug/probing techniques |
| `ref:57c426ced2` | dynamic.sandbox | Real dynamic: pid 6300 was dumped by memory forensics, an on-disk-less implanted PE detected at 0x68c80000; network monitoring recorded 13 connections to 134.175.194[.]17:5432 and 37-byte length-prefixed ciphertext frames |
| `ref:15f32246a8` | PE structure parsing | Memory dump module 68c80000.dll: 32-bit DLL, 9 sections, SizeOfImage 0x704000, entry RVA 0x1380 |
| `ref:33fa2ae2f6` | Import table parsing | The injected module imports 8 DLLs including user32/gdi32/kernel32/msvcrt, with SendInput/EnumDisplayMonitors/GetForegroundWindow/GetDIBits etc. |
| `ref:ec246191a5` | pe.exports | The injected module DLL name is tcp_windows_386.dll, exporting _cgo_dummy_export |
| `ev-000026` | evidence.record | Process memory dump string/JSON extraction: plaintext configuration, robotgo/winpty/Aliyun OSS, clipboard/token APIs, %TEMP% log paths and TCP frame structure |
| `c2_evidence:481f28b4` | Connection evidence extraction | Dynamic network monitoring recorded 11 connection attempts to 134.175.194[.]17:5432; no complete session captured |
| `telemetry:481f28b4` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 120; ETW short-lived process events 1; 24 tool/system noise entries filtered |
| `etw:481f28b4:6300` | Process event monitoring | Short-lived process event: 481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca.exe (pid 6300; MD5=BC663A204DD0C0AEBBCE05399801CB06,SHA256=481F28B4DEA7BEBBEFB1C4B495651F6C261BC400390CF8A463EF2D9876E5ABCA,IMPHASH=42E4699CCEF35D7497261B7A3541DAFB) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
