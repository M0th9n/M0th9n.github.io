---
title: "Malware Sample Analysis: Dragon Core Assistant (PE · exe · 668f0024)"
listTitle: "Dragon Core Assistant · 668f0024"
published: 2026-12-08
draft: false
description: "Gray/PUA (medium confidence): Dragon Core Assistant · loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Dragon Core Assistant", "loader", "PE"]
family: "Dragon Core Assistant"
behaviors: ["loader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-Dragon-Core-Assistant-668f0024"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **Dragon Core Assistant** (suspected) · Confidence **medium**
> 
> Aliases: DragonCoreAssistant, Dragon_Core_Assistant
> 
> This sample is the Nuitka onefile-packaged Windows desktop program Dragon Core Assistant. The dynamic sandbox confirmed that it self-extracts to a temporary directory, launches a child process, and about 6 seconds after first run writes an HKCU Run autorun entry (value name DragonCoreAssistant, with --startup appended). The program itself contains no credential theft, download, injection, or C2 code, but it can autostart at boot, stay resident as a single instance, hide in the tray, shut down external processes on a schedule, and invoke shutdown.exe to force a system restart, and it is specifically used to launch and supervise an external Dragon Core executable, making it a potentially unwanted launcher/guardian.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Dragon Core Assistant** · aliases DragonCoreAssistant, Dragon_Core_Assistant · _suspected_ |
| Confidence | **Medium** |
| Behavior class | loader |
| Difficulty | medium |
| First seen | 2026-12-07 02:00:46 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Unpack and release runtime</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Write startup autorun</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Single-instance mutex resident</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Validate external payload path</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Launch external program</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f` |
| MD5 | _Not recorded_ |
| Size | 14,070,272 bytes (13.4 MB) |
| Type | PE · `exe` |
| IMPHASH | `b7dc6fbd2a902b70212ddd0fc7f1496c` |
| TLSH | `T144E63306A6D50CCAEFF3E9785D140C83AE79786B6720D9EF1282D62D2E13DD85E31352` |
| Compile time | 2026-12-03 20:44:17 UTC |
| Digital signature | No signature table |
| Highest section entropy | 8.00 (`.rdata`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence; **9** are statically available and **2** were obtained through dynamic analysis.

### 1. Unpack and release runtime

`T1027` · Confidence **high** · Dynamic

The outer onefile program extracts the 48 MB runtime and main program to %TEMP%\onefile_<pid>_<rand>\ (onefile_5464_710314_jQNTF95mcCI in the dynamic run), then creates a same-image child process to continue running (pid 8044 in the dynamic run).

> **Evidence**: Dynamic timeline: pid 5464 created assistant.dll, python314.dll, tcl86t.dll, tk86t.dll, PIL/psutil and other files at 19:05:53, and created pid 8044 at 19:06:13; static unpacking confirmed the zstd frame at .rdata offset 0x35936, decompressing 48,215,523 bytes.
> 
> **Source**: `ref:c84d652066` · `ev-000170`

### 2. Write startup autorun

`T1547.001` · Confidence **high** · Dynamic

The program writes its own path to HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant with value '<sample path> --startup', achieving logon autostart.

> **Evidence**: Dynamic telemetry: pid 8044 wrote HKU\...\CurrentVersion\Run\DragonCoreAssistant at 19:06:19, Details='C:\dyn\samples\...exe --startup'; the value is visible in the collected run_keys state.
> 
> **Source**: `ref:c84d652066`

### 3. Single-instance mutex resident

`T1106` · Confidence **high** · Static

A named mutex Local\DragonCoreAssistant.SingleInstance ensures only one instance runs per user session, allowing it to stay resident without duplicate popups.

> **Evidence**: stage1_main.exe strings: CreateMutexW, 'Local\DragonCoreAssistant.SingleInstance'; helper class/static properties and main function metadata.
> 
> **Source**: `ev-000171`

### 4. Validate external payload path

`T1204.002` · Confidence **high** · Static

The settings UI selects a Dragon Core .exe/.py/.pyw through a file dialog; before launch it validates that the path exists and parses the launch command, rejecting invalid targets.

> **Evidence**: Strings 'Select a valid Dragon Core EXE or main.py.', 'Dragon Core executable', '*.exe *.py *.pyw', 'launch_command', 'Select Dragon Core executable.'.
> 
> **Source**: `ev-000171`

### 5. Launch external program

`T1106` · Confidence **high** · Static

Uses subprocess.Popen to launch the user-specified Dragon Core process, injects the DRAGON_ASSISTANT_PORT/TOKEN environment variables, and waits for the IPC handshake; if an instance is already running, duplicate launch is refused.

> **Evidence**: Strings 'Starting Dragon Core…', 'Dragon Core already open. Close it first.', 'Launched PID ', 'Popen', 'Starting Dragon Core'; dynamically loads psutil/_psutil_windows.pyd and _socket.pyd.
> 
> **Source**: `ev-000171` · `ref:f6583afdf5`

### 6. Local IPC authentication handshake

`T1071` · Confidence **high** · Static

Listens on 127.0.0[.]1 on a random port, authenticates with a random token and HMAC comparison, and requires a successful IPC v3 handshake before entering subsequent scheduling.

> **Evidence**: Strings '127.0.0[.]1', 'DRAGON_ASSISTANT_PORT', 'DRAGON_ASSISTANT_TOKEN', 'compare_digest', 'IPC v3 authenticated.', 'Dragon Core IPC authentication failed'.
> 
> **Source**: `ev-000171` · `ref:f6583afdf5`

### 7. Request Worker startup

`T1106` · Confidence **high** · Static

Sends a START_WORKERS command over IPC and requires the peer to confirm the number of internal Workers started; only after confirmation does it start the timer.

> **Evidence**: Strings 'START_WORKERS', 'IPC: requesting internal Worker startup.', 'Worker startup not confirmed', 'Worker start(s) accepted', 'Internal Workers'.
> 
> **Source**: `ev-000171`

### 8. Scheduled payload shutdown

`T1106` · Confidence **high** · Static

After the configured number of minutes, requests SHUTDOWN over IPC when the timer expires; if unconfirmed, it sends close messages to the target process windows with EnumWindows/GetWindowThreadProcessId/PostMessageW.

> **Evidence**: Strings 'SHUTDOWN', 'stop_minutes', 'Closing Dragon Core safely…', 'EnumWindows', 'PostMessageW', 'Graceful close not confirmed'.
> 
> **Source**: `ev-000171`

### 9. Force system restart

`T1529` · Confidence **high** · Static

When the timer condition is met and the safe close is confirmed, it invokes shutdown.exe to initiate a Windows restart, used to periodically reset the session.

> **Evidence**: Strings 'shutdown.exe', 'Windows restart requested.', 'Restart failed:', and the call chain of function do_restart; the 'Restart Windows' UI text.
> 
> **Source**: `ev-000171`

### 10. Tray-hidden residency

`T1564` · Confidence **medium** · Static

When the window is closed it minimizes to the system tray and stays resident, canceling the timer and autostart only when the user explicitly exits.

> **Evidence**: Strings 'Minimize to Tray', 'Cancel Startup', 'Exit Assistant', 'deiconify', 'WM_DELETE_WINDOW', 'Quit'.
> 
> **Source**: `ev-000171`

### 11. Enumerate processes for dedup

`T1057` · Confidence **high** · Static

Before launch it walks processes with psutil, matching running Dragon Core by executable name/command line to avoid multiple instances; during shutdown it also polls whether the target process has exited.

> **Evidence**: Strings 'process_iter', 'cmdline', 'same_path', 'existing', 'Dragon Core exited'; dynamically loads psutil\_psutil_windows.pyd.
> 
> **Source**: `ev-000171` · `ref:f6583afdf5`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason see "Analysis Method and Limitations" at the end).
:::

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Mutexes**

- `Local\DragonCoreAssistant.SingleInstance` (high confidence)

**Dropped paths**

- `%TEMP%\onefile_{PID}_*\` (high confidence)
- `%LOCALAPPDATA%\Dragon Core Assistant\settings.json` (high confidence)
- `%LOCALAPPDATA%\Dragon Core Assistant\assistant.log` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `mutex` | `Local\DragonCoreAssistant.SingleInstance` | Yes | Static |
| `install_path` | `%LOCALAPPDATA%\Dragon Core Assistant` | Yes | Static |
| `settings_file` | `%LOCALAPPDATA%\Dragon Core Assistant\settings.json` | Yes | Static |
| `log_file` | `%LOCALAPPDATA%\Dragon Core Assistant\assistant.log` | No | Static |
| `startup_registry` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant = <sample_path> --startup` | Yes | Dynamic |
| `external_target` | `Dragon Core executable/path chosen via settings (*.exe, *.py, *.pyw)` | No | Static |
| `ipc_endpoint` | `127.0.0[.]1:<ports>; token via DRAGON_ASSISTANT_TOKEN, port via DRAGON_ASSISTANT_PORT` | Yes | Static |
| `support_url` | `hxxps://dragon-core-website[.]pages[.]dev` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: Investigate the creation/writes of `%TEMP%\onefile_{PID}_*\`, `%LOCALAPPDATA%\Dragon Core Assistant\settings.json`, `%LOCALAPPDATA%\Dragon Core Assistant\assistant.log` and the parent process chain, confirming whether they are the sample's drop or persistence locations.
- **Persistence check**: Check the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant`, and compare it against the host service/scheduled task baseline.
- **Detection clue**: Use the mutex `Local\DragonCoreAssistant.SingleInstance` as a process/memory scan signature.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Cannot call it an information stealer: full strings, import surface, and dynamic telemetry show no browser credentials, cookies, wallets, keylogging, or data packaging/exfiltration behavior.
- Cannot claim it has C2 or downloader behavior: dynamic network monitoring and fake-net logs show no DNS/TCP/HTTP requests from the sample process, and the program contains no URL download or upload logic.
- Cannot claim it encrypts/ransoms files: no file traversal, encrypted write-back, extension rewriting, or ransom notes were observed.
- Cannot treat the onefile extraction of runtime files to %TEMP% as malicious dropper behavior; this is the packer's normal startup flow.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `8143fc6af87df495e854f3053f3fa50522ce1d3080cd215370a72d3cc23dbf32`) |

**Limitations and To Be Verified**

1. The external Dragon Core executable was not distributed with the sample, so its real functionality cannot be analyzed; the conclusions here cover only the launcher/guardian itself.
2. This automated detonation did not perform GUI interaction (no target path selected, no Start click), so Dragon Core launch, Worker handshake, scheduled shutdown, and Windows restart are confirmed only by static code and were not triggered at runtime.
3. The program is a Nuitka-compiled product with inlined/renamed functions and limited decompilation readability; key semantics rest mainly on the string table, import surface, and module metadata after unpacking.
4. In dynamic telemetry, the system itself also generates scheduled task and registry events; these were removed by PID and time window, and only the Run key write of the sample child process pid 8044 was used.
5. No external intelligence comparison was obtained (no vendor naming/multi-engine results); the family is the product's own name, so uncertainty remains.

## Evidence Index

<details>
<summary>Expand 11 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256=668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f, md5=4c304c7ecab854d96a7580bf115c804d |
| `ev-000002` | scan.imphash | imphash=b7dc6fbd2a902b70212ddd0fc7f1496c |
| `ref:fe4f8a3582` | PE structure parsing | AMD64 GUI PE, 7 sections, entry rva 60704, .rdata 13.7MB/entropy 7.996, version info Dragon_Core_Assistant.exe |
| `ref:f6583afdf5` | Import table parsing | stage1_main.exe imports python314.dll (254), KERNEL32, VCRUNTIME140, etc.; runtime dynamically loads _socket/psutil |
| `ref:ec3209fc17` | String extraction | stage1_main.exe string surface: Dragon Core Assistant, Run key, IPC, shutdown.exe, settings.json, etc. |
| `ev-000170` | evidence.record | Self-written script unpacks zstd@0x35936 to 48,215,523 bytes, stage1_main.exe 13,345,280 bytes |
| `ev-000171` | evidence.record | Self-written script locates launcher logic strings: Run key, mutex, settings.json, IPC, shutdown.exe |
| `ref:c84d652066` | Dynamic analysis platform | Dynamic detonation: pid 5464 unpacks to onefile_5464_*, pid 8044 created, 19:06:19 writes Run\DragonCoreAssistant, no network events |
| `telemetry:668f0024` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 133; ETW short-lived process events 2; filtered tool/system noise 25 |
| `etw:668f0024:5464` | Process event monitoring | Short-lived process event: 668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f.exe (pid 5464; MD5=4C304C7ECAB854D96A7580BF115C804D,SHA256=668F0024636AE707F29ECFD3E7A20C1E0DDD03A90A52C0D16DCB6F73CFA4840F,IMPHASH=B7DC6FBD2A902B70212DDD0FC7F1496C) |
| `etw:668f0024:8044` | Process event monitoring | Short-lived process event: 668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f.exe (pid 8044; MD5=4C304C7ECAB854D96A7580BF115C804D,SHA256=668F0024636AE707F29ECFD3E7A20C1E0DDD03A90A52C0D16DCB6F73CFA4840F,IMPHASH=B7DC6FBD2A902B70212DDD0FC7F1496C) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
