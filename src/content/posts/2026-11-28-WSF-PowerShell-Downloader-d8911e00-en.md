---
title: "Malware Sample Analysis: WSF PowerShell Downloader (other · wsf · d8911e00)"
published: 2026-11-28
draft: false
description: "Malicious (medium confidence): WSF PowerShell Downloader · downloader/dropper · difficulty easy · dynamic sandbox + static decompilation"
tags: ["WSF","downloader","dropper","Script"]
behaviors: ["downloader","dropper"]
formats: ["WSF","Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic analysis of script host + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-WSF-PowerShell-Downloader-d8911e00"
---

> [!WARNING]
> **Verdict: Malicious** · Family **WSF PowerShell Downloader** (uncertain) · Confidence **Medium**
> 
> Aliases: JScript downloader, WSF dropper, PowerShell script downloader
> 
> The script is pure download-and-drop logic: it embeds an HTTPS address, uses MSXML2.XMLHTTP to synchronously fetch a PowerShell script, writes it to a randomly named file under C:\Temp, then uses WScript.Shell to launch powershell.exe with -nop -ep bypass -file. During dynamic analysis the host cscript.exe actually resolved the domain, issued a GET request, created C:\Temp\VROVLX9S.ps1, and spawned a PowerShell child process, forming a complete download → drop → execute chain, which is directly observable malicious delivery behavior.

## Overview

| Item | Value |
|:--|:--|
| Family | **WSF PowerShell Downloader** · aliases JScript downloader, WSF dropper, PowerShell script downloader · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | downloader · dropper |
| Difficulty | easy |
| First seen | 2026-11-26 11:57:55 |
| Analysis method | Dynamic analysis of script host + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d8911e00ee875acf893d83b7d54c5212fc04d0aeb36a58bbe0aa6e8132b176dd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Built-in download URL and drop directory</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.007</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Ensure drop directory exists</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">HTTPS download of PowerShell payload</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Random filename written to C:\Temp</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Launch PowerShell to execute payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `d8911e00ee875acf893d83b7d54c5212fc04d0aeb36a58bbe0aa6e8132b176dd` |
| MD5 | _Not recorded_ |
| Size | 3,721 bytes (3.6 KB) |
| Type | other · `wsf` |

## Behavior Analysis

**7** behaviors in total, each with attached evidence; **3** are statically obtainable and **4** were obtained through dynamic analysis.

### 1. Built-in download URL and drop directory

`T1059.007` · Confidence **High** · Static

The JScript hardcodes the download address and the C:\Temp\ directory, and creates three ActiveX objects at once — FileSystemObject, WScript.Shell, and MSXML2.XMLHTTP — as the execution context.

> **Evidence**: off=0x249 freshContext returns 'hxxps://mebel-leningradka[.]ru/images/pdgzysu/pfnteuz/hgyxsle/55kmk.ps1', 'C:\Temp\', 2; off=0x164/0x1A2/0x1DE three ActiveXObject
> 
> **Source**: `ev-000001`

### 2. Ensure the drop directory exists

`T1074.001` · Confidence **High** · Static

Calls FileSystemObject.FolderExists to check and CreateFolder to create C:\Temp when missing, preparing for subsequent file writes.

> **Evidence**: off=0x343 FolderExists; off=0x37B CreateFolder
> 
> **Source**: `ev-000001`

### 3. HTTPS download of PowerShell payload

`T1105` · Confidence **High** · Dynamic

Synchronously sends a GET request to the built-in address via MSXML2.XMLHTTP, retrying up to 3 times, and only takes responseText as the payload when status is 200.

> **Evidence**: off=0x513 http.open('GET', address, false); off=0x54E send; off=0x570 status===200; dynamic network log 03:29:15 GET /images/pdgzysu/pfnteuz/hgyxsle/55kmk.ps1 (Host: mebel-leningradka[.]ru)
> 
> **Source**: `ev-000001` · `ref:47f43d0ebf` · `ev-000002`

### 4. Random filename written to C:\Temp

`T1105` · Confidence **High** · Dynamic

Generates an 8-character uppercase random string with Math.random to form the .ps1 filename, overwrites it with the downloaded content via CreateTextFile, then closes the handle.

> **Evidence**: off=0x783 Math.random.substring(2,10) + '.ps1'; off=0x816 CreateTextFile; dynamic file event cscript.exe(2112) 03:29:15.381 created C:\Temp\VROVLX9S.ps1
> 
> **Source**: `ev-000001` · `ref:47f43d0ebf` · `ev-000002`

### 5. Launch PowerShell to execute the payload

`T1059.001` · Confidence **High** · Dynamic

Uses WScript.Shell.Run to start powershell.exe with a hidden window and synchronous wait to execute the dropped script, completing the handoff from downloader to execution stage.

> **Evidence**: off=0x89C shell.Run('powershell.exe -nop -ep bypass -file "' + filePath + '"', 0, true); dynamic process event 03:29:20.727 powershell.exe(2088) command line contains -nop -ep bypass -file "C:\Te..."
> 
> **Source**: `ev-000001` · `ref:47f43d0ebf` · `ev-000002`

### 6. Bypass the script execution policy

`T1562.001` · Confidence **High** · Dynamic

The launch parameters always include -nop (no profile) and -ep bypass (bypass execution policy), letting the dropped script run without policy approval.

> **Evidence**: off=0x8B8 command line literal '-nop -ep bypass -file'; the dynamic child process command line actually carries the same set of parameters
> 
> **Source**: `ev-000001` · `ref:47f43d0ebf` · `ev-000002`

### 7. Expose a reconfigurable delivery interface

`T1059.007` · Confidence **High** · Static

The script wraps run/config/reset into a ScriptAPI: config can rewrite address/directory/maxAttempts, and reset replays the whole download-drop-execute chain.

> **Evidence**: off=0x99B api.config(key,value) writes current[key]; off=0x9A5 reset calls freshContext; off=0x9E5 this.ScriptAPI = api
> 
> **Source**: `ev-000001`


## IOC (Defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**The real server side remains unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://mebel-leningradka[.]ru/images/pdgzysu/pfnteuz/hgyxsle/55kmk[.]ps1` | 443 | download | Dynamic | Observed |

### Host

**Drop paths**

- `C:\Temp\`
- `C:\Temp\<random 8-char uppercase string>.ps1`

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `mebel-leningradka[.]ru` | Yes | Dynamic |
| `download_url` | `hxxps://mebel-leningradka[.]ru/images/pdgzysu/pfnteuz/hgyxsle/55kmk[.]ps1` | Yes | Dynamic |
| `drop_dir` | `C:\Temp\` | Yes | Dynamic |
| `drop_filename_pattern` | `<random 8-char uppercase alphanumeric string>.ps1` | Yes | Static |
| `launch_command` | `powershell.exe -nop -ep bypass -file "<dropped .ps1>"` | Yes | Dynamic |
| `retry_count` | `2 (up to 3 attempts, only accepts HTTP 200)` | No | Static |
| `http_client` | `MSXML2.XMLHTTP (synchronous GET)` | Yes | Static |

## Avoid Misjudgment

:::important
The following conclusions are **prone to misjudgment**; please note them when citing this report.

- Do not assert persistence: no registry writes, service installation, or scheduled task creation were observed during the dynamic window, and the script code has no such logic.
- Do not assert a specific malware family or its second-stage functionality: the download response was generic placeholder content provided by network emulation; the real PowerShell payload was not obtained.
- Do not assert credential theft, ransomware, or lateral movement behavior: the current evidence only covers the download and the execution handoff.
- Do not treat the DNS resolution result 192.0.2[.]123 as a real server address: that address comes from sandbox network redirection.
:::

## Analysis Method and Limitations

| Item | Value |
|:--|:--|
| Analysis method | Dynamic analysis of script host + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. No real external network by default: the domain resolves to a sandbox address, and the download response is a generic synthetic page rather than a real PowerShell payload, so the second-stage content, subsequent C2, and final purpose cannot be confirmed.
2. No registry, service, scheduled task, credential access, or persistence behavior was observed; these directions had zero events during this dynamic window, and the static code has no corresponding implementation.
3. The downloaded body was executed by PowerShell immediately after landing on disk, but no restorable original script text was retained in the memory dumps, so a stage2 hash cannot be provided.
4. One DNS event's timestamp field in the telemetry was abnormal; it was aligned by process GUID with adjacent events and does not affect behavior attribution.

## Evidence Index

<details>
<summary>Expand 6 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 118 ASCII strings, locating key text such as the download address, C:\Temp, ActiveX objects, the random filename pattern, and the PowerShell launch command line. |
| `ref:47f43d0ebf` | Dynamic analysis platform | The sample detonated in the dynamic sandbox and completed collection: the host cscript.exe started, child processes and file/network events were recorded, and artifacts were packaged and archived. |
| `ev-000002` | evidence.record | Dynamic archive review: 03:29:12 resolved mebel-leningradka[.]ru, 03:29:15 HTTPS GET 55kmk.ps1, 03:29:15.381 created C:\Temp\VROVLX9S.ps1, 03:29:20.727 started powershell.exe -nop -ep bypass -file. |
| `ev-000003` | evidence.record | Post-download process memory search: the 55kmk payload text was not found; generic synthetic HTML was hit, indicating the network emulation returned placeholder content and stage2 was not obtained. |
| `c2_evidence:d8911e00` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to mebel-leningradka[.]ru:443; no complete session captured |
| `telemetry:d8911e00` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 113; filtered tool/system noise 22 |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
