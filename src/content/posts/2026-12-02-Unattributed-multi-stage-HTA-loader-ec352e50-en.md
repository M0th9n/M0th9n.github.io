---
title: "Malware Sample Analysis: Unattributed multi-stage HTA loader (other · hta · ec352e50)"
listTitle: "Unattributed multi-stage HTA loader · ec352e50"
published: 2026-12-02
draft: false
description: "Malicious (confidence low): Unattributed multi-stage HTA loader · loader/dropper/downloader · difficulty medium · pure static analysis"
tags: ["loader", "dropper", "downloader", "HTA", "Script"]
behaviors: ["loader", "dropper", "downloader"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Unattributed-multi-stage-HTA-loader-ec352e50"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed multi-stage HTA loader** (uncertain) · Confidence **Low**
>
> The sample is a multi-stage HTA dropper/loader chain: after three layers of decoding, the script inside the HTA relaunches itself via PowerShell with a hidden window and executes embedded C# through WScript.Shell and .NET reflection; the C# hollows and injects the embedded 32-bit PE into nslookup.exe and cleans up the parent process and the hidden window. All of the above is directly corroborated by code the sample itself decrypts and by decompilation results, not speculation.

## Overview

| Item | Content |
|:--|:--|
| Family | **Unattributed multi-stage HTA loader** · _uncertain_ |
| Confidence | **Low** |
| Behaviors | loader · dropper · downloader |
| Difficulty | medium |
| First seen | 2026-12-02 10:37:54 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ec352e50f914d664f92d4f5029f757bd467bfc6a7f5b87f60c75aeb487e00e2b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Run script in hidden window</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">PowerShell relaunches itself</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">HTTP self-copy download</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Decrypt stage2 by marker</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Hollow nslookup injection</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `ec352e50f914d664f92d4f5029f757bd467bfc6a7f5b87f60c75aeb487e00e2b` |
| MD5 | _Not recorded_ |
| Size | 474,355 bytes (463.2 KB) |
| Type | other · `hta` |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence, and all are available statically.

### 1. Run script in hidden window

`T1564.003` · Confidence **High** · Static

The HTA sets html/body to display:none, moves the window off-screen and scales it to 0, and hides the window using WScript.Shell and Add-Type calls to FindWindowW/GetWindowLong/SetWindowLong/ShowWindow; the stub side also removes the taskbar tab via ITaskbarList.

> **Evidence**: analysis/decoded_0.js: window.moveTo(-32000,-32000), ShowWindow(h,0); CreateWindowExW + PayloadView window class near stub 0x40d330/0x404dd0
>
> **Source**: `ev-000014` · `ref:43184b1529`

### 2. PowerShell relaunches itself

`T1059.001` · Confidence **High** · Static

The main script uses WScript.Shell.Run to launch %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -Command "[scriptblock]::Create($env:yjtvVO).Invoke", placing the stage2 logic in an environment variable and executing it in a child PowerShell, and hides the console window in the new process.

> **Evidence**: analysis/decoded_0.js / decoded_1.js: WScript.Shell.Run(powershell.exe ... -Command [scriptblock]::Create($env:yjtvVO))
>
> **Source**: `ev-000014`

### 3. HTTP self-copy download

`T1105` · Confidence **High** · Static

When document.location.href starts with hxxp:// or hxxps://, the script fetches its own content with MSXML2.ServerXMLHTTP.6.0, verifies that the response contains "exit /b", then uses PowerShell WebClient.DownloadFile to write itself to %TEMP%\fOVJtaIxry.hta and continues executing from that path.

> **Evidence**: analysis/decoded_1.js: zPdggU.open("GET",XaGetozp); WebClient.DownloadFile(...fOVJtaIxry.hta)
>
> **Source**: `ev-000014`

### 4. Decrypt stage2 by marker

`T1140` · Confidence **High** · Static

PowerShell locates "exit /b" in its own file, reads the following 0x9d as the single-byte XOR key and the 4-byte length 15837, decrypts the C# source and compiles and executes it in memory with Add-Type; the C# then restores the embedded 32-bit PE with an 8-byte marker + 16-byte repeating mask + raw DEFLATE.

> **Evidence**: stage2 C# ljiIOUnnjpBu.gpfvilRXwRRR: marker {12,165,57,251,8,186,227,132}, mask cyclic XOR, DeflateStream; ciphertext starts at offset 22878, key 0x9d
>
> **Source**: `ev-000016` · `ev-000017`

### 5. Hollow nslookup injection

`T1055.012` · Confidence **High** · Static

The C# launches the SysWOW64/Sys32 nslookup.exe suspended via CreateProcessW, allocates image space with VirtualAllocEx, writes the embedded PE with WriteProcessMemory, patches base relocations, spoofs the entry point in GetThreadContext/SetThreadContext, then calls ResumeThread and closes the original process handle, constituting a process-hollowing injection.

> **Evidence**: stage2 C# mawpaup: CreateProcessW(0x0800000C) -> VirtualAllocEx(0x3000,0x40) -> WriteProcessMemory -> SetThreadContext -> ResumeThread; stub imports the full use32 API set
>
> **Source**: `ev-000016` · `ref:50067a67cc` · `ref:69f8f0c058`

### 6. Clean up parent process chain

`T1562` · Confidence **High** · Static

The C# uses NtQueryInformationProcess to read parent PIDs level by level, and if the process name is cmd, powershell or conhost it terminates it with Process.Kill to sever the process chain from the HTA to the loader; it also enumerates child processes with a Toolhelp snapshot and hides their windows.

> **Evidence**: stage2 C# EndAncestors/ParentPid: NtQueryInformationProcess(class 0) loops 4 levels, name==cmd/powershell/conhost -> proc.Kill
>
> **Source**: `ev-000016`

### 7. Host .NET payload in memory

`T1027.009` · Confidence **Medium** · Static

The embedded PE stub is built with Rust (it contains rustc path strings and StreamCipherError), imports mscoree!CLRCreateInstance, user32/gdi32 and the PayloadView window class, and exports a single ordinal function as the load entry point (xxxxxxx_stub.exe), indicating it is used to create a window in memory and host/execute the .NET payload.

> **Evidence**: stub strings "PayloadView", "/rustc/...", "StreamCipherError", "xxxxxxx_stub.exe"; imports mscoree.dll!CLRCreateInstance and gdi32!StretchDIBits
>
> **Source**: `ref:fc821eee44` · `ref:5f1784f2a3` · `ref:43184b1529`

### 8. Clear console and taskbar

`T1564.003` · Confidence **High** · Static

Before starting injection, the loader calls GetConsoleWindow, sets the extended window style to invisible and hides it with ShowWindow(SW_HIDE) and SetWindowPos, then removes it from the taskbar via ITaskbarList::DeleteTab to reduce user visibility.

> **Evidence**: stage2 C# mwrfivx/DropTab/OnHideWindow: GetWindowLong(-20)|128 & ~262144, ShowWindow(h,0), ITaskbarList.DeleteTab
>
> **Source**: `ev-000016`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `%TEMP%\fOVJtaIxry.hta` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `download_source` | `document.location.href (downloads a copy from its own URL only when opened over http/https)` | yes | static |
| `stage2_temp_path` | `%TEMP%\fOVJtaIxry.hta` | yes | static |
| `injection_target` | `%SystemRoot%\SysWOW64\nslookup.exe (falls back to %SystemRoot%\System32\nslookup.exe if absent)` | yes | static |
| `env_vars` | `DfqfOQrn,PHzpCtxt,kzEkpqOp,FzuWrC,yjtvVO,tqBVer,gwJqdBdeNBVaTaKT` | yes | static |
| `encryption_algo` | `single-byte XOR 0x9d (stage2 C#) + 8-byte marker/16-byte repeating XOR mask + raw DEFLATE (embedded PE)` | yes | static |
| `embedded_pe_sha256` | `bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e` | yes | static |
| `window_class` | `PayloadView` | no | static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes of `%TEMP%\fOVJtaIxry.hta` and the parent process chain to determine whether it is the sample's drop or persistence location.

> The above is a draft of handling recommendations based on this report's evidence; verify in the target environment before deploying blocking/alerting rules.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- Do not assert the sample has established persistence: no registry Run keys, services, scheduled tasks, or startup directory writes were found.
- Do not assert that hardcoded C2/beacon addresses exist: no URL, domain, or IP appears in the full string set and decrypted artifacts, and no dynamic execution was performed.
- Do not classify the final payload as ransomware or a stealer based solely on the mscoree/CLR and GDI imports: the final .NET payload's functionality has not been recovered.
- Do not claim process hollowing or network behavior was actually observed: process hollowing comes from capability evidence in static decompilation, not runtime events.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | Yes (stage2 `bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e`) |

**Limitations and pending verification**

1. This was a pure static analysis; no runtime process, memory, registry, or network behavior was obtained; reproduced=false.
2. No hardcoded C2/download URL was found; the sample downloads a copy of itself from document.location.href only when opened over http(s), so the actual distribution address must be confirmed with source intelligence or dynamic capture.
3. The final .NET payload of the embedded Rust stub presents no readable metadata/method-name strings in the static data (likely decrypted at runtime or hosted by the CLR); its specific functionality could not be fully recovered and requires dynamic memory forensics to confirm.
4. No persistence or single-instance markers such as mutexes, registry, services, or scheduled tasks were found, so its persistence capability cannot be inferred.
5. The C# process-hollowing logic includes base relocations and context rewriting, but it was not run; the actual target process, injection results, and subsequent payload behavior were not observed.

## Evidence Index

<details>
<summary>Expand 12 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000015` | evidence.record | HTA file check: 474355-byte text, SHA-256 matches the stated sample, contains HTA:APPLICATION and two fromCharCode-encoded script blocks |
| `ev-000014` | evidence.record | Decoded the HTA's two decimal character-code script blocks, yielding the launcher and main payload JScript (analysis/decoded_0.js, decoded_1.js) |
| `ev-000016` | evidence.record | Extracted and decrypted the 15837-byte C# stage2 by the exit /b marker and XOR 0x9d (includes process hollowing and anti-analysis logic) |
| `ev-000017` | evidence.record | Extracted the embedded 32-bit PE stub by 8-byte marker + 16-byte mask + raw DEFLATE, SHA-256=bc89…785e |
| `ref:0e2acd47ab` | PE structure parsing | The embedded stub is an I386 32-bit PE with 5 sections, entry RVA 0x1F2A8, 1 exported symbol, and a .fptable section |
| `ref:50067a67cc` | Import table parsing | stub imports kernel32/ntdll/user32/gdi32/ole32/oleaut32/mscoree; includes CreateProcessW, VirtualAllocEx, WriteProcessMemory, SetThreadContext, CLRCreateInstance |
| `ref:c6ff26aee5` | Hashing and fingerprinting | stub MD5=11b9e09889418b11e27e0f8b24aaeaef, SHA-256=bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e, imphash=518393cbaf8ff5cb9480a8826361712c |
| `ref:96d7896844` | Sample triage | stub section entropies are normal (.text 6.657), no packing signals, 8 imported DLLs/120 symbols |
| `ref:fc821eee44` | pe.exports | Single export (ordinal 1, RVA 0xD130), DLL name xxxxxxx_stub.exe, consistent with the C# taking the entry point via the export table |
| `ref:69f8f0c058` | decompile.function | Decompiled export entry 0x40D130: locates its own MZ/PE, parses the import table and jumps to the entry point, indicating it is used as a memory-mapped loading stub |
| `ref:5f1784f2a3` | decompile.symbols | Identified 741 functions; strings include rustc paths, StreamCipherError, PayloadView, xxxxxxx_stub.exe and other Rust/CLR loader traits |
| `ref:43184b1529` | disasm.function | Disassembly near 0x404DD0 shows 0x42F5BA("PayloadView") used as the window class to call CreateWindowExW and enter the message loop |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
