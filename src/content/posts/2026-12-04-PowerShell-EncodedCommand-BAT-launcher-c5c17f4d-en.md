---
title: "Malware Sample Analysis: PowerShell EncodedCommand BAT launcher (other · bat · c5c17f4d)"
listTitle: "PowerShell EncodedCommand BAT launcher · c5c17f4d"
published: 2026-12-04
draft: false
description: "Malicious (confidence low): PowerShell EncodedCommand BAT launcher · dropper/loader · difficulty easy · dynamic sandbox + static decompilation"
tags: ["PowerShell EncodedCommand BAT launcher", "dropper", "loader", "Script"]
family: "PowerShell EncodedCommand BAT launcher"
behaviors: ["dropper", "loader"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Script host dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-PowerShell-EncodedCommand-BAT-launcher-c5c17f4d"
---

> [!WARNING]
> **Verdict: Malicious** · Family **PowerShell EncodedCommand BAT launcher** (doubtful) · Confidence **low**
> 
> Aliases: BatLoader-like launcher, payload.exe dropper stub
> 
> This is a batch launcher of only 806 bytes: it first spawns PowerShell with -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand; the decoded script locates payload.exe in the same directory, silently installs it with msiexec /i /qn /norestart if it is an .msi, otherwise runs it directly with Start-Process, and then deletes itself. In the dynamic sandbox, cmd.exe /c was actually observed executing the .bat, immediately spawning a hidden PowerShell child process whose command line fully matches, consistent with the typical delivery/loading stage. Because the sample was not accompanied by payload.exe/payload.msi, the final payload and family cannot be confirmed.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **PowerShell EncodedCommand BAT launcher** · aliases BatLoader-like launcher, payload.exe dropper stub · _doubtful_ |
| Confidence | **low** |
| Behavior class | dropper · loader |
| Difficulty | easy |
| First seen | 2026-12-02 07:30:09 |
| Analysis method | Script host dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c5c17f4d3de4cb59bd96257a93e56ad3c91341f6b7d7081c27ff43a17d1f4bc0/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Spawn hidden PowerShell</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001; T1564.003; T1027.010</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Decode embedded launch script</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Silently install MSI payload</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Execute same-directory payload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Delete the batch file itself</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1070.004</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c5c17f4d3de4cb59bd96257a93e56ad3c91341f6b7d7081c27ff43a17d1f4bc0` |
| MD5 | _not recorded_ |
| Size | 806 bytes |
| Type | other · `bat` |
| TLSH | `T1DA012635EA27F8C492AF36F08499369731AB17A36BB0A664C4D048631952358DF692CC` |

## Behavior Analysis

There are **6** behaviors in total, each backed by evidence; **4** are available statically and **2** were obtained through dynamic analysis.

### 1. Spawn hidden PowerShell

`T1059.001; T1564.003; T1027.010` · Confidence **high** · Dynamic

The batch starts powershell.exe with a hidden window and execution-policy bypass and passes a Base64-encoded command, avoiding a console popup and script blocking.

> **Evidence**: Dynamic process-creation event 20:09:47.485: powershell.exe pid 1592, command line contains -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand JABsA…; static scanning hit the same command line at off 21.
> 
> **Source**: `ev-000001` · `ev-000003`

### 2. Decode embedded launch script

`T1027.010` · Confidence **high** · Static

Base64→UTF-16LE decoding of the EncodedCommand yields a script that uses Join-Path $PSScriptRoot 'payload.exe' to locate the same-directory payload and branches by file extension.

> **Evidence**: scan.strings hit the complete encoded string (off 21); the decoded result is $localFile = Join-Path $PSScriptRoot 'payload.exe' and an if ($localFile.EndsWith('.msi')) branch.
> 
> **Source**: `ev-000001` · `ev-000002`

### 3. Silently install MSI payload

`T1218.007` · Confidence **high** · Static

When the payload path ends in .msi, it invokes msiexec.exe to install silently with the /i, /qn, and /norestart arguments and waits for completion with -Wait.

> **Evidence**: Decoded script: Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i', $localFile, '/qn', '/norestart' -Wait.
> 
> **Source**: `ev-000002`

### 4. Execute same-directory payload

`T1204.002` · Confidence **medium** · Static

When the payload is an executable, it runs payload.exe in the same directory directly with Start-Process -FilePath $localFile -Wait; this analysis did not observe that process because the sample directory did not provide the file.

> **Evidence**: Decoded script: Start-Process -FilePath $localFile -Wait; no payload.exe child process appeared within the dynamic window.
> 
> **Source**: `ev-000002` · `ev-000003`

### 5. Delete the batch file itself

`T1070.004` · Confidence **high** · Static

At the end, the script runs del /f /q "%~f0" and performs a second deletion with (goto) 2>nul & del "%~f0", erasing traces of the batch file.

> **Evidence**: scan.strings at off 745 is del /f /q "%~f0" >nul 2>&1, and at off 773 is (goto) 2>nul & del "%~f0".
> 
> **Source**: `ev-000001`

### 6. Interpret batch via cmd

`T1059.003` · Confidence **high** · Dynamic

The host interprets and executes the .bat with cmd.exe /c, after which the script spawns a hidden PowerShell child process, forming a two-level interpreter chain.

> **Evidence**: Dynamic process-creation event 20:09:45.640: cmd.exe pid 2928, command line "C:\Windows\System32\cmd.exe" /c C:\dyn\samples\<sha>.bat.
> 
> **Source**: `ev-000003` · `ev-000001`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependency, for investigation reference only.

**Dropped paths**

- `%PSScriptRoot%\payload.exe` (high confidence)
- `%PSScriptRoot%\payload.msi` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `launcher_payload_path` | `%PSScriptRoot%\payload.exe` | Yes | Static |
| `msi_install_command` | `msiexec.exe /i <payload>.msi /qn /norestart` | No | Static |
| `power_shell_flags` | `-WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand` | Yes | Static |
| `c2_hosts` | `none (no hardcoded address found; no sample-attributable sessions in network monitoring)` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: Investigate the creation/writing of `%PSScriptRoot%\payload.exe` and `%PSScriptRoot%\payload.msi` and their parent process chains, to determine whether they are sample drop or persistence locations.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not claim that payload.exe/payload.msi was executed or extracted: the sample directory did not include the payload, and no corresponding process appeared within the analysis window.
- Do not claim that a C2 or network egress exists: the sample contains no URL/IP; the domains in the network monitoring logs are all system update and certificate validation traffic, with no session attributable to the sample.
- Do not attribute it to a specific malware family: it has only generic launcher logic and lacks payload and configuration fingerprints.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Script host dynamic analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. There is no payload.exe/payload.msi in the sample directory; the second-stage payload, configuration, and family fingerprints are missing, so it cannot be attributed to a specific family.
2. No payload.exe or msiexec.exe child process was observed within the dynamic window, and no file-deletion event for the batch self-deletion was captured; the self-deletion conclusion comes only from the script bytes.
3. Network monitoring recorded no session attributable to the sample, so C2 or egress IOCs could not be extracted.
4. The sample is a plain-text batch file with no PE/ELF structure, so structural analysis such as entropy, import table, or decompilation cannot be performed.

## Evidence Index

<details>
<summary>Expand 5 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 6 ASCII strings, including the complete powershell -EncodedCommand command line and the two self-deletion commands. |
| `ev-000002` | evidence.record | Decoded the EncodedCommand, yielding the launch and silent-install logic for payload.exe/payload.msi. |
| `ev-000003` | evidence.record | Parsed the cmd.exe→hidden PowerShell execution chain from the dynamic sandbox artifacts, with no payload child process and no attributable network session. |
| `call:call_eda24ec7a1274af9b5aaab18` | Dynamic analysis platform | Real detonation: cmd.exe executed the batch and spawned PowerShell; no payload/network events within the observation window. |
| `telemetry:c5c17f4d` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 108; filtered tool/system noise 22 |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
