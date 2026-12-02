---
title: "Malware Sample Analysis: PowerShell JSE Downloader (other · jse · 3c8706da)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: low): PowerShell JSE Downloader · downloader/dropper · difficulty easy · pure static analysis"
tags: ["JSE","downloader","dropper"]
behaviors: ["downloader","dropper"]
formats: ["JSE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-PowerShell-JSE-Downloader-3c8706da"
---

> [!WARNING]
> **Verdict: Malicious** · Family **PowerShell JSE Downloader** (unconfirmed) · Confidence **low**
> 
> Aliases: JSE Dropper, PowerShell Stager
> 
> The full source is readable (a plaintext .jse, not JScript.Encode-encrypted), and the complete chain is visible line by line: create directory → HTTPS download of a remote PowerShell script → land under C:\Temp with a random file name → hidden-window launch of powershell.exe -file with -nop -ep bypass. This is a typical script downloader/dropper: it contains no business functionality of its own, and its sole purpose is to fetch the remote script and execute it silently on the local machine. It was not detonated in the isolated environment, so runtime behavior (stage-two content, outbound results) is not part of the grading evidence.

## Overview

| Item | Content |
|:--|:--|
| Family | **PowerShell JSE Downloader** · aliases JSE Dropper, PowerShell Stager · _unconfirmed_ |
| Confidence | **low** |
| Behavior class | downloader · dropper |
| Difficulty | easy |
| First seen | 2026-11-24 15:45:45 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/3c8706da6172c8bb31a54e68e5a51d1a5d3556ffda5ce51db944b5472599f79b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Create C:\Temp drop directory</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Download remote PowerShell script</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Use web protocols for egress</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Write to disk with random name</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Execute script in hidden window</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `3c8706da6172c8bb31a54e68e5a51d1a5d3556ffda5ce51db944b5472599f79b` |
| MD5 | _not recorded_ |
| Size | 3,724 bytes (3.6 KB) |
| Type | other · `jse` |

## Behavior Analysis

**7** behaviors in total, each backed by evidence, and all are statically available.

### 1. Create the C:\Temp drop directory

`T1074.001` · Confidence **high** · Static

Uses the Scripting.FileSystemObject FolderExists/CreateFolder methods to check for and create C:\Temp as the drop directory for the follow-on script.

> **Evidence**: off 790 ctx.fs.FolderExists / off 846 ctx.fs.CreateFolder (scan.strings hits)
> 
> **Source**: `ev-000001`

### 2. Download a remote PowerShell script

`T1105` · Confidence **high** · Static

Uses MSXML2.XMLHTTP to issue a synchronous GET for hxxps://dbulyakov[.]ru/.../7KMK7.ps1; when the status code is 200 it takes responseText as the payload, retrying up to 3 times on failure.

> **Evidence**: off 1254 ctx.http.open('GET', ctx.address, false) / off 1347 status===200 / off 533 URL literal
> 
> **Source**: `ev-000001`

### 3. Use web protocols for egress

`T1071.001` · Confidence **high** · Static

Payload retrieval goes only over HTTP(S) (MSXML2.XMLHTTP, default User-Agent) and does not rely on a self-built TCP/UDP channel.

> **Evidence**: off 424 new ActiveXObject('MSXML2.XMLHTTP') / off 533 hxxps:// URL
> 
> **Source**: `ev-000001`

### 4. Write to disk with a random file name

`T1036` · Confidence **high** · Static

Uses Math.random.toString(36) to generate an 8-character uppercase alphanumeric suffix, assembles C:\Temp\<random>.ps1, then uses CreateTextFile to overwrite it with the downloaded content.

> **Evidence**: off 1879 Math.random.toString(36).substring(2,10).toUpperCase / off 1960 scriptPath / off 2034 CreateTextFile
> 
> **Source**: `ev-000001`

### 5. Execute the script in a hidden window

`T1059.001` · Confidence **high** · Static

Calls WScript.Shell.Run to launch powershell.exe with -nop -ep bypass -file "<drop path>", using window style 0 (hidden), and waits for the process to exit.

> **Evidence**: off 2198 'powershell.exe -nop -ep bypass -file "' + scriptPath / off 2276 window style 0 / off 2296 waitOnReturn=true
> 
> **Source**: `ev-000001`

### 6. Bypass execution-policy restrictions

`T1562.001` · Confidence **high** · Static

Through -nop (do not load the user profile) and -ep bypass (bypass the execution policy) it suppresses the warning banner and allows unsigned scripts to execute.

> **Evidence**: off 2198 command-line argument string '-nop -ep bypass'
> 
> **Source**: `ev-000001`

### 7. Expose a reconfigurable execution interface

`T1059.007` · Confidence **high** · Static

Mounts an api object built from the run/config/reset methods onto the global this.ScriptAPI, so the host or a follow-on script can rewrite address/directory/maxAttempts and run the same chain again.

> **Evidence**: off 3692 this.ScriptAPI = api; / off 3329 config(key,value)
> 
> **Source**: `ev-000001`


## IOCs (Defanged)

### Network

:::caution
**Pending dynamic verification**: The above addresses were obtained by static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://dbulyakov[.]ru/wp-includes/Text/1zquynx/atrxgsh/gufzwrv/7KMK7[.]ps1` | 443 | download | Static | ⏳ Not observed |
| dns | `dbulyakov[.]ru` | 443 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `C:\Temp\`
- `C:\Temp\<8-char random uppercase alphanumeric>.ps1`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `dbulyakov[.]ru` | Yes | Static |
| `download_url` | `hxxps://dbulyakov[.]ru/wp-includes/Text/1zquynx/atrxgsh/gufzwrv/7KMK7[.]ps1` | Yes | Static |
| `install_path` | `C:\Temp\<random>.ps1` | Yes | Static |
| `execution_command` | `powershell.exe -nop -ep bypass -file "<scriptPath>"` | Yes | Static |
| `retry_count` | `3 (attempt 0..2, maxAttempts=2)` | No | Static |
| `encryption_algo` | `none (plaintext JScript, no JScript.Encode)` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not claim that the actual capability of the stage-two 7KMK7.ps1 (stealing, ransomware, remote control, etc.) was observed — that script was not retrieved and its content is unknown.
- Do not claim registry, service, scheduled-task or startup-item persistence — the source contains no such operations.
- Do not assert that dbulyakov[.]ru is attacker-owned infrastructure — its path sits under /wp-includes/ and looks more like a compromised WordPress site.
- Do not claim that this JSE uses an encrypted/obfuscated payload — the file is plaintext JScript and contains no JScript.Encode marker.
- Do not describe runtime network behavior as confirmed — the sample was not executed this time, and C2 comes only from the static source.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | No |

**Limitations and Pending Verification**

1. This was a pure-static tier; the isolated environment provides no dynamic execution channel for this format, the sample was not run, and there is no runtime observation of process, file, registry or network behavior.
2. The stage-two 7KMK7.ps1 was not retrieved (no network by default), so its download address, encryption method and final payload capability cannot be confirmed; C2 and configuration are therefore uniformly marked as statically recovered and pending dynamic review.
3. No vendor engine hits or YARA rule results were available; the family name is only a candidate based on code shape and carries a relatively high risk of naming deviation.
4. The sample is a script rather than an executable image, so PE/ELF analysis dimensions such as the import table, section table, entropy and CFG do not apply and were not used as evidence.
5. The C2 domain's current reachability and whether it still hosts the payload were not verified, and the IOCs may expire over time.

## Evidence Index

<details>
<summary>Expand 2 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 104 ASCII strings (0 UTF-16LE), fully recovering the script logic: ActiveX components, download URL, C:\Temp directory, powershell.exe -nop -ep bypass -file command line, with the file offset of each string. |
| `ev-000002` | evidence.record | Byte-level checks: 3724 bytes, ASCII+CRLF, no BOM/non-ASCII, no JScript.Encode marker; regex located the only URL (off 562) and the drop-directory literal (off 619), with no other network or persistence literals. |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
