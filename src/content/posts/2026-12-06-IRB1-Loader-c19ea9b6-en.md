---
title: "Malware Sample Analysis: IRB1 Loader (other · hta · c19ea9b6)"
listTitle: "IRB1 Loader · c19ea9b6"
published: 2026-12-06
draft: false
description: "Malicious (low confidence): IRB1 Loader · loader/injector/downloader · difficulty hard · static analysis only"
tags: ["IRB1 Loader", "loader", "injector", "downloader", "HTA", "Script"]
family: "IRB1 Loader"
behaviors: ["loader", "injector", "downloader"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static analysis only"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-IRB1-Loader-c19ea9b6"
---

> [!WARNING]
> **Verdict: Malicious** · Family **IRB1 Loader** (uncertain) · Confidence **Low**
> 
> Aliases: Rust IRB1 Loader, HTA-PowerShell process hollowing loader, FinjMijTfFsk Loader
> 
> The sample is an HTA dropper: its body uses arrays of three-digit decimal character codes to reconstruct JScript, then launches PowerShell to parse C# source in the footer encrypted with single-byte XOR (0xA2); the C# injects the deflate-decompressed Rust PE32 into nslookup.exe via process hollowing. The injected Rust stub carries an IRB1 v1 encrypted configuration container, generates a key stream with bit transposition and the Rabbit stream cipher / g function, then uses deflate decompression, and contains strings for Defender exclusions, CMSTPLUA elevation, and LOLBin paths. The entire chain has clear loading, injection, and defense-evasion intent and does not match normal software behavior.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **IRB1 Loader** · aliases Rust IRB1 Loader, HTA-PowerShell process hollowing loader, FinjMijTfFsk Loader · _uncertain_ |
| Confidence | **Low** |
| Behavior class | loader · injector · downloader |
| Difficulty | hard |
| First seen | 2026-12-05 16:22:26 |
| Analysis method | Static analysis only |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c19ea9b64c4c6040043210e2df05533889494d4f9c0987f9c3ffc881d03e05dc/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decode embedded script</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Hide window and clean up parent process</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Fetch itself remotely and drop to disk</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Process hollowing into host</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Pass path via environment variable</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c19ea9b64c4c6040043210e2df05533889494d4f9c0987f9c3ffc881d03e05dc` |
| MD5 | _Not recorded_ |
| Size | 463,889 bytes (453.0 KB) |
| Type | other · `hta` |
| TLSH | `T195A402E4F2A414BC5DFCC6B148638ABE616549BD9C426BD703BA68995F33B770B00C47` |

## Behavior Analysis

**11** behaviors in total, each with attached evidence, all statically obtainable.

### 1. Decode embedded script

`T1027` · Confidence **High** · Static

The HTA body contains two arrays assembled from three-digit decimal character codes, reconstructs JScript via String.fromCharCode and eval, and hides the page with html,body{display:none}.

> **Evidence**: HTA off 0x1b2 var uSLIsyIC, off 0x1411 var uQEooQya; after reconstruction, 1480/5772-byte JScript respectively
> 
> **Source**: `ev-000014` · `ev-000015`

### 2. Hide the window and clean up parent processes

`T1564.003` · Confidence **High** · Static

The reconstructed script hides windows through PowerShell Add-Type calls to user32 FindWindowW/GetWindowLong/SetWindowLong/ShowWindow; the C# version also enumerates processes and terminates ancestor/sibling processes such as cmd, powershell, and conhost, and removes the window from the taskbar.

> **Evidence**: Add-Type FindWindowW/ShowWindow commands in the decoded script; C# mqnfexn/HideFamily/EndAncestors/OnHideWindow
> 
> **Source**: `ev-000015`

### 3. Fetch itself remotely and drop to disk

`T1105` · Confidence **High** · Static

If document.location starts with http(s), it retrieves itself using MSXML2.ServerXMLHTTP.6.0; after ADODB.Stream verifies that the body contains exit /b, it calls PowerShell WebClient to download it to %TEMP%\KjRqwRwjEr.hta and continues execution.

> **Evidence**: Decoded JScript: MXvgSt=%TEMP%\KjRqwRwjEr.hta; ServerXMLHTTP GET; WebClient.DownloadFile
> 
> **Source**: `ev-000015`

### 4. Process hollowing into host

`T1055.012` · Confidence **High** · Static

The C# class FinjMijTfFsk starts nslookup.exe with CREATE_SUSPENDED; after reading the PEB and thread context, it writes the decompressed PE image with VirtualAllocEx/WriteProcessMemory, fixes relocations, and runs it with SetThreadContext/ResumeThread.

> **Evidence**: CreateProcessW/GetThreadContext/VirtualAllocEx/WriteProcessMemory/SetThreadContext/ResumeThread in the 15844-byte C# loader; target mscdhhp returns Sysnative|SysWOW64|System32\nslookup.exe
> 
> **Source**: `ev-000015` · `ref:3bbb27517e`

### 5. Pass path via environment variable

`T1027` · Confidence **High** · Static

Before injection, the C# calls SetEnvironmentVariableW to set environment variable UUNhTdRFWSMYDsaM to the original HTA path, so the injected stub can reopen that file and locate the tail configuration.

> **Evidence**: C# loader: Environment.SetEnvironmentVariable("UUNhTdRFWSMYDsaM", path); stub .rdata off 0x361ec contains the same-named environment variable string
> 
> **Source**: `ev-000015` · `ev-000004`

### 6. Validate the IRB1 configuration container

`T1140` · Confidence **High** · Static

The injected Rust stub relocates the HTA footer exit /b via case-insensitive character comparison, validates the 4-byte magic IRB1 and the immediately following version byte 0x01 at rva 0x8c37, and then enters container parsing.

> **Evidence**: rva 0x8890 per-character comparison of 0x65/0x78/0x69/0x74/0x20/0x2f/0x62; rva 0x8c37: cmp dword [eax],0x31425249; rva 0x8c47: cmp byte [eax+4],1
> 
> **Source**: `ref:2b0c8284d2` · `ref:c953b4f902` · `ev-000016`

### 7. Decrypt the inner encrypted configuration

`T1140` · Confidence **Medium** · Static

The IRB1 container data builds a 64-byte state through 0x55555555/0x33333333/0x0F0F0F0F bit transposition, calls rva 0x36E0/0x2880/0x37A0 (the g function uses 0x03030303/0xFCFCFCFC/0xF0F0F0F0 masks) to generate a Rabbit key stream, then decrypts before deflate decompression.

> **Evidence**: State construction and key stream loop at rva 0x8c89-0x90d1; adjacent strings StreamCipherError/incomplete deflate stream/corrupt deflate stream
> 
> **Source**: `ev-000016` · `ref:c953b4f902`

### 8. Add Defender exclusion paths

`T1562.001` · Confidence **High** · Static

The Rust stub contains the WQL query SELECT * FROM MSFT_MpPreference, the method MSFT_MpPreferenceAddExclusionPath, and SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths, giving it the capability to add specified paths to the Defender exclusion list.

> **Evidence**: PE string off 0x34919 registry path; off 0x363ba WQL/method name; off 0x3645c WQL query
> 
> **Source**: `ev-000004`

### 9. Bypass UAC and escalate privileges

`T1548.002` · Confidence **Medium** · Static

The stub contains the CMSTPLUA elevation moniker string Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7} and CoGetObject, and imports OpenProcessToken/GetTokenInformation, giving it the capability to bypass UAC through COM auto-elevation.

> **Evidence**: UTF-16 string off 0x366f2; ASCII CoGetObject off 0x3678c; imports OpenProcessToken/GetTokenInformation
> 
> **Source**: `ev-000004` · `ref:3bbb27517e`

### 10. Launch payload via LOLBin

`T1218.005` · Confidence **Medium** · Static

The stub embeds the \System32\wscript.exe, \System32\mshta.exe, \System32\cmd.exe, and C:\Windows\explorer.exe paths, preparing to execute follow-on payloads through built-in script hosts/command lines.

> **Evidence**: PE string off 0x366ab (wscript), 0x366c3 (mshta), 0x366d9 (cmd), 0x36644 (explorer)
> 
> **Source**: `ev-000004`

### 11. Detect debuggers

`T1622` · Confidence **Medium** · Static

The Rust stub imports APIs such as IsDebuggerPresent, RtlCaptureContext, AddVectoredExceptionHandler, and SetUnhandledExceptionFilter, giving it anti-debugging and exception-control capabilities.

> **Evidence**: Import table IsDebuggerPresent, ntdll RtlCaptureContext, AddVectoredExceptionHandler, SetUnhandledExceptionFilter
> 
> **Source**: `ref:3bbb27517e`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%TEMP%\KjRqwRwjEr.hta` (high confidence)
- `%SystemRoot%\Sysnative\nslookup.exe` (high confidence)

**Registry**

- `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `loader_chain` | `HTA(JScript) -> PowerShell -> C# process hollowing -> Rust PE32 stub` | Yes | Static |
| `config_container` | `IRB1 v1: uint32 length prefix + 'IRB1' + version 0x01 + high-entropy ciphertext (total length 271907 bytes)` | Yes | Static |
| `encryption_algo` | `Inner layer: Rabbit stream cipher (bit-transposed state + g function, masks 0x03030303/0xFCFCFCFC/0xF0F0F0F0) followed by deflate; C# source layer: single-byte XOR 0xA2` | Yes | Static |
| `injection_target` | `%SystemRoot%\Sysnative\nslookup.exe (falls back to nslookup.exe under SysWOW64/System32)` | Yes | Static |
| `drop_path` | `%TEMP%\KjRqwRwjEr.hta` | No | Static |
| `env_var` | `UUNhTdRFWSMYDsaM (passed to the injected stub, value is the original HTA path)` | Yes | Static |
| `defender_exclusion` | `WMI MSFT_MpPreference.AddExclusionPath / HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | No | Static |
| `c2_hosts` | `Not recovered (IRB1 inner configuration not decrypted)` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes and parent process chain of `%TEMP%\KjRqwRwjEr.hta` and `%SystemRoot%\Sysnative\nslookup.exe`, confirming whether they are sample drop or persistence locations.
- **Persistence check**: inspect the registry `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` and compare it against the host service/scheduled task baseline.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- Do not treat "_falsetrue{ { }" hit by scan_strings as a flag or domain; it is a Rust formatting/panic string fragment unrelated to the challenge answer.
- Do not assert that injection has been completed on a real host based solely on imports such as CreateProcessW/VirtualAllocEx/WriteProcessMemory; this is static analysis only, and the sample was not executed.
- Do not treat the Defender exclusion, CMSTPLUA elevation, and LOLBin path strings as actually effective on that host; no registry, service, or process changes were observed.
- Do not regard nslookup.exe as the malicious program itself; it is merely a host hollowed out by a legitimate system program.
- Do not fabricate C2 domains, ports, or campaign_id when the IRB1 inner configuration has not been decrypted.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static analysis only |
| Unpacking | Yes (stage2 `7cbbcda35535cf27c95f4f7e9b39521782e979cbf075bb2e802480c6000a16fa`) |

**Limitations and pending verification**

1. This is static analysis only; neither the HTA nor the Rust PE was executed on an isolated host, so runtime effects on the registry, file system, and network could not be observed.
2. The IRB1 v1 configuration container uses bit transposition + Rabbit stream cipher + deflate; this analysis only identified the algorithm structure through disassembly and did not fully reproduce the key/IV layout, so configurations such as c2_hosts and campaign_id are missing.
3. Conclusions such as Defender exclusions, CMSTPLUA elevation, and LOLBin execution come from decoded scripts, strings, and the import table; these are evidence of capability, not proof of actual effectiveness on the host.
4. The family name is a candidate based on the IRB1 magic value, lacking cross-validation from vendor engines/YARA/public reports; family.uncertain=true.
5. The sample body contains the Rust panic string fragment "_falsetrue{ { }", which is not a flag; do not submit an answer based on it.

## Evidence Index

<details>
<summary>Expand 8 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000005` | Hashing and fingerprinting | Final Rust stub sha256=7cbbcda3...a16fa, md5=0c40e247...f3ae |
| `ev-000004` | String extraction | Final PE strings contain Defender exclusion registry path, WMI method name, CMSTPLUA moniker, wscript/mshta/cmd/explorer paths |
| `ref:3bbb27517e` | Import table parsing | Import table 9 DLLs/136 symbols, including VirtualAlloc/VirtualProtect/OpenProcessToken/GetTokenInformation/IsDebuggerPresent etc. |
| `ref:2b0c8284d2` | disasm.function | Case-insensitive character comparison chain matching exit /b starting at rva 0x8890 |
| `ref:c953b4f902` | disasm.function | Code containing IRB1 validation and bit transposition/Rabbit key stream construction starting at rva 0x8bca |
| `ev-000014` | String extraction | HTA text structure: hidden style, two character-code scripts, footer ExiT /b |
| `ev-000015` | evidence.record | Static deobfuscation chain: character codes→JScript→PowerShell→C# process hollowing→deflate to reveal the final PE |
| `ev-000016` | evidence.record | IRB1 v1 container parsing and Rabbit stream cipher/deflate structure identification |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
