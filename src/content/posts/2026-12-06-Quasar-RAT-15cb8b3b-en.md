---
title: "Malware Sample Analysis: Quasar RAT (other · bat · 15cb8b3b)"
listTitle: "Quasar RAT · 15cb8b3b"
published: 2026-12-06
draft: false
description: "Malicious (high confidence): Quasar RAT · rat/backdoor/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Quasar RAT", "rat", "backdoor", "stealer", "Script"]
family: "Quasar RAT"
behaviors: ["rat", "backdoor", "stealer"]
formats: ["Script"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic analysis of script host + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-Quasar-RAT-15cb8b3b"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Quasar RAT** · Confidence **High**
> 
> Aliases: QuasarRAT, xRAT, xClient
> 
> The batch script first performs multi-layer decoding and decryption, then uses hidden-window PowerShell to drop a temporary command script, compiles and executes process-hollowing injection logic, and injects the embedded .NET payload into the system's own MSBuild.exe; in the dynamic sandbox the complete parent-child process chain was actually observed, MSBuild.exe was replaced with a 356352-byte payload fully consistent with the static decryption result, scheduled task files were created, and the C2 domain was DNS-resolved with a connection attempt to port 4782. Static decryption, runtime memory, and dynamic telemetry corroborate one another.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Quasar RAT** · aliases QuasarRAT, xRAT, xClient |
| Confidence | **High** |
| Behavior class | rat · backdoor · stealer |
| Difficulty | medium |
| First seen | 2026-12-05 21:04:08 |
| Analysis method | Dynamic analysis of script host + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/15cb8b3b7ea79e8c08cff144b8aca6a3be387e267c177de439e85c8b67af2f8b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Verify own file size</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Multi-layer decode of embedded payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Run script in hidden window</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Drop and execute temp cmd</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Process hollowing into MSBuild</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `15cb8b3b7ea79e8c08cff144b8aca6a3be387e267c177de439e85c8b67af2f8b` |
| MD5 | _not recorded_ |
| Size | 521,663 bytes (509.4 KB) |
| Type | other · `bat` |
| TLSH | `T1E3B4CF234381DA78F0480DE78C96524356F5E8827A2C564CABF7EDD37D3BBDA4230A65` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **4** are statically obtainable and **6** were obtained through dynamic analysis.

### 1. Verify own file size

`T1480` · Confidence **Medium** · Static

The script starts by comparing %~z0 with the fixed value 521663 and exits immediately with exit /b on mismatch; it then uses many side-effect-free statements such as ver, certutil, and set /a with random variable names to create noise and raise the cost of manual review.

> **Evidence**: BAT line 3 if not "%~z0"=="521663" exit /b; lines 6-306 are noise assignments
> 
> **Source**: `ev-000110`

### 2. Multi-layer decode of embedded payload

`T1140` · Confidence **High** · Static

Using batch delayed expansion to concatenate variables, it first restores the iex expression and decodes the UTF-16LE Base64 PowerShell, then reads itself with the argument 5ecc73edc0 and slices out the second-stage script at a 19-character marker; the second stage derives a key from SHA256 and performs AES-256-CBC decryption plus XOR/rotate-right to obtain a temporary .cmd; finally it decodes with a custom Base85 and applies XOR/bit rotation to restore the 356352-byte .NET PE.

> **Evidence**: Stage1 sha256=65ee6540...; Stage3 uses Aes.Create/CBC/PKCS7; Stage4 uses Read-PackedStream + Expand-SecureBuffer; final sha256=51b811b1...
> 
> **Source**: `ev-000110`

### 3. Run script in hidden window

`T1059.001` · Confidence **High** · Dynamic

It launches a hidden window as powershell -win 1 -noni -c "iex $env:_0x419", then executes the second-stage script read from itself with -c "iex $env:I1I1I11", avoiding a console window pop-up.

> **Evidence**: Dynamic telemetry process creation PID 7368/5068: powershell.exe -win 1 -noni -c iex $env:_...; command lines match lines 310/334 of the script
> 
> **Source**: `ref:e395b423a1` · `ev-000111`

### 4. Drop and execute temp cmd

`T1059.003` · Confidence **High** · Dynamic

The decrypted .cmd is written to a randomly named hidden directory under %TEMP% (with Hidden+System attributes set), then executed by cmd.exe /c with the argument f0TxsJN4; after execution the script attempts to delete that directory.

> **Evidence**: Dynamic telemetry: cmd.exe PID 7468 executes "%TEMP%\1x3hyjnq.ejn\gaqahlxzyxo.cmd" f0TxsJN4; Stage3 plaintext contains CreateDirectory/SetAttributes/Remove-Item
> 
> **Source**: `ref:e395b423a1` · `ev-000110`

### 5. Process hollowing into MSBuild

`T1055.012` · Confidence **High** · Dynamic

The PowerShell in the temporary .cmd compiles C# code via Add-Type and calls CreateProcessA to start MSBuild.exe suspended, then NtUnmapViewOfSection, VirtualAllocEx, WriteProcessMemory, Get/SetThreadContext, and ResumeThread to map the embedded PE into the target process and rewrite its entry point.

> **Evidence**: Memory forensics: MSBuild.exe PID 3808 replaced=1, implanted_pe=1; the sha256 of the dump 400000.MSBuild.exe fully matches the statically decrypted 51b811b1...
> 
> **Source**: `ref:e395b423a1` · `ev-000111`

### 6. Masquerading as a legitimate build process

`T1036.005` · Confidence **High** · Dynamic

The injection target is the system's own .NET Framework MSBuild.exe; the payload runs in the context of this legitimate build process, and both the process name and command line are a normal MSBuild invocation, lowering the hit rate of alerts based on abnormal process names.

> **Evidence**: Dynamic telemetry: MSBuild.exe PID 3808, command line is only "C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe"; the same process later issues C2 DNS queries
> 
> **Source**: `ref:e395b423a1` · `ev-000111`

### 7. Resolve and connect to the C2 domain

`T1071.004; T1095` · Confidence **High** · Dynamic

The injected MSBuild.exe resolves zequasa[.]kozow[.]com and initiates a TCP connection to its port 4782; network monitoring recorded the DNS query and connection attempt but no complete RAT protocol request/response.

> **Evidence**: Dynamic network logs: MSBuild.exe PID 3808 queries zequasa[.]kozow[.]com, which returns 192.0.2[.]123, and requests TCP 4782; several subsequent reconnects to 4782
> 
> **Source**: `ref:e395b423a1` · `ev-000111`

### 8. Create scheduled task persistence

`T1053.005` · Confidence **High** · Dynamic

PowerShell copies the original sample to %LOCALAPPDATA%\System Core\ServiceHostManager.bat and registers the \KernelDataServices scheduled task through Schedule.Service COM (administrator privileges, logon trigger, repeat every 15 minutes, hidden, no execution time limit), with the action cmd.exe /c on that BAT; in non-administrator scenarios the fallback task name is \UserRuntimeBroker.

> **Evidence**: Dynamic telemetry: powershell.exe PID 4556 creates %LOCALAPPDATA%\System Core\ServiceHostManager.bat; Task Scheduler creates C:\Windows\System32\Tasks\KernelDataServices
> 
> **Source**: `ref:e395b423a1` · `ev-000111`

### 9. Steal browser credentials

`T1555.003` · Confidence **Medium** · Static

The payload contains logic to read login data, cookies, and site configuration from Chrome, Firefox, Internet Explorer, Opera, Yandex, FileZilla, and WinSCP, and uses DPAPI/NSS-related interfaces to decrypt stored passwords.

> **Evidence**: .NET strings: Google\Chrome\User Data\Default\Login Data, logins.json, cookies.sqlite, password_value, PK11SDR_Decrypt, FileZilla, WinSCP, etc.
> 
> **Source**: `ev-000110` · `ref:ab9a121d65`

### 10. Keylogging and remote control

`T1056.001; T1113` · Confidence **Medium** · Static

The payload embeds RAT command-handling classes for the MouseKeyHook keyboard/mouse hook, screen and webcam capture, remote shell, file management, registry editing, process management, shutdown/restart, and more, allowing the server to issue commands and remotely control the host.

> **Evidence**: .NET types: xClient.Core.MouseKeyHook, GetDesktop, GetWebcam, DoShellExecute, GetPasswords, DoShutdownAction, RegistryEditor, etc.
> 
> **Source**: `ev-000110` · `ref:ab9a121d65`


## IOC (defanged)

### Network

> Grading basis: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `zequasa[.]kozow[.]com` | 4782 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `QSR_MUTEX_g11UMHT7rS09C9enzN` (high confidence)

**Drop paths**

- `%LOCALAPPDATA%\System Core\ServiceHostManager.bat` (context)
- `%TEMP%\<random directory>\<random name>.cmd` (high confidence)

**Scheduled tasks**

- `\KernelDataServices` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `zequasa[.]kozow[.]com` | Yes | Static |
| `c2_port` | `4782` | Yes | Static |
| `mutex` | `QSR_MUTEX_g11UMHT7rS09C9enzN` | Yes | Dynamic |
| `startup_name` | `Quasar Client Startup` | No | Dynamic |
| `subdirectory` | `SubDir` | No | Dynamic |
| `install_path` | `%APPDATA%\SubDir\Client.exe` | No | Static |
| `log_directory` | `Logs` | No | Dynamic |
| `version` | `1.3.0[.]0` | No | Dynamic |
| `loader_encryption` | `Custom Base85 + AES-256-CBC + XOR/rotate-right; the second PowerShell stage derives key/IV with SHA256(concatenated password)` | Yes | Static |
| `persistence_path` | `%LOCALAPPDATA%\System Core\ServiceHostManager.bat` | Yes | Dynamic |
| `scheduled_task` | `\KernelDataServices (administrator privileges, logon trigger, repeats every 15 minutes) / \UserRuntimeBroker (regular privileges, fallback in code)` | Yes | Dynamic |
| `geoip_services` | `hxxp://ip-api[.]com/json/ ; hxxp://freegeoip[.]net/xml/ ; hxxp://api[.]ipify[.]org/` | No | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `zequasa[.]kozow[.]com` (port 4782); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `%TEMP%\<random directory>\<random name>.cmd` and its parent process chain, and confirm whether it is a sample drop or persistence location.
- **Persistence checks**: inspect the scheduled task `\KernelDataServices` and compare it against the host's service/scheduled-task baseline.
- **Detection clues**: use the mutex `QSR_MUTEX_g11UMHT7rS09C9enzN` as a process/memory scanning signature.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not classify it as ransomware or a miner: no file encryption, ransom note, or mining-related strings or behavior were found in the sample.
- Do not claim a real public-network C2 session was established: only DNS resolution and port 4782 connection attempts were observed, and network monitoring recorded no complete RAT protocol interaction.
- Do not misreport system background traffic such as Windows Update, Edge Update, or DigiCert OCSP as sample C2.
- Do not claim the Quasar client has self-installed to %APPDATA%\SubDir\Client.exe: that path is derived from configuration items, and the file was not observed on the file system.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic analysis of script host + static decompilation |
| Unpacking | Yes (stage2 `51b811b17ade2c7e78e185666a3efeceb4491fddacd7033509145590cff9aca2`) |

**Limitations and pending verification**

1. Only DNS resolution and TCP 4782 connection attempts were observed for the C2; network monitoring did not record a complete RAT protocol session, so the C2 is recorded from static recovery and keeps the pending dynamic re-check marker.
2. The Quasar client's in-memory configuration contains SubDir and Client.exe, but the file system did not show the self-installation result at %APPDATA%\SubDir\Client.exe; that path is a configuration-derived inference.
3. No HKCU Run autostart entry write was observed; the startup name Quasar Client Startup comes from the runtime memory configuration, and the actual persistence location is the scheduled task \KernelDataServices.
4. The final payload is a 32-bit .NET assembly; in the dynamic environment it was successfully injected into 32-bit MSBuild.exe and C2 connection attempts were made, but not all of its remote-control and credential-theft functions were verified.
5. The sample has a built-in file-size self-check (521663 bytes) and exits directly if the file is truncated or modified; this analysis used the original unmodified sample, so that branch was not triggered.

## Evidence Index

<details>
<summary>Expand 8 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000110` | evidence.record | Custom script simulates BAT delayed expansion and decodes layer by layer, yielding Stage1-4 and the final 356352-byte .NET PE; records the sha256 of each stage, the injection target, and the C2 configuration. |
| `ev-000111` | evidence.record | Extracts the Quasar configuration (C2, mutex, startup name, subdirectory, version) and file/scheduled-task/DNS/TCP events from the MSBuild.exe memory dump and system telemetry of the dynamic sandbox. |
| `ref:e395b423a1` | Dynamic analysis platform | The dynamic sandbox rolls back, launches, stages, and observes the sample; records the process chain, the MSBuild.exe hollowing-injection dump, scheduled task file creation, DNS and 4782 connection attempts. |
| `ref:54808527c0` | PE structure parsing | Final payload PE32 structure: I386, 3 sections, entry RVA 0x5818E, only mscoree imported. |
| `ref:918d1418d9` | Import table parsing | The final payload imports only mscoree.dll!_CorExeMain, imphash f34d5f2d4577ed6d9ceec516c1f5a744. |
| `ref:274ad538e6` | Sample triage | Final payload hash, section entropy, and packing hints: .text entropy 6.445, very few imported symbols. |
| `ref:ab9a121d65` | String extraction | Final payload string surface: xClient namespace, Client.exe, Quasar-related resources, browser credential and remote-control class names. |
| `telemetry:15cb8b3b` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 163; filtered tool/system noise 23 |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
