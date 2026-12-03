---
title: "Malware Sample Analysis: Phantom Stealer (PE · exe · c83058a0)"
listTitle: "Phantom Stealer · c83058a0"
published: 2026-12-02
draft: false
description: "Malicious (high confidence): Phantom Stealer · stealer/spyware · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Phantom Stealer", "stealer", "spyware", "PE"]
family: "Phantom Stealer"
behaviors: ["stealer", "spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Phantom-Stealer-c83058a0"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Phantom Stealer** · Confidence **High**
> 
> Aliases: PhantomStealer4, Phantom Stealer 4, Phantom
> 
> The sample is a configured Phantom Stealer 4.x infostealer payload (.NET, assembly PhantomStealer4). On the static side, the AES-encrypted FTP exfiltration configuration can be fully recovered from the Config class's static constructor and decryption functions; on the dynamic side, the sample process was really launched in the isolated environment, and it was observed resolving ftp[.]quebradaputique[.]cl and repeatedly connecting to TCP/21, while a host fingerprint string containing user name, computer name, system language and CPU model was generated in memory, confirming that the theft and exfiltration chain really runs.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Phantom Stealer** · aliases PhantomStealer4, Phantom Stealer 4, Phantom |
| Confidence | **High** |
| Behavior class | stealer · spyware |
| Difficulty | medium |
| First seen | 2026-12-02 06:40:31 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Connect back over FTP</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Steal browser credentials</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Log keystrokes and clipboard</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Periodic screen capture</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491` |
| MD5 | _not recorded_ |
| Size | 2,007,040 bytes (1.9 MB) |
| Type | PE · `exe` |
| IMPHASH | _not computed_ |
| TLSH | `T16495CF5623F40268F2FFA674D9B20A15CA72F8079A71E74F0AC4549E0E73B90DD25B63` |
| Compile time | 2026-11-25 08:53:15 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.48 (`.text`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **8** are statically available and **2** were obtained through dynamic analysis.

### 1. Decrypts embedded configuration

`T1140` · Confidence **High** · Static

At startup the program calls the configuration decryption logic, decrypting the three Base64 ciphertext segments stored in the static constructor with a hard-coded 256-bit master key and IV using AES-CBC to obtain the FTP host, account and password, and enables the exfiltration channel accordingly.

> **Evidence**: Config..cctor @RVA 0xa120 (three Base64 ciphertext strings); DecryptConfig @RVA 0xba18; AesDecrypt @RVA 0xbb0c (Aes.Create, Mode=CBC, Padding=PKCS7); Decrypt..cctor @RVA 0xbd10 provides MasterKey/MasterIV/MasterSalt.
> 
> **Source**: `ev-000019` · `ev-000018` · `ref:30c0a1c121` · `ref:d508216fba`

### 2. FTP exfiltration connection

`T1071.002` · Confidence **High** · Dynamic

The sample process resolves the attacker-controlled FTP domain and actively connects to port 21, repeatedly reconnecting at about 35-second intervals within the run window, consistent with retry behavior for uploading stolen data in chunks.

> **Evidence**: Dynamic telemetry: PID 1416 issues a DNS query for ftp[.]quebradaputique[.]cl about 26 seconds after startup (resolution result 192.0.2[.]123); the network emulation log records the process connecting to 192.0.2[.]123:21 four times at 00:39:57, 00:40:03, 00:40:38 and 00:41:14, with FTP sessions repeatedly opened/closed.
> 
> **Source**: `ev-000020` · `ref:97e6035d16` · `ref:5c56c8c36d`

### 3. Steals browser credentials

`T1555.003` · Confidence **High** · Static

It embeds Chromium/Gecko credential, cookie and credit-card recovery components, walks mainstream browser user-data directories, reads login passwords, session cookies and bank-card records with CVV, and organizes them into HTML/text reports.

> **Evidence**: Types Passwords/Cookies/CreditCard/ChromiumRecovery/GeckoRecovery; methods GetValidCookies, GetAllCreditCards, GetCreditCardsWithCVV, RecoverCookiesFromProfile; strings include Chrome/Edge/Brave/Firefox/Thunderbird paths and 'passwords.json', 'cookies.json'; configuration Password/Cookies/CreditCard=1.
> 
> **Source**: `ev-000018` · `ev-000016` · `ref:0a95149a46` · `ref:1146a96258`

### 4. Logs keystrokes and clipboard

`T1056.001` · Confidence **High** · Static

It installs a low-level keyboard hook to continuously log keystrokes and starts a clipboard monitoring thread to capture copied content; the keystroke log and clipboard log can be sent out separately through channels such as FTP.

> **Evidence**: Types Keylogger/ClipLogger/Clipper; methods RunKeylogger, CaptureKeylogger, ClipboardMonitor, ClipBoardLogger, ClipperLoop; native APIs LowLevelKeyboardProc, OpenClipboard/GetClipboardData; configuration Keylogger=1, Clipboard=1.
> 
> **Source**: `ev-000018` · `ev-000016` · `ref:0a95149a46`

### 5. Periodic screen capture

`T1113` · Confidence **High** · Static

It captures full-screen screenshots at the configured interval and saves them, then sends the screenshot files through the enabled exfiltration channel.

> **Evidence**: Type Screenshot; methods CaptureFullScreen, CaptureAndSendScreenshot, RunScreenShot, SendScreenShotFtp; configuration ScreenshotCheckBox=1.
> 
> **Source**: `ev-000018` · `ev-000016` · `ref:0a95149a46`

### 6. Collects host fingerprint

`T1082` · Confidence **High** · Dynamic

At runtime it collects user name, computer name, system language, CPU model, local/public IP and antivirus information, and concatenates them into a host fingerprint string prefixed with the mutex identifier to identify the victim in exfiltration reports.

> **Evidence**: Types SystemInfo/Utils; methods GetLocalIp/GetPublicIpAsync (api[.]ipify[.]org, icanhazip[.]com); the process memory dump shows the fingerprint string '5ZUUGV91LMAFT11D81DY-<user name>-<computer name>-<system language>-12th Gen Intel(R) Core(TM) i5...'.
> 
> **Source**: `ev-000020` · `ref:226ca9b267` · `ev-000016`

### 7. Loads embedded extractor

`T1027.009` · Confidence **Medium** · Static

When browser cookies need to be harvested, it extracts the embedded 64-bit PE extractor from the assembly resources and executes it in a host process through its built-in in-memory loading/process injection component, to bypass the browser's encryption protection of the cookie store.

> **Evidence**: ManifestResource 'chromelevator.exe' (RVA 0x87e1c, 1,452,544 bytes, sha256 e857298fd2f8d1c7d48780769433f33e7b3ceaae5ea5a74c13ce8c10bcc7b690, x64 console PE); types RunPE/SharpInjector; strings '[ChromiumCookieRecovery] ... Running via RunPE', 'all -k --output-path'.
> 
> **Source**: `ev-000018` · `ref:3f4b1a89d4` · `ref:0a95149a46`

### 8. Built-in EDR evasion

`T1562.001` · Confidence **Medium** · Static

The code has built-in anti-analysis switches: it detects debuggers, virtual machines, analysis-tool processes and suspicious machine GUID/user name/computer name/IP, and includes implementations for disabling Windows Defender, Task Manager, the Run dialog and the command line; in this configuration all these switches are 0 and no execution was observed.

> **Evidence**: Types AntiAnalysis/WindowDefender/DisableTaskManager; detection strings SbieDll, processhacker, wireshark, x64dbg, ida, fakenet etc.; methods DisableWindowsDefender, DisableTaskMgr, DisableCmd, WindowsDefenderException; configuration AntiAnalysis/WinDef/TaskMgr/Cmd/Run=0.
> 
> **Source**: `ev-000018` · `ev-000016` · `ref:7046d5f46d`

### 9. Reserved ransomware module

`T1486` · Confidence **Medium** · Static

The program contains a complete ransomware module (AES-GCM file encryption, the .phantom extension, ransom-note generation and FTP key upload), but the ransomware switch in this build is 0, and no encrypted files or ransom notes were produced within the run window.

> **Evidence**: Type Ransomware; methods RunRansomware @RVA 0x133a0, EncryptFileAsync, ShowRansomNote, UploadKeyToFtpAsync; strings '.phantom', 'RANSOM_NOTE.txt', '=== RANSOMWARE DECRYPTION KEYS ==='; configuration RansomCheckBox=0.
> 
> **Source**: `ev-000019` · `ev-000016` · `ref:0a95149a46`

### 10. Installs startup entry

`T1547.001` · Confidence **Medium** · Static

The installation logic copies the executable to %APPDATA% and writes a startup entry to the registry Run key; this configuration disables auto-start, and no file creation at that path or new Run key was observed in the dynamic window.

> **Evidence**: Startup.Install @RVA 0x16150: copies itself to %APPDATA%\<file name>, opens SOFTWARE\Microsoft\Windows\CurrentVersion\Run and writes StartupName; configuration AutoRunCheckBox=0, no new Run keys in telemetry.
> 
> **Source**: `ev-000021` · `ref:feb03d5560` · `ref:5c56c8c36d`


## IOC (defanged)

### Network

> Grading basis: the network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in the controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `ftp://ftp[.]quebradaputique[.]cl:21` | 21 | exfil | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `5ZUUGV91LMAFT11D81DY` (high confidence)

**Drop paths**

- `%APPDATA%\<sample_filename>.exe` (context)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `ftp[.]quebradaputique[.]cl` | Yes | Static |
| `c2_port` | `21` | Yes | Static |
| `ftp_user` | `Admin@quebradaputique[.]cl` | Yes | Static |
| `ftp_password` | `NewPass#2024` | Yes | Static |
| `mutex` | `5ZUUGV91LMAFT11D81DY` | Yes | Static |
| `install_path` | `%APPDATA%\<sample_filename>.exe` | No | Static |
| `version` | `v4.0.0` | No | Static |
| `encryption_algo` | `AES-256-CBC/PKCS7 (embedded exfiltration configuration); the ransomware module uses AES-GCM` | Yes | Static |
| `feature_flags` | `Keylogger/Clipboard/Screenshot/Passwords/Cookies/CreditCard/FTP=1; AntiAnalysis/AutoRun/Ransom/FileGrabber/BrowserWallet/DesktopWallet/Clipper/WindowsDefender/TaskMgr/Melt=0` | Yes | Static |
| `exfil_channels` | `FTP (the only configured channel; Telegram/Discord/SMTP fields are empty)` | Yes | Static |
| `ransom_extension` | `.phantom (ransomware module present but disabled in this configuration)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `ftp://ftp[.]quebradaputique[.]cl:21` (port 21); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: `%APPDATA%\<sample_filename>.exe` is an affected/environment path and only serves as investigation context; use file timestamps and the process tree to confirm whether it was abused.
- **Persistence check**: inspect the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and compare it against the host's service/scheduled-task baseline.
- **Detection clue**: use the mutex `5ZUUGV91LMAFT11D81DY` as a process/memory scanning signature.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not conclude that file encryption was performed in this run merely because the sample contains a Ransomware class, the .phantom extension and ransom-note templates: RansomCheckBox=0 in the configuration, and no ransom notes or encrypted files were produced in the dynamic window.
- Do not assert that process injection occurred this time merely because chromelevator.exe and RunPE code are embedded: the memory scan shows no implanted PE/shellcode, and the extractor may not have actually run or may have exited.
- Do not describe ftp[.]quebradaputique[.]cl as having completed an upload successfully: only DNS resolution and TCP/21 connections were observed; no complete login and file-transfer session was captured.
- Do not treat the registry RASAPI32 tracing write as persistence: that write is triggered by the system RAS API, and telemetry shows no malicious changes to Run keys, services or scheduled tasks.
- Do not classify this sample as a generic trojan, downloader or ransomware: it is a named Phantom Stealer 4.x infostealer payload, and the core capabilities enabled this time are browser credential/cookie/bank-card theft and keyboard, clipboard and screenshot monitoring.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic sandbox captured only DNS resolution and TCP/21 connections; the network emulation environment did not record complete FTP login/upload request-response traffic, so the C2 session content is conservatively recorded as statically recovered, pending dynamic confirmation.
2. The FTP host, account and password were recovered by statically reproducing the sample's own AES-CBC decryption logic, not read directly from process memory; the memory dump did not hit plaintext credentials.
3. Code paths for anti-analysis, Defender disabling, startup entries and ransomware exist, but the configuration switches are all 0 this time and no execution was observed in the dynamic window; the related items are capability evidence only, not behavior that occurred.
4. The embedded chromelevator.exe was identified from the manifest resource and the RunPE call chain; the memory scan shows no implanted PE/shellcode, so its actual loading and execution cannot yet be confirmed.
5. The dynamic observation window is about two minutes, and complete theft-data packaging and a successful upload were not captured; the sample may have ended early because browser data was absent from the runtime environment.
6. The sample is a .NET single-file executable; the 7.48 entropy of the single executable section is normal for .NET metadata/resources, and packing cannot be judged directly by traditional packing thresholds.

## Evidence Index

<details>
<summary>Expand 15 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash calculation | sha256=c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491, size 2,007,040 bytes |
| `ev-000002` | Entropy analysis | .text section entropy 7.478, a .NET single-file image |
| `ev-000003` | Static triage | single-section PE, no imports, high entropy, packing probability 0.6 (an artifact of .NET metadata) |
| `ev-000016` | String scan | ASCII 6023 / UTF-16 2679 strings; include Phantom Stealer, RANSOM_NOTE, KL_, CL_, wallet and browser paths etc. |
| `ev-000017` | Cryptographic constants | MD5 initialization constants detected; no conflict with the configuration AES-CBC decryption |
| `ev-000018` | Metadata parsing script | .NET assembly Phantom_98765ccc7a60, namespace PhantomStealer4, 416 types/1748 methods, embedded chromelevator.exe |
| `ev-000019` | Configuration decryption script | AES-256-CBC decryption yields ftp[.]quebradaputique[.]cl:21 / Admin@quebradaputique[.]cl / NewPass#2024, the mutex and feature switches |
| `ev-000020` | Dynamic artifact extraction script | sample process PID 1416 created, DNS query for ftp[.]quebradaputique[.]cl, four TCP/21 connections, in-memory host fingerprint string |
| `ev-000021` | Startup logic script | Startup.Install copies to %APPDATA% and writes the Run key; disabled in configuration, not observed dynamically |
| `ref:f81352cd80` | Dynamic sandbox | one-click detonation timeline: rollback→drop→observation→targeted dump→full scan→packaged rollback completed, PID 1416 dumped |
| `ref:97e6035d16` | Network emulation log | the sample process connects to 192.0.2[.]123:21 four times, FTP sessions opened/closed |
| `ref:5c56c8c36d` | Host telemetry | monitoring component events: process creation, DNS query for ftp[.]quebradaputique[.]cl, RASAPI32 registry write; no Run key/service changes |
| `ref:d508216fba` | Configuration decryption script | reproduces the keys and two-layer decryption of DecryptConfig/AesDecrypt, yielding plaintext FTP credentials |
| `telemetry:c83058a0` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 147; ETW short-lived process events 1; filtered tool/system noise 31 |
| `etw:c83058a0:1416` | Process event monitoring | short-lived process event: c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491.exe (pid 1416; MD5=AFB81382BA1A4D4161AF794984E8131A,SHA256=C83058A003675371539C138A94F3E39E1EDEB72585035B4A861107A26782B491,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
