---
title: "Malware Sample Analysis: XWorm (PE · exe · c498ddbe)"
published: 2026-11-29
draft: false
description: "Malicious (medium confidence): XWorm · rat/backdoor/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["XWorm","rat","backdoor","stealer","PE"]
family: "XWorm"
behaviors: ["rat","backdoor","stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-XWorm-c498ddbe"
---

> [!WARNING]
> **Verdict: Malicious** · Family **XWorm** (doubtful) · Confidence **Medium**
> 
> Aliases: XWorm RAT, DcRat-derived variant
> 
> The sample is a .NET remote-access trojan: on startup it decrypts its built-in configuration, creates a mutex, copies itself to %USERPROFILE%\Microsoft\$77discord system.scr and hides it, writes a Run key/scheduled task, and with administrator rights adds a Defender scan exclusion and downloads and executes a second stage; it connects back over TLS to 67.161.162[.]11:8443 and exfiltrates the username, machine name, OS version, HWID and C2 information via a Discord webhook. In the dynamic sandbox we actually observed the self-installed copy running, a complete webhook exfiltration request and multiple C2 connection attempts, so it is judged malicious with high confidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **XWorm** · aliases XWorm RAT, DcRat-derived variant · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | rat · backdoor · stealer |
| Difficulty | medium |
| First seen | 2026-11-28 21:21:54 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c498ddbe1fb15d4fec2d905a950357a21253ec23b7f613cffcce38a520768c4e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Validate and pin certificate</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1573.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Single-instance mutex</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Self-install and hide</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Registry autostart</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `c498ddbe1fb15d4fec2d905a950357a21253ec23b7f613cffcce38a520768c4e` |
| MD5 | _Not recorded_ |
| Size | 46,080 bytes (45.0 KB) |
| Type | PE · `exe` |

## Behavioral Analysis

**12** behaviors in total, each with attached evidence; **9** are statically available and **3** were obtained through dynamic analysis.

### 1. Decrypt Embedded Configuration

`T1140` · Confidence **High** · Static

At startup Settings.InitializeSettings calls DecryptBytes to decrypt the hardcoded configuration: with Rfc2898DeriveBytes(password=hex literal string, salt=13-byte Ivan Medvedev, 1000 iterations of SHA1) it derives a 32-byte Key and 16-byte IV, and AES-CBC decrypts the communication key, C2 address/port, Discord webhook and avatar URL.

> **Evidence**: Settings.DecryptBytes RVA 0x22f8 (Aes.Create/Rfc2898DeriveBytes/CreateDecryptor); Hosts ciphertext file offset 0x96b5 (rva 0xb4b5), plaintext 67.161.162[.]11
> 
> **Source**: `ev-000007` · `ref:c609a3a890`

### 2. Validate and Pin the Certificate

`T1573.002` · Confidence **High** · Static

At initialization the embedded public key (certificate CN=Silver) performs an RSA VerifyHash of SHA256(KeyX509) against Serversignature and exits immediately if validation fails; at connection time the same certificate validates the received server certificate, achieving C2 certificate pinning under a self-built PKI.

> **Evidence**: Settings.InitializeSettings RVA 0x2194 calls RSACryptoServiceProvider.VerifyHash; Connection.ValidateServerCertificate is the SslStream validation callback; certificate SHA256 08fd19b6be17006696c008bc0055fd8d83987f3e3b252ae36047b0ddc69de4ff
> 
> **Source**: `ev-000010` · `ev-000008`

### 3. Single-Instance Mutex

`T1480` · Confidence **High** · Static

Main first initializes the configuration, then creates the mutex SilverMutex_RKesRRAeKa via ClientOnExit.CreateMutex; if creation fails (an instance already exists) it immediately calls Environment.Exit, ensuring single-instance operation.

> **Evidence**: Main RVA 0x2058 → CreateMutex RVA 0x2854 (new Mutex(false, Settings.MTX)); mutex string at file offset 0x9687
> 
> **Source**: `ev-000008` · `ev-000007`

### 4. Self-Install and Hide

`T1564.001` · Confidence **High** · Dynamic

After connecting to the network it executes Install: copies itself to %USERPROFILE%\Microsoft\$77discord system.scr, sets hidden attributes on the file and directory, grants the current user a full-control ACL, generates a batch file that deletes the original file and STARTs the new copy, then exits the original process. In the dynamic window the copy at that path actually ran as process "$77discord system.scr" (PID 7356).

> **Evidence**: Installation.Install RVA 0x2a94 (File.Copy/SetAttributes/Hidden/AddFolderSecurity/cmd START); dynamic sandbox timeline from 02:50:55 shows process $77discord system.scr (7356) making network requests
> 
> **Source**: `ev-000008` · `ev-000009`

### 5. Write Registry Autostart

`T1547.001` · Confidence **High** · Static

At the end Install calls EnableStartup: uses RegOpenKeyEx to open HKCU (HKLM when administrator)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run, builds a UNICODE_STRING via StructureToPtr and calls NtSetValueKey to write an autostart value pointing at the installed copy.

> **Evidence**: Installation.EnableStartup RVA 0x2f6c (RegOpenKeyEx+StructureToPtr+NtSetValueKey); Run key path string; RtlSetProcessIsCritical is only declared and never called, so it is not counted as a behavior
> 
> **Source**: `ev-000008` · `ref:84d7f0058b`

### 6. Create Scheduled Task

`T1053.005` · Confidence **High** · Static

After connecting to the network Main creates a daily 21:00 scheduled task discord system_Task-DAILY-21PM pointing at the current executable; in the non-administrator case the AsAdmin branch uses schtasks /Create /SC ONCE /TN <EXE name> /TR <path> /AsAdmin /ST 00:01 /IT /F /RL HIGHEST to create a high-privilege task, and if creation fails falls back to a cmd /k START runas elevation restart.

> **Evidence**: schtasks argument string in Main RVA 0x2058; Settings.CreateShTasks RVA 0x25b8; Settings.AsAdmin RVA 0x23e0 (runas)
> 
> **Source**: `ev-000008` · `ref:64ca0d2382`

### 7. Add Antivirus Exclusion

`T1562.001` · Confidence **High** · Static

After obtaining administrator rights it executes AddException: launches powershell to run Set-MpPreference -ExclusionExtension exe,bat,dll,ps1;exit, adding executable file extensions to the Microsoft Defender scan exclusion list.

> **Evidence**: Settings.AddException RVA 0x2668; PowerShell argument string at #US 0x290 (near file offset 0x8306)
> 
> **Source**: `ev-000008` · `ref:dfc730044b`

### 8. Connect Back to C2 and Keep Alive

`T1095` · Confidence **High** · Dynamic

Connection.InitializeClient creates a TcpClient connection to 67.161.162[.]11:8443, communicating over an SslStream after validation with the CN=Silver certificate; messages use a 4-byte length header + MsgPack encoding, and KeepAlives are sent at random 11-16 second intervals with Pong replies received to maintain the session. In the dynamic window 4 TCP connection attempts to 67.161.162[.]11:8443 were observed.

> **Evidence**: Connection.InitializeClient RVA 0x3500 (TcpClient.Connect/SslStream.AuthenticateAsClient/BeginRead); dynamic sandbox network log 02:50:58, 02:50:59, 02:51:41, 4 requested TCP 67.161.162[.]11:8443 in total
> 
> **Source**: `ev-000009` · `ev-000007`

### 9. Exfiltrate Host Information

`T1567.002` · Confidence **High** · Dynamic

DiscordNotif uses WebClient to send a form to the webhook at canary[.]discord[.]com: username=Hey ADMIN, avatar_url pointing to a top4top image, and content containing username@machinename, OS version, HWID, C2 address/port and recovery-data status. The complete POST request body was captured in the dynamic window; the HWID is A9ACDCC372B962BF1A43.

> **Evidence**: MessageRead.DiscordNotif RVA 0x3e58 (WebClient+NameValueCollection POST); dynamic sandbox network log 02:50:58 POST /api/webhooks/1534744061951606814/... (Host: canary[.]discord[.]com)
> 
> **Source**: `ev-000009` · `ev-000007`

### 10. Keystroke Logging

`T1056.001` · Confidence **High** · Static

Keyloaggr generates <MM-DD-YYYY>.Tyson logs by date under %APPDATA%\Logs, installs a WH_KEYBOARD_LL(13) global keyboard hook, converts keystrokes with ToUnicodeEx and records the current foreground window title, then enters a message loop with Application.Run.

> **Evidence**: Keyloaggr..cctor RVA 0x4734 (GetFolderPath(26)+"\\Logs"+date+".Tyson"); StartKeyloaggar RVA 0x431c (SetHook+Application.Run)
> 
> **Source**: `ev-000008` · `ev-000005`

### 11. Load Remote Plugins

`T1620` · Confidence **High** · Static

After receiving a plugin/savePlugin message, MessageRead.Read caches the Dll field sent by the server; MessageRead.Invoke takes it out, GZip-decompresses it, calls Assembly.Load and reflectively invokes Plugin.Plugin.Run(TcpClient, server certificate, HWID, message, Key), extending remote-control functionality in the form of plugins. RecoveryData also downloads a plugin over HTTPS and loads it reflectively, but in this run the download returned Not Found.

> **Evidence**: MessageRead.Invoke RVA 0x3c98 (Assembly.Load/GetType("Plugin.Plugin")/GetMethod("Run")/CreateDelegate); RecoveryData RVA 0x3dc4
> 
> **Source**: `ev-000008` · `ev-000009`

### 12. Download and Execute Second Stage

`T1105` · Confidence **Medium** · Static

The administrator branch calls Installation.HiddenProcess: sets TLS1.2, uses WebClient to download data from the encrypted URL, decrypts it with AES and writes it to <install dir>\!.exe, writing only if the file does not exist, then starts that process with a hidden window.

> **Evidence**: Installation.HiddenProcess RVA 0x2d2c (ServicePointManager.SecurityProtocol=3072, WebClient.DownloadData, DecryptBytes, WriteAllBytes, Process.Start CreateNoWindow)
> 
> **Source**: `ev-000008`


## IOCs (Defanged)

### Network

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `67[.]161[.]162[.]11:8443` | 8443 | c2 | Static | ⏳ Not observed |
| http | `hxxps://canary[.]discord[.]com/api/webhooks/1534744061951606814/5Mz4GjtyaRR8bK3orx5wbKPmJXSskCCMAYECFb5vy-Hi6rvbOTAG4SIIalYyxCNti7LF` | 443 | exfil | Static | ⏳ Not observed |

### Host

**Mutex**

- `SilverMutex_RKesRRAeKa`

**Dropped paths**

- `%USERPROFILE%\Microsoft\$77discord system.scr`
- `%USERPROFILE%\Microsoft\!.exe`
- `%APPDATA%\Logs\<MM-DD-YYYY>.Tyson`
- `system32.scr`

**Registry**

- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

**Scheduled tasks**

- `discord system_Task-DAILY-21PM`
- `<current executable file name> (schtasks /SC ONCE /ST 00:01 /RL HIGHEST)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `67.161.162[.]11` | Yes | Static |
| `c2_port` | `8443` | Yes | Static |
| `encryption_algo` | `PBKDF2-HMAC-SHA1(1000 iterations)+AES-256-CBC; communication key -\|S.S.S\|-` | Yes | Static |
| `mutex` | `SilverMutex_RKesRRAeKa` | Yes | Static |
| `install_path` | `%USERPROFILE%\Microsoft\$77discord system.scr` | Yes | Static |
| `campaign_id` | `WindowsUpdate (Settings.Group)` | No | Static |
| `discord_webhook` | `hxxps://canary[.]discord[.]com/api/webhooks/1534744061951606814/5Mz4GjtyaRR8bK3orx5wbKPmJXSskCCMAYECFb5vy-Hi6rvbOTAG4SIIalYyxCNti7LF` | Yes | Dynamic |
| `logo_url` | `hxxps://g[.]top4top[.]io/p_2522c7w8u1.png` | No | Static |
| `server_certificate_subject` | `CN=Silver (self-signed, serial 0xa41839f65df3a27605f363846e0259, valid until 9999-12-31)` | Yes | Static |
| `key_x509` | `lsenzuYSCRhFGARDTssVKfxORFRkYP` | Yes | Static |
| `version` | `1.0.0[.]0` | No | Static |
| `reconnect_delay` | `40 seconds` | No | Static |
| `keylog_path` | `%APPDATA%\Logs\<MM-DD-YYYY>.Tyson` | No | Static |
| `stage2_path` | `<install dir>\!.exe` | No | Static |
| `stage2_url` | `Not recovered (the embedded base64 ciphertext decrypts with the same key into unreadable bytes; the plugin download returned Not Found during dynamic analysis)` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easily misjudged**; take care when citing this report.

- Do not classify it as ransomware or a file encryptor just because it uses AES/RSA: AES is used only for configuration and communications encryption, and no user files were observed being encrypted and no ransom note appeared.
- Do not claim RecoveryData successfully stole browser passwords/credentials: in this dynamic run the plugin download returned Not Found, and no credential-theft results were seen.
- Do not assert the sample has worm-like self-propagation capability: only local self-installation, autostart and callback were observed; no LAN scanning, share propagation or removable-media infection was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The 64-character base64 strings referenced by HiddenProcess and RecoveryData respectively (#US 0x198c/0x1d31) decrypt with the recovered configuration key into unreadable bytes, suggesting a builder key mismatch; the second-stage/credential-recovery plugin URL could not be statically recovered, and the download also returned Not Found during dynamic analysis.
2. The registry Run key and scheduled task are confirmed by the IL call chain and command strings, but this dynamic window did not capture schtasks/powershell child processes and no registry telemetry was obtained, so their dynamic realization was not directly observed.
3. For C2 67.161.162[.]11:8443 there were only 4 TCP connection attempts; the TLS handshake was rejected by the isolated network and no application-layer session was obtained, so the C2 configuration is recorded on static evidence and keeps the pending-dynamic-verification marker.
4. No multi-engine/public-sandbox family naming result was obtained; the family attribution is based on the sample's own code structure, configuration fields, the CN=Silver certificate and the SilverMutex_ prefix, with medium confidence.

## Evidence Index

<details>
<summary>Expand 7 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=c498ddbe1fb15d4fec2d905a950357a21253ec23b7f613cffcce38a520768c4e, md5=a528cd62c82b169d64b70d1a6c5559ec |
| `ev-000004` | Sample triage | 46,080-byte PE, .text entropy 5.613, 0 imported symbols, 25% likelihood of packing |
| `ev-000005` | String extraction | Extracted 653 ASCII / 120 UTF-16 strings, including system32.scr, SilverMutex, MsgPack, Keyloaggr, Set-MpPreference, etc. |
| `ev-000007` | Scripted forensics | PBKDF2+AES config decryption: C2 67.161.162[.]11:8443, mutex, Discord webhook, logo, install path, etc. |
| `ev-000008` | Scripted forensics | dncil reconstructed IL behavior chain: install/hide/Run key/scheduled task/Defender exclusion/keylogging/plugin loading/second-stage download |
| `ev-000009` | evidence.record(manual) | Dynamic sandbox run record: complete Discord webhook POST at 02:50:58, $77discord system.scr (7356) running, 4 TCP connections to 67.161.162[.]11:8443 |
| `ev-000010` | Scripted forensics | Metadata/certificate parsing: Assembly=system32, Module=system32.scr, certificate CN=Silver, KeyX509, uncalled P/Invoke declarations |

</details>

---

_The sample in this report is not public, IOCs have been defanged, for security research only._
