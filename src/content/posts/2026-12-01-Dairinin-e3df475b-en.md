---
title: "Malware Sample Analysis: Dairinin (PE · exe · e3df475b)"
published: 2026-12-01
draft: false
description: "Malicious (medium confidence): Dairinin · rat/stealer/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Dairinin","rat","stealer","loader","PE"]
family: "Dairinin"
behaviors: ["rat","stealer","loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-Dairinin-e3df475b"
---

> [!WARNING]
> **Verdict: malicious** · family **Dairinin** · confidence **medium**
> 
> Aliases: Dairinin Master Ultimate Agent, Dairinin Telegram RAT, Dairinin Stealer
> 
> This sample is a 32-bit Go-compiled Telegram remote-control/stealer program: it hard-codes bot credentials and a chat ID and has keylogging, clipboard and screenshot capture, browser and WiFi credential theft, SAM/SYSTEM/SECURITY registry export, module delivery and execution, and multi-path persistence capabilities. In the dynamic sandbox it was observed copying itself to %TEMP%\svchost_<timestamp>.exe and launching the copy, which then deleted the scheduled task WindowsUpdateHelper. Combined static and dynamic evidence leads to a malicious verdict.

## Overview

| Item | Content |
|:--|:--|
| Family | **Dairinin** · aliases Dairinin Master Ultimate Agent, Dairinin Telegram RAT, Dairinin Stealer |
| Confidence | **medium** |
| Behavior class | rat · stealer · loader |
| Difficulty | medium |
| First seen | 2026-12-01 13:39:15 |
| Analysis method | dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Built-in Telegram RAT</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Steal browser passwords</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Export WiFi passwords</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1552.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Log keystrokes and clipboard</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Self-copy and launch a copy</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d` |
| MD5 | _not recorded_ |
| Size | 8,335,360 bytes (7.9 MB) |
| Type | PE · `exe` |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **8** were obtained statically and **2** through dynamic analysis.

### 1. Built-in Telegram remote control

`T1102` · confidence **high** · static

Hard-codes the Telegram bot token and chat_id, receives operator commands through getUpdates long polling, and uploads results and files with sendMessage/sendDocument/getFile, forming a command-and-control channel.

> **Evidence**: file offset 0x52ebe4 TELEGRAM_BOT_TOKEN=8078043214:AAF…; 0x51f7c0 TELEGRAM_CHAT_ID=7178597755; 0x52b92b getUpdates?offset=%d; 0x528809 sendDocument; 0x52ae8c getFile
> 
> **Source**: `ev-000026` · `ref:423cf21f4a`

### 2. Stealing browser passwords

`T1555.003` · confidence **high** · static

Reads Login Data and Local State from Chrome/Edge/Brave/Opera/UC/360/QQ and other browsers, obtains the master key via DPAPI and decrypts stored account passwords with AES-GCM; it also parses Firefox logins.json and IE credentials.

> **Evidence**: 0x52d78d "SELECT origin_url, username_value, password_value FROM logins"; functions main.decryptChromePasswordV10 / main.getChromeMasterKey / main.extractFirefoxPasswords / main.extractIECredentials; AES S-box @0x43b720
> 
> **Source**: `ev-000021` · `ev-000022` · `ev-000027`

### 3. Exporting WiFi passwords

`T1552.001` · confidence **medium** · static

Enumerates wireless profiles and exports plaintext WiFi passwords, writing them to wifi_passwords.txt and sending them back.

> **Evidence**: 0x519614 "wifi_passwords.txt"; function main.extractAndSendWiFiPasswords
> 
> **Source**: `ev-000027`

### 4. Logging keystrokes and clipboard

`T1056.001` · confidence **high** · static

Polls keyboard state to record key presses (including function keys and key combinations), continuously monitors clipboard content and the foreground window title, and packages and sends them back periodically.

> **Evidence**: functions main.keyloggerTask / main.logKeyPress / main.monitorClipboard; strings "[CAPSLOCK]" "[ALT+TAB]", GetForegroundWindow
> 
> **Source**: `ev-000027`

### 5. Screenshot exfiltration

`T1113` · confidence **high** · static

Captures the current screen via GDI to produce a PNG screenshot (screenshot_%s.png) and sends it through the bot API.

> **Evidence**: 0x518dd0 "screenshot_%s.png"; function main.takeAndSendScreenshot; structures BITMAPINFO/BITMAPINFOHEADER
> 
> **Source**: `ev-000027`

### 6. Multi-path persistence

`T1547.001` · confidence **high** · static

Achieves boot autostart through HKCU Run/RunOnce/Policies\Explorer\Run, a Startup-folder .lnk (created by VBScript), and scheduled task/service methods; task name WindowsUpdateHelper, service name WinUpdateSvc.

> **Evidence**: 0x52ae8c Run, 0x52bd5e RunOnce, 0x52e9e4 Policies\Explorer\Run, 0x518dc3 WindowsUpdate.lnk, 0x518e18 dairinin_task.xml, 0x519fb8 WindowsUpdateHelper, 0x5162ca WinUpdateSvc
> 
> **Source**: `ev-000027` · `ev-000026`

### 7. Delivering and executing modules

`T1105` · confidence **high** · static

Receives arbitrary files from Telegram (.exe/.jar/.py/.ps1/.vbs/.bat/.cmd), executing them temporarily on demand or saving them to ProgramData for persistent background running, with targeting by hostname/administrator and /modules management.

> **Evidence**: help text "MODULE UPLOAD GUIDE" "Saves to ProgramData" "Use /modules to list running"; functions main.downloadAndExecuteModule / main.executeTemporaryModule / main.executePersistentModule / main.checkRuntimeAvailable
> 
> **Source**: `ev-000027`

### 8. Self-copying and launching a copy

`T1036.005` · confidence **high** · dynamic

After running it copies itself to %TEMP%\svchost_<timestamp>.exe and immediately starts a new process from that copy, thereby masquerading as a system process and breaking away from the original drop location.

> **Evidence**: dynamic process timeline: PID 6232 created C:\Users\analyst\AppData\Local\Temp\svchost_1796143506.exe at 00:45:06.652, and the same-named copy process PID 3988 started at 00:45:06.808; static string 0x517352 "svchost_%d.exe"
> 
> **Source**: `ref:de00fd91eb` · `ev-000026`

### 9. Deleting the update scheduled task

`T1053.005` · confidence **high** · dynamic

The copy process executes schtasks /delete /tn WindowsUpdateHelper /f, removing the scheduled task named WindowsUpdateHelper; together with removePersistence/cleanupTraces in the code this can be judged as persistence maintenance and trace cleanup.

> **Evidence**: dynamic process timeline: PID 7588 executed "schtasks /delete /tn WindowsUpdateHelper /f" at 00:45:07.415; static 0x519fb8 "WindowsUpdateHelper"
> 
> **Source**: `ref:de00fd91eb` · `ev-000026`

### 10. Exporting system credential registry hives

`T1003.002` · confidence **medium** · static

Under administrator privileges it exports the SAM/SYSTEM/SECURITY registry hives (security.save/system.save) and has MiniDumpWriteDump calling capability, for offline extraction of local accounts and system keys.

> **Evidence**: 0x514c80 "hklm\sam", 0x5162ca "hklm\system", 0x517352 "hklm\security"; "security.save"/"system.save"; "MiniDumpWriteDump"; function main.extractAndSendWindowsCredentials
> 
> **Source**: `ev-000027`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the network-isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| telegram | `hxxps://api[.]telegram[.]org/bot8078043214:AAFuU4TN…/getUpdates` | 443 | c2 | static | ⏳ not observed |
| telegram | `hxxps://api[.]telegram[.]org/bot8078043214:AAFuU4TN…/sendDocument` | 443 | exfil | static | ⏳ not observed |

### Host

**Mutex**

- `dairinin_<suffix> (mutex prefix, file offset 0x5152ea)`

**Dropped paths**

- `%TEMP%\svchost_<unix timestamp>.exe (dynamically observed)`
- `%TEMP%\tmp_<pid>.exe`
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\WindowsUpdate.lnk`
- `%ProgramData%\ (persistence module save directory, help text "Saves to ProgramData")`

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`

**Service**

- `WinUpdateSvc (masqueraded description: Provides automatic updates for Windows components)`
- `UserUpdateSvc`

**Scheduled task**

- `WindowsUpdateHelper (schtasks /delete /tn WindowsUpdateHelper /f dynamically observed)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]telegram[.]org` | yes | static |
| `c2_port` | `443` | yes | static |
| `bot_token` | `8078043214:AAFuU4TN…` | yes | static |
| `chat_id` | `7178597755` | yes | static |
| `mutex` | `dairinin_<suffix>` | no | static |
| `install_path` | `%TEMP%\svchost_<unix timestamp>.exe; %ProgramData%\<module dir>` | no | static |
| `task_name` | `WindowsUpdateHelper` | no | static |
| `service_name` | `WinUpdateSvc` | no | static |
| `encryption_algo` | `AES-256-GCM + DPAPI (Chrome v10 credential decryption); the sample contains AES forward/inverse S-boxes` | no | static |
| `build_id` | `DR-834BD5-260216-KAGE-07D037` | no | static |
| `module_formats` | `exe,jar,py,ps1,vbs,bat,cmd` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not judge it as ransomware based only on AES constants: no file encryption or ransomware behavior was found; AES is used to decrypt browser-stored credentials.
- Do not claim this run successfully established a Telegram session: network monitoring did not record DNS/HTTP requests from this sample process to api[.]telegram[.]org, and the C2 is statically recovered and pending dynamic verification.
- Do not claim Run keys or services were created: no corresponding registry writes were observed in this run, only that the scheduled task WindowsUpdateHelper was deleted.
- Do not classify it as a worm: no self-propagation or lateral-movement code or behavior was found.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. No session to api[.]telegram[.]org was observed within the network-monitoring window; the C2 and bot credentials are only statically recovered and await dynamic verification when a controllable network is available.
2. No creation of Run keys, services, or scheduled tasks was observed; the persistence-write capability comes from code and strings and was not dynamically confirmed in this run; only the deletion of a scheduled task was observed.
3. Memory scanning found no process injection, module replacement, or IAT hooks, consistent with this version not exhibiting injection capability.
4. The licensing service of checkLicenseStatus/verifyLicenseActive and the exact semantics of build_id "DR-834BD5-260216-KAGE-07D037" could not be verified.
5. The dynamic run time was short and did not cover later stages such as Telegram command interaction, module delivery, and credential exfiltration.

## Evidence index

<details>
<summary>Expand 8 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and file size |
| `ev-000017` | String extraction | ASCII/UTF-16 strings and Go build information |
| `ev-000021` | Cryptographic constant identification | AES forward/inverse S-box constants |
| `ev-000026` | script | Telegram credentials, task/service/mutex strings and dynamic timeline extraction |
| `ev-000027` | script | Credential-theft, keyboard/mouse/screenshot, persistence, module-loading functions and string inventory |
| `ref:de00fd91eb` | dynamic-sandbox | Process timeline of self-copy to svchost_<ts>.exe, launching the copy, deleting the WindowsUpdateHelper task |
| `telemetry:e3df475b` | Dynamic telemetry | Dynamic telemetry recorded: 112 process/file events from monitoring components; 1 ETW short-lived process event; 22 tool/system noise items filtered |
| `etw:e3df475b:6232` | Process event monitoring | Short-lived process event: e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d.exe (pid 6232; MD5=4F7A1166BF53EB9F608D5007B42F48C5,SHA256=E3DF475B46B4884A91AAA167AA14BC9F8ABB77000F316CD6EB151D2A9FA4002D,IMPHASH=8BB9CB7DF4E43DD981F69DFE2A1C8A6A) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
