---
title: "Malware Sample Analysis: QANAKIRAT (PE · exe · 5acb73a6)"
published: 2026-12-01
draft: false
description: "Malicious (medium confidence): QANAKIRAT · stealer/spyware · difficulty medium · dynamic sandbox + static decompilation"
tags: ["QANAKIRAT","stealer","spyware","PE"]
family: "QANAKIRAT"
behaviors: ["stealer","spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-QANAKIRAT-5acb73a6"
---

> [!WARNING]
> **Verdict: Malicious** · Family **QANAKIRAT** · Confidence **medium**
> 
> Aliases: QANAKIRAT Stealer, QANAKIRAT V1.5
> 
> Decompilation confirms the program embeds complete browser/game-platform credential theft, keylogging, screen and webcam capture, Discord Webhook exfiltration, and lock-screen functionality; the sample process executed successfully in the sandbox, and its exfiltration templates and Roblox Cookie query statements are visible in runtime memory. Both functionality and intent point directly to credential theft and disruptive harassment, not legitimate software.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **QANAKIRAT** · aliases QANAKIRAT Stealer, QANAKIRAT V1.5 |
| Confidence | **medium** |
| Behavior class | stealer · spyware |
| Difficulty | medium |
| First seen | 2026-12-01 13:39:13 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Request admin rights</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1548.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Write boot autostart</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Install input hooks</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Disable Task Manager</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Runs in sandbox</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b` |
| MD5 | _not recorded_ |
| Size | 3,026,944 bytes (2.9 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**14** behaviors in total, each with evidence attached; **12** are statically obtained and **2** obtained through dynamic analysis.

### 1. Request administrator privileges

`T1548.002` · Confidence **high** · Static

At startup it checks whether the current process belongs to the Administrators group (BUILTIN\Administrators); if not, it relaunches itself with ShellExecuteExW using the runas verb and exits, attempting to complete privilege escalation.

> **Evidence**: 0x14000259e: ShellExecuteExW(lpVerb=L"runas", lpFile=self path); 0x1400024dd: AllocateAndInitializeSid/CheckTokenMembership checks the Administrators group
> 
> **Source**: `ev-000040` · `ev-000038`

### 2. Write boot autostart

`T1547.001` · Confidence **high** · Static

Writes its own path to the SystemUpdate value under HKCU\Software\Microsoft\Windows\CurrentVersion\Run, and calls schtasks to create a scheduled task named SystemUpdate that runs at logon with highest privileges.

> **Evidence**: 0x140008359: RegSetValueExW(...,L"SystemUpdate",...,local_2a8) and _wsystem("schtasks /create /tn \"SystemUpdate\" /tr ... /sc onlogon /rl highest /f")
> 
> **Source**: `ev-000033`

### 3. Install keyboard/mouse hooks

`T1056.001` · Confidence **high** · Static

In a worker thread it calls SetWindowsHookExW to install WH_KEYBOARD_LL(13) and WH_MOUSE_LL(14) global hooks and enters the message loop; a watchdog thread checks every 2 seconds and reinstalls the hooks when they are lost.

> **Evidence**: 0x1400018a3: SetWindowsHookExW(0xd,...)/SetWindowsHookExW(0xe,...); 0x1400019cd: CreateThread reinstalls after hook loss
> 
> **Source**: `ev-000036` · `ev-000037`

### 4. Disable Task Manager

`T1562.001` · Confidence **high** · Static

Sets the DisableTaskMgr and DisableCMD policy values to 1, and enumerates processes to terminate taskmgr.exe, cmd.exe, powershell.exe; it is called in the same initialization chain as the function that disables Defender.

> **Evidence**: 0x140006985: RegSetValueExW(DisableTaskMgr=1)/(DisableCMD=1), Process32FirstW/_wcsicmp/OpenProcess/TerminateProcess; 0x14000833c call chain
> 
> **Source**: `ev-000045` · `ev-000030`

### 5. Disable Defender and recovery

`T1562.001` · Confidence **high** · Static

Executes sc stop/config WinDefend to disable the antivirus service, opens HKLM\SOFTWARE\Policies\Microsoft\Windows Defender and writes DisableAntiSpyware, and runs bcdedit /set {default} recoveryenabled No to disable system recovery.

> **Evidence**: 0x140006bff: system("sc stop WinDefend ..."), RegSetValueExW(DisableAntiSpyware), system("bcdedit /set {default} recoveryenabled No ...")
> 
> **Source**: `ev-000032`

### 6. Loop-disable keyboard driver

`T1562.001` · Confidence **high** · Static

A dedicated thread every 5 seconds repeatedly executes sc stop i8042prt and sc config i8042prt start= disabled, attempting to persistently disable the PS/2 keyboard driver.

> **Evidence**: 0x140001a94: do{ system("sc stop i8042prt >nul 2>&1"); system("sc config i8042prt start= disabled >nul 2>&1"); Sleep(5000);}while(true)
> 
> **Source**: `ev-000029`

### 7. Steal Roblox Cookie

`T1539` · Confidence **high** · Static

Locates the Cookies SQLite database of Chrome/Edge/Brave, copies it to a temporary path, then uses sqlite3 to query encrypted_value where name='ROBLOSECURITY', adds it to the exfiltration data after local decryption, and deletes the temporary database copy.

> **Evidence**: 0x14000444a: sqlite3_prepare_v2("SELECT encrypted_value FROM cookies WHERE name='ROBLOSECURITY'"), sqlite3_step/column_blob, DeleteFileW(temporary Cookies copy)
> 
> **Source**: `ev-000042`

### 8. Decrypt platform tokens

`T1555.003` · Confidence **high** · Static

Reads the Local Storage leveldb of Discord, Discord PTB/Canary and Chrome/Edge/Brave/Opera, parses encrypted_key in Local State and calls CryptUnprotectData to decrypt; it also reads accessToken/token from accounts.json/auth.json of Minecraft launchers.

> **Evidence**: 0x140004ac7: CryptStringToBinaryA + CryptUnprotectData processes "encrypted_key"; 0x140005e84: parses "accessToken"/"token" of .minecraft/.sklauncher/.tlauncher
> 
> **Source**: `ev-000051` · `ev-000052`

### 9. Screenshot and webcam capture

`T1113` · Confidence **high** · Static

Uses GDI BitBlt/GetDIBits to capture the full screen and write infz_shot.bmp; uses Media Foundation to enumerate the first camera, capture a frame at 640x480 and write infz_web.bmp, then exfiltrates both images as attachments and deletes the local files.

> **Evidence**: 0x140003504: GetDC/CreateCompatibleBitmap/BitBlt/GetDIBits writes BMP; 0x14000390c: MFEnumDeviceSources/MFCreateSourceReaderFromMediaSource/640x480; 0x140007c52 calls both and builds files[0]
> 
> **Source**: `ev-000047` · `ev-000048` · `ev-000044`

### 10. Discord exfiltration

`T1041` · Confidence **high** · Static

Obtains the public IP via api[.]ipify[.]org, assembles the IP, Roblox Cookie, Discord Token, Minecraft Token, login-data presence etc. into a Discord embed JSON, and sends it together with the screenshot/webcam BMPs to the embedded Webhook as multipart/form-data.

> **Evidence**: 0x140007c52: assembles files[0] and payload_json, calls the upload function; 0x1400031b0: InternetOpenUrlW(L"hxxp://api[.]ipify[.]org"); 0x14000a506: Webhook URL initialization
> 
> **Source**: `ev-000044` · `ev-000049` · `ev-000031`

### 11. Lock full-screen window

`T1491.001` · Confidence **high** · Static

Creates a full-screen black window with class name INFZ_LOCK, draws the Turkish slogans "Bidaha Kimseye guvenme" and "herkes seni izliyor", and blocks Alt+Tab/Esc and other keys; another thread repeatedly calls ShellExecuteW to open a YouTube link and brings the lock-screen window to the foreground.

> **Evidence**: 0x140008359: RegisterClassW(L"INFZ_LOCK")/CreateWindowExW/ShowWindow; 0x140007694: WM_PAINT draws the slogans and intercepts keys; 0x140007b75: ShellExecuteW(YouTube) + SetForegroundWindow
> 
> **Source**: `ev-000033` · `ev-000039` · `ev-000035`

### 12. Write junk files

`T1499` · Confidence **medium** · Static

In the desktop directory it loops creating INFZ_<n>.dat and MASAUSTU_<n>.dat with random data, forming a large number of junk files (the function name FastFileSpam also appears in RTTI).

> **Evidence**: 0x140006cbe: concatenates L"INFZ_" + index + L".dat" and writes in a loop; 0x140006fa0: concatenates L"\\MASAUSTU_" + index + L".dat"
> 
> **Source**: `ev-000043` · `ev-000050`

### 13. Runs persistently in the sandbox

`T1204.002` · Confidence **high** · Dynamic

After being launched by the dropper in the isolated Windows sandbox, the sample keeps running for more than two minutes and is captured by two memory dumps; the process image and modules load normally, indicating its main logic has entered the execution phase.

> **Evidence**: Dynamic timeline: pid 7964 appears at 02:54:00 and stays alive until collection ends; ETW process-creation event records the same PID and sample SHA256; two memory dumps at t0/t3
> 
> **Source**: `ref:96e9eaf9f6` · `ref:f1ccb62b7b` · `ref:6a776e14b4`

### 14. Load stealing config at runtime

`T1555.003` · Confidence **high** · Dynamic

The runtime memory dump directly yields the Webhook address, the ROBLOSECURITY query statement, SystemUpdate and QANAKIRAT message templates, proving that the stealing and exfiltration configuration has been initialized inside the process.

> **Evidence**: sample.t0.dmp offset around 0x2620c8 is the Roblox Cookie query statement, at 0x2620xx are QANAKIRAT templates, discord[.]com, api[.]ipify[.]org, SystemUpdate; meanwhile mf.dll/MFReadWrite/mfplat/wininet/crypt32/gdi32 are loaded
> 
> **Source**: `ref:0f91293353` · `ref:e186b75134` · `ref:474f578f9d`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: The above addresses were obtained from static analysis; no successful connection or session was observed under the isolated analysis network, and the real C2's response and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/1572239111694196796/UMFTrAcxFAves45WSfhd08l-fgewMKirH4j8dwAxjuAfqp_kMithPoe8vPOkOJTOoUtb` | 443 | exfil | static | ⏳ not observed |

### Host

**Drop paths**

- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cookies`
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data`
- `%APPDATA%\discord\Local Storage\leveldb`
- `%APPDATA%\discordptb\Local Storage\leveldb`
- `%APPDATA%\discordcanary\Local Storage\leveldb`
- `%APPDATA%\.minecraft\launcher_accounts.json`
- `%APPDATA%\.sklauncher\accounts.json`
- `%APPDATA%\.tlauncher\accounts.json`
- `%USERPROFILE%\Desktop\infz_shot.bmp`
- `%USERPROFILE%\Desktop\infz_web.bmp`
- `%USERPROFILE%\Desktop\INFZ_<n>.dat`
- `%USERPROFILE%\Desktop\MASAUSTU_<n>.dat`

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemUpdate`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr`
- `HKCU\Software\Policies\Microsoft\Windows\System\DisableCMD`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`

**Services**

- `WinDefend (sc stop / start= disabled)`
- `i8042prt (sc stop / start= disabled, looped)`

**Scheduled tasks**

- `SystemUpdate (onlogon, highest privileges)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `discord[.]com/api/webhooks/1572239111694196796/UMFTrAcxFAves45WSfhd08l-fgewMKirH4j8dwAxjuAfqp_kMithPoe8vPOkOJTOoUtb` | yes | static |
| `exfil_transport` | `Discord Webhook multipart/form-data: payload_json + data.bin` | yes | static |
| `ip_lookup_url` | `hxxp://api[.]ipify[.]org` | no | static |
| `persistence_name` | `SystemUpdate` | yes | static |
| `install_path` | `HKCU Run key and scheduled task both point to the sample's own path` | yes | static |
| `encryption_algo` | `Windows DPAPI (CryptUnprotectData) decrypts Chromium Local State and Discord tokens` | yes | static |
| `locker_window_class` | `INFZ_LOCK` | no | static |
| `campaign_id` | `QANAKIRAT V1.5` | no | static |
| `webcam_capture` | `Media Foundation enumerates cameras, captures 640x480 BMP` | no | static |
| `screenshot_format` | `GDI BitBlt/GetDIBits full-screen BMP` | no | static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; please note them when citing this report.

- Do not classify it as ransomware: the sample does not encrypt user files, and no ransom note or ransom demand appears; lock screen and junk-file creation are not equivalent to ransomware.
- Do not claim that a successful C2 callback or persistence landing was observed: no Discord/ipify network session was captured within the sandbox observation window, and no actual write of the SystemUpdate autostart entry or scheduled task appears in telemetry.
- Do not describe it as a backdoor/APT with remote-control capability: there is no command delivery, remote shell, or module-loading channel in the code; the core capabilities are credential theft, surveillance, and lock-screen harassment.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. No DNS/HTTP session for discord[.]com or api[.]ipify[.]org was captured within the sandbox observation window; the Webhook's actual reachability and successful callback could not be confirmed at runtime, so the C2 entry is recorded per static evidence and marked pending dynamic verification.
2. Runtime registry/scheduled-task telemetry did not show the SystemUpdate write, possibly because UAC elevation did not complete or the sample did not reach the persistence branch within the collection window; the persistence conclusion comes from decompilation rather than dynamic observation.
3. The virtualized environment has no available camera; the Media Foundation capture path could not produce an actual image, so camera-related behavior is supported only by code paths and runtime module loading.
4. No actual artifacts of the browser database theft path were seen (the sandbox user directory lacks the corresponding Cookie/Login Data files); the SQLite query and DPAPI decryption are confirmed by decompilation.
5. The sample is a single self-contained PE with no extractable second-stage payload found; the 1.7 MB JPEG in the resource section is used only as the lock-screen background image.

## Evidence Index

<details>
<summary>Expand 31 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and file size 3,026,944 bytes |
| `ev-000002` | scan.imphash | imphash=9a59dab3e74f03d3d5cea0a71f996980 |
| `ev-000003` | Sample triage | 21 sections, .rsrc entropy 7.952, no packer signals; imports sqlite3/WinINET/MF/GDI etc. |
| `ev-000024` | String extraction | String scan (ASCII/UTF-16) and flag hits = 0 |
| `ev-000031` | decompile.ghidra | 0x14000a506 initializes the Webhook, YouTube and slogan strings |
| `ev-000032` | decompile.ghidra | 0x140006bff disables WinDefend, writes DisableAntiSpyware, turns off recovery |
| `ev-000033` | decompile.ghidra | 0x140008359 writes the Run key/scheduled task, starts threads, creates the INFZ_LOCK window |
| `ev-000035` | decompile.ghidra | 0x140007b75 loops opening YouTube and brings the lock-screen window to front |
| `ev-000036` | decompile.ghidra | 0x1400018a3 installs WH_KEYBOARD_LL/WH_MOUSE_LL global hooks |
| `ev-000039` | decompile.ghidra | 0x140007694 full-screen slogan drawing and key interception |
| `ev-000040` | decompile.ghidra | 0x14000259e relaunches itself with runas to request administrator privileges |
| `ev-000042` | decompile.ghidra | 0x14000444a SQLite query for ROBLOSECURITY and deletes the temporary database |
| `ev-000043` | decompile.ghidra | 0x140006cbe loops creating INFZ_<n>.dat |
| `ev-000044` | decompile.ghidra | 0x140007c52 aggregates screenshot/webcam/Cookies/tokens and exfiltrates them as files[0] |
| `ev-000045` | decompile.ghidra | 0x140006985 writes DisableTaskMgr/DisableCMD and terminates system tool processes |
| `ev-000047` | decompile.ghidra | 0x140003504 GDI full-screen screenshot written to BMP |
| `ev-000048` | decompile.ghidra | 0x14000390c Media Foundation camera capture 640x480 BMP |
| `ev-000049` | decompile.ghidra | 0x1400031b0 accesses api[.]ipify[.]org to obtain the public IP |
| `ev-000050` | decompile.ghidra | 0x140006fa0 loops creating MASAUSTU_<n>.dat |
| `ev-000051` | decompile.ghidra | 0x140004ac7 parses leveldb/Local State and decrypts Discord tokens with CryptUnprotectData |
| `ev-000052` | decompile.ghidra | 0x140005e84 reads accessToken/token of Minecraft launchers |
| `ref:96e9eaf9f6` | Dynamic analysis platform | Sandbox delivery: pid 7964 starts, two memory dumps, timeline/network/telemetry packaged |
| `ref:f1ccb62b7b` | Dynamic analysis platform | watch_timeline.json: first seen 02:54:00, alive until 02:56:21, 6 files dumped |
| `ref:6a776e14b4` | Dynamic analysis platform | etw_events.jsonl: sample PID 7964 process-creation event, includes the sample hash |
| `ref:474f578f9d` | Dynamic analysis platform | Memory scan report: loads mf.dll/MFReadWrite/mfplat/wininet/crypt32/gdi32, no injection/hook anomalies |
| `ref:0155b6c8fe` | Dynamic analysis platform | Telemetry diff: no new Run key, no SystemUpdate scheduled task, only the analysis tool's own service/certificate changes |
| `ref:12b3265e95` | Dynamic analysis platform | Network monitoring log: no discord[.]com/api[.]ipify[.]org requests, only system update/certificate check traffic |
| `ref:0f91293353` | Dynamic analysis platform | Memory dump strings: QANAKIRAT, discord, api[.]ipify[.]org, SystemUpdate, schtasks, ROBLOSECURITY all present |
| `ref:e186b75134` | Dynamic analysis platform | Memory dump offset 0x2620c8 hits the Roblox Cookie query statement |
| `telemetry:5acb73a6` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 109; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:5acb73a6:7964` | Process event monitoring | Short-lived process event: 5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b.exe (pid 7964; MD5=FAB7979462C09AFF89237040F181D2CA,SHA256=5ACB73A6BA0EDDAA69E3B0138FFDE6917D830E063F7458D2EB4BB1E7CE0E584B,IMPHASH=9A59DAB3E74F03D3D5CEA0A71F996980) |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
