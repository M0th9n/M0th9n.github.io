---
title: "Malware Sample Analysis: DarkCloud (PE · exe · 8f558e3d)"
listTitle: "DarkCloud · 8f558e3d"
published: 2026-12-03
draft: false
description: "Malicious (high confidence): DarkCloud · stealer/spyware · difficulty medium · dynamic sandbox + static decompilation"
tags: ["DarkCloud", "stealer", "spyware", "PE"]
family: "DarkCloud"
behaviors: ["stealer", "spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-DarkCloud-8f558e3d"
---

> [!WARNING]
> **Verdict: Malicious** · Family **DarkCloud** · Confidence **High**
> 
> Aliases: DarkCloud Stealer, DARKCLOUD V5.0
> 
> This sample is an information stealer written in VB6 that attests its family via the embedded marker string "Agent: DARKCLOUD V5.0". Static evidence shows complete browser/email/FTP credential and credit-card collection logic, Chrome app-bound key decryption logic, keyboard and clipboard logging, plus multiple exfiltration channels over Telegram/SMTP/HTTP/FTP and RunOnce persistence; in the dynamic sandbox the main process actually launched and loaded the VB6 runtime, winsqlite3.dll and the scripting runtime, confirming that it is an executable stealer rather than a purely static sample.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **DarkCloud** · Aliases DarkCloud Stealer, DARKCLOUD V5.0 |
| Confidence | **High** |
| Behavior classes | stealer · spyware |
| Difficulty | medium |
| First seen | 2026-12-02 06:40:39 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8f558e3d79410873e815b13b37cbd109073486be1110d8b27e8c1c13462e4087/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Steal browser login credentials</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Collect credit card and payment card numbers</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decrypt Chrome encryption key</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Steal email and FTP credentials</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Launch as VB6 GUI process</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `8f558e3d79410873e815b13b37cbd109073486be1110d8b27e8c1c13462e4087` |
| MD5 | _Not recorded_ |
| Size | 507,904 bytes (496.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `a16a53780a794c19fd0a0cf427b95985` |
| TLSH | `T13BB47C53EBA0A01DF0A3C8F1ADB9A1572925BD3516A5EC2BB3415F1836345D3A8F072F` |
| Compile time | 2026-07-27 12:11:13 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.86 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **9** are available statically and **2** were obtained through dynamic analysis.

### 1. Steal browser login credentials

`T1555.003` · Confidence **High** · Static

Enumerates dozens of browser profile directories such as Chrome/Brave/Edge/Firefox, reads Login Data, logins.json and key4.db, and executes SELECT origin_url, username_value, password_value FROM logins and moz_logins queries.

> **Evidence**: offset 0x44cb8: SELECT origin_url, username_value, password_value FROM logins; 0x458a0/0x45974: Firefox Profiles/logins.json/key4.db and moz_logins; 0x497b4-0x49fcc browser path list
> 
> **Source**: `ref:16d343e04a` · `ref:836f16ce57` · `ref:5a26d546bb`

### 2. Collect credit card and payment card numbers

`T1555.003` · Confidence **High** · Static

Queries the credit_cards table and matches card_number against regular expressions for Visa/Mastercard/Amex/UnionPay, extracting cardholder name, expiry date and encrypted card number.

> **Evidence**: offset 0x44d70: SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards; 0x45080-0x45834 payment card regex table
> 
> **Source**: `ref:16d343e04a` · `ref:836f16ce57`

### 3. Decrypt Chrome encryption key

`T1140` · Confidence **High** · Static

The embedded ConsoleApplication1 component and an elevation VBScript read app_bound_encrypted_key from Local State, call BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptDecrypt to derive the key that can decrypt browser passwords, and write it to C:\Users\Public\EncKey.

> **Evidence**: offset 0x46ec0/0x46f14: C:\\Users\\Public\\EncKey, app_bound_encrypted_key; 0x46f48/0x46f94: strEncodedData.txt/.vbs; embedded PE at offset 0x2cb5b imports BCrypt-related APIs and contains the PDB ConsoleApplication1.pdb
> 
> **Source**: `ref:16d343e04a` · `ref:836f16ce57` · `ref:af7f1a6ae8` · `ref:9f6ae68a95`

### 4. Steal email and FTP credentials

`T1555` · Confidence **High** · Static

Reads the Outlook Profile registry, Foxmail Account.rec0/Accounts.tdat, Thunderbird global-messages-db.sqlite, 163 MailMaster contacts.db, eM Client conversations.dat, and the site configurations of FileZilla/WinSCP/CoreFTP.

> **Evidence**: offset 0x439dc-0x443ac: Outlook/Foxmail/CoreFTP registry and configuration files; 0x4a594-0x4a978: global-messages-db.sqlite/contacts.db/conversations.dat and SELECT identities/messagesText_content/LocalContact
> 
> **Source**: `ref:16d343e04a` · `ref:836f16ce57` · `ref:5a26d546bb`

### 5. Log keyboard, clipboard and desktop

`T1056.001` · Confidence **High** · Static

Records keystrokes via GetAsyncKeyState/GetKeyboardData, polls the clipboard and tags its content with [CLIPBOARD], reads the foreground window title and captures the screen.

> **Evidence**: offset 0x271976/0x272068: GetAsyncKeyState, GetKeyboardData; 0x273324/0x273356: [CLIPBOARD]<< and >>[CLIPBOARD]; 0x272880/0x272592: GetWindowTextA/GetDesktopWindow; 0x270500: ScreenCapture
> 
> **Source**: `ref:836f16ce57` · `ref:16d343e04a`

### 6. Exfiltrate stolen data over multiple channels

`T1041` · Confidence **High** · Static

Packs the collected results into a ZIP and sends them to a remote server preferentially via Telegram Bot sendDocument, CDO.Message SMTP, HTTP multipart upload and WinINet FTP upload.

> **Evidence**: offset 0x4aef4: hxxps://api[.]telegram[.]org/bot + 0x4b128 /sendDocument?chat_id=; 0x4ad24: CDO.Message + 0x4ae60 smtpserver; 0x4ac3c: multipart/form-data upload; 0x273608/0x273528: FtpFindFirstFileA/FtpSetCurrentDirectoryA
> 
> **Source**: `ref:16d343e04a` · `ref:836f16ce57` · `ref:5a26d546bb`

### 7. Write RunOnce persistence

`T1547.001` · Confidence **Medium** · Static

Copies itself to %TEMP%\Microsoft\Windows\Templates\ and writes HKCU RunOnce under the value name *RD_, then cleans up the release directory with @RD /S /Q.

> **Evidence**: offset 0x497dc: HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\*RD_; 0x498cc/0x4988c: RegWrite, @TITLE Removing, @RD /S /Q; 0x47dd4: \Microsoft\Windows\Templates\
> 
> **Source**: `ref:16d343e04a` · `ref:5a26d546bb`

### 8. VBScript elevation executes decryption

`T1059.005` · Confidence **High** · Static

Drops and runs a VBScript containing many junk variables and JUNKCODE markers, re-enters with administrator privileges via the ShellExecute runas parameter, then uses ADODB.Stream/MSXML2/DOMDocument to perform binary read/write and Base64 conversion.

> **Evidence**: offset 0x48534: If Not WScript.Arguments.Named.Exists("elevated") Then; 0x48634: ShellExecute ... runas; 0x47e28/0x47a54: ADODB.Stream, MSXML2.DOMDocument; 0x470cc-0x484fc: JUNKCODE obfuscated variables
> 
> **Source**: `ref:16d343e04a` · `ref:5a26d546bb`

### 9. Embedded PE components pending release

`T1027` · Confidence **High** · Static

The main program's .text embeds two 32-bit PEs: a UPX-packed component at offset 0x43cc (165376 bytes) and an unpacked console component at offset 0x2cb5b (82944 bytes), and references release paths for vbsqlite3.dll/winsqlite3.dll.

> **Evidence**: offset 0x43cc UPX0/UPX1/.rsrc (entropy 7.92); offset 0x2cb5b five-section PE importing CoCreateInstance/SHGetKnownFolderPath and containing ConsoleApplication1.pdb; 0x47fe0/0x47a10/0x481cc: \vbsqlite3.dll, SysWOW64\winsqlite3.dll
> 
> **Source**: `ref:588b4c34a7` · `ref:af7f1a6ae8` · `ref:9f6ae68a95` · `ref:5a26d546bb`

### 10. Launch as a VB6 GUI process

`T1005` · Confidence **High** · Dynamic

In the dynamic sandbox the sample launched as a 32-bit VB6 GUI process (PID 1268), loading MSVBVM60.DLL, winsqlite3.dll and scrrun.dll, confirming that SQLite collection and the scripting runtime were actually loaded.

> **Evidence**: dynamic timeline: PID 1268 first appeared at 03:01:57 with the sample's own image; memory forensics scanned MSVBVM60.DLL, winsqlite3.dll, scrrun.dll, version.dll, bcryptPrimitives.dll
> 
> **Source**: `ref:afb9001f9e` · `ref:e39500741f`

### 11. Silent wait for interaction at runtime

`T1204.002` · Confidence **Medium** · Dynamic

Within the observation window the sample kept only a single process, spawned no child processes, injected into no other process, and made no DNS/HTTP/FTP/SMTP requests toward the network monitoring component targeting its own configuration domains, indicating the exfiltration logic requires form interaction or timed-condition triggers.

> **Evidence**: dynamic timeline candidate_count=1, dumped_pids empty; suspicious memory-forensics items 0; network monitoring logs contain no requests from sample PID 1268 or to mail[.]trimnt[.]com/showip[.]net/api[.]telegram[.]org
> 
> **Source**: `ref:afb9001f9e` · `ref:e39500741f` · `ref:68cc978305`


## IOC (Defanged)

### Network

> Grading basis: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| telegram | `hxxps://api[.]telegram[.]org/bot<Token>/sendDocument?chat_id=<ChatID>` | 443 | exfil | Static | ⏳ Not observed |
| smtp | `mail[.]trimnt[.]com` | - | exfil | Static | ⏳ Not observed |
| http | `ftp://mail[.]trimnt[.]com` | 21 | exfil | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Dropped paths**

- `%TEMP%\Microsoft\Windows\Templates\` (high confidence)
- `%PUBLIC%\EncKey` (high confidence)
- `%PUBLIC%\strEncodedData.txt` (high confidence)
- `%PUBLIC%\strEncodedData.vbs` (high confidence)
- `%PUBLIC%\Libraries\vbsqlite3.dll` (high confidence)
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data` (context)
- `%APPDATA%\Mozilla\Firefox\Profiles\logins.json` (context)
- `%APPDATA%\Thunderbird\Profiles\` (context)
- `%APPDATA%\Netease\MailMaster\data\contacts.db` (context)
- `%APPDATA%\eM Client\` (context)

**Registry**

- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_` (high confidence)
- `HKLM\SOFTWARE\Classes\Foxmail.url.mailto\Shell\open\command\` (high confidence)
- `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\` (high confidence)
- `HKCU\Software\FTPWare\COREFTP\Sites\` (high confidence)
- `HKCU\Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `family_marker` | `Agent: DARKCLOUD V5.0` | Yes | Static |
| `c2_hosts` | `mail[.]trimnt[.]com; api[.]telegram[.]org` | Yes | Static |
| `c2_port` | `21 (FTP); 465 (SMTP SSL, determined by configuration); 443 (Telegram)` | Yes | Static |
| `c2_uri` | `hxxps://api[.]telegram[.]org/bot<Token>/sendDocument?chat_id=<ChatID>` | Yes | Static |
| `ftp_user` | `D2@trimnt[.]com / D@trimnt[.]com` | No | Static |
| `ftp_pass` | `haDgAlL&/L7fqNQP` | No | Static |
| `bot_token` | `Unresolved (template field @StrBotToken, injected at runtime)` | No | Static |
| `chat_id` | `Unresolved (template field @ChatID, injected at runtime)` | No | Static |
| `gate_url` | `Unresolved (template field @GateUrl, injected at runtime)` | No | Static |
| `install_path` | `%TEMP%\Microsoft\Windows\Templates\` | No | Static |
| `persistence` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_` | No | Static |
| `encryption_algo` | `BCrypt AES-GCM (Chrome app-bound key) + DPAPI CryptUnprotectData + 3DES/HMAC-SHA1 (Firefox)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://api[.]telegram[.]org/bot<Token>/sendDocument?chat_id=<ChatID>`, `mail[.]trimnt[.]com`, `ftp://mail[.]trimnt[.]com` (ports 443, 21); use DNS/proxy logs to retro-hunt historical resolutions and connections to the same targets.
- **Host side**: investigate the creation/writes of `%TEMP%\Microsoft\Windows\Templates\`, `%PUBLIC%\EncKey`, `%PUBLIC%\strEncodedData.txt` and their parent process chains, to confirm whether these are the sample's drop or persistence locations.
- **Persistence check**: check the registry `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_` and `HKLM\SOFTWARE\Classes\Foxmail.url.mailto\Shell\open\command\`, and compare them against the host's service/scheduled task baseline.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules need validation in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware or a wiper: the sample only reads and exfiltrates credentials/data, and no behavior that encrypts or destroys user files was found.
- Do not assert service-, driver- or scheduled-task-level persistence: statically only the HKCU RunOnce entry and a copy in the Templates directory are seen, and dynamic telemetry observed no new Run keys either.
- Do not treat mail[.]trimnt[.]com as a confirmed online active C2: there was no successful request or response within the observation window, and the domain comes only from static strings and template configuration.
- Do not claim the sample completed data exfiltration in the sandbox: no network sending after credential files were read was observed, and no complete exfiltration session was captured.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. During the dynamic observation window the sample process initiated no DNS/HTTP/FTP/SMTP sessions and network monitoring saw no sample-related requests, so the c2/config were both recovered statically and retain pending_dynamic_verify.
2. No data flow of a credential database being read or exfiltrated was observed; the Telegram Bot Token, ChatID and GateUrl are template placeholders in the sample, and the actual operational configuration could not be resolved.
3. The embedded UPX component was not unpacked, so its full exports and runtime purpose are unconfirmed; the actual dropping of vbsqlite3.dll was not observed in the sandbox.
4. The telemetry baseline/collected Run keys are consistent, and no RunOnce write was observed; persistence and file dropping are both static code paths.
5. The sample is a GUI form application, and the sandbox's automated detonation performed no click interaction, so behaviors such as keylogging, credential collection and packaged exfiltration were not dynamically reproduced.

## Evidence Index

<details>
<summary>Expand 16 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | Confirmed sha256/md5/imphash match the sample |
| `ev-000004` | scan.entropy | .text entropy 6.863, .data/.rsrc normal, no whole-file packing characteristics |
| `ref:dcb157421d` | PE structure parsing | 32-bit PE, only 3 sections, entry RVA 0x4280, imports only MSVBVM60.DLL |
| `ref:4326a77529` | Import table parsing | 221 MSVBVM60 imports, confirming a native VB6 program |
| `ref:16d343e04a` | String extraction | Extracted Agent: DARKCLOUD V5.0, browser/email/FTP collection, Telegram/SMTP/FTP exfiltration and persistence strings |
| `ref:836f16ce57` | String extraction | Extracted capability-related APIs and strings such as BCrypt/DPAPI/keyboard/clipboard/screen capture/WinINet FTP |
| `ev-000020` | evidence.record | Script extracted the two embedded PEs and organized configuration and behavior strings |
| `ref:588b4c34a7` | unpack.detect | Component at offset 0x43cc judged as UPX-packed (confidence 0.9) |
| `ref:af7f1a6ae8` | PE structure parsing | Decoded the structure of the embedded ConsoleApplication1 component |
| `ref:9f6ae68a95` | Import table parsing | Embedded component imports APIs such as BCrypt/COM/SHGetKnownFolderPath |
| `ref:afb9001f9e` | Dynamic analysis platform | Real sandbox detonation: PID 1268 launched; timeline, 6 memory dumps and network monitoring artifacts captured |
| `ref:e39500741f` | Dynamic analysis platform | Timeline and memory forensics: MSVBVM60/winsqlite3/scrrun loaded, no suspicious injection |
| `ref:68cc978305` | Dynamic analysis platform | No sample-related requests in network monitoring logs |
| `ref:daec1240d8` | Dynamic analysis platform | Telemetry baseline/collected Run keys consistent, no persistence writes observed |
| `telemetry:8f558e3d` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 116; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:8f558e3d:1268` | Process event monitoring | Short-lived process event: 8f558e3d79410873e815b13b37cbd109073486be1110d8b27e8c1c13462e4087.exe (pid 1268; MD5=B1B83D92B33CFA0E8B13324AD192416F,SHA256=8F558E3D79410873E815B13B37CBD109073486BE1110D8B27E8C1C13462E4087,IMPHASH=A16A53780A794C19FD0A0CF427B95985) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
