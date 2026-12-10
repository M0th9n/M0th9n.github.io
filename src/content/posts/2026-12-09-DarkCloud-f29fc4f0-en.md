---
title: "Malware Sample Analysis: DarkCloud (PE · exe · f29fc4f0)"
listTitle: "DarkCloud · f29fc4f0"
published: 2026-12-09
draft: false
description: "Malicious (confidence high): DarkCloud · stealer/dropper · difficulty medium · static decompilation (dynamic execution produced no runtime behavior)"
tags: ["DarkCloud", "stealer", "dropper", "PE"]
family: "DarkCloud"
behaviors: ["stealer", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution produced no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-DarkCloud-f29fc4f0"
---

> [!WARNING]
> **Verdict: Malicious** · Family **DarkCloud** · Confidence **High**
> 
> Aliases: DARKCLOUD V5.0, DarkCloud Stealer, DCS
> 
> This sample is an information stealer written in VB6: it has built-in Chromium/Firefox browser Login Data, Cookies, and credit-card table queries, reads Outlook/Foxmail/FileZilla/WinSCP/CoreFTP/Pidgin and other client configurations, and has keystroke logging and screen-capture calls; it packages the stolen data and exfiltrates in the order SMTP(587/SSL) → HTTP/FTP upload → Telegram sendDocument; it also embeds a UPX-compressed VBSQLite3.dll and a Chrome decryption helper. The program carries the built-in family marker "Agent: DARKCLOUD V5.0". Multiple behaviors are directly confirmed by decompiled pseudocode (CDO mail sending, FTP/HTTP fallback, Telegram document upload), judged malicious with high confidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **DarkCloud** · aliases DARKCLOUD V5.0, DarkCloud Stealer, DCS |
| Confidence | **High** |
| Behavior class | stealer · dropper |
| Difficulty | medium |
| First seen | 2026-12-08 16:16:27 |
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f29fc4f0debf6c0f630828ce6b5d20c2f995bea01fe35eb7c582df3fe6ae03f6/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Steal browser login credentials</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Read mail and FTP client configs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1552.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Log keystrokes</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Capture screenshots</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Collect host and network info</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082, T1016</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `f29fc4f0debf6c0f630828ce6b5d20c2f995bea01fe35eb7c582df3fe6ae03f6` |
| MD5 | _Not recorded_ |
| Size | 495,616 bytes (484.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `63188fba16188090cd2f35054eb46278` |
| TLSH | `T19CB45A43AA90602DF1A3C9F0ADB46196282A7D361BDCEC5BB3405F5939705D3ACB172F` |
| Compile time | 2026-11-25 07:16:43 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.88 (`.text`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**12** behaviors in total, each backed by evidence, and all are statically available.

### 1. Steal browser login credentials

`T1555.003` · Confidence **High** · Static

Traverses Chrome/Brave/Edge/Opera/Firefox and other browser user directories, copies Login Data/Web Data, queries logins and credit_cards with SQLite, then decrypts saved passwords and card numbers with BCryptDecrypt/CryptUnprotectData.

> **Evidence**: SQL "SELECT origin_url, username_value, password_value FROM logins"@0x442ec and credit_cards query@0x443a4; browser paths @0x49564-0x49c50; BCryptDecrypt thunk@0x4201c; CryptUnprotectData thunk@0x422b4
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e` · `ref:f78901ff4e`

### 2. Read mail and FTP client configurations

`T1552.001` · Confidence **High** · Static

Reads the Outlook profile registry, Foxmail installation/account files, FileZilla sitemanager.xml, WinSCP sessions, CoreFTP sites, and Pidgin accounts.xml, extracting servers, accounts, and passwords.

> **Evidence**: Software\FTPWare\COREFTP\Sites\@0x42f64; Martin Prikryl\WinSCP 2\Sessions\@0x42fa8; Application: FileZilla/Pidgin/Outlook/FoxMail @0x434b0-0x452c8; RegOpenKeyA thunk@0x41ee4
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e`

### 3. Log keystrokes

`T1056.001` · Confidence **Medium** · Static

Polls GetAsyncKeyState for key states and puts the keystroke data into the KeyData field for reporting with the stolen results.

> **Evidence**: GetAsyncKeyState thunk@0x42258; string "KeyData"@0x425fc
> 
> **Source**: `ref:9f3cbc233e` · `ref:7b21c91103`

### 4. Capture screenshots

`T1113` · Confidence **Medium** · Static

Calls GetDIBits to grab a desktop bitmap and saves it as a Screenshot attachment.

> **Evidence**: GetDIBits thunk@0x441e34; string "Screenshot"@0x425e0
> 
> **Source**: `ref:9f3cbc233e` · `ref:7b21c91103`

### 5. Collect host and network information

`T1082, T1016` · Confidence **High** · Static

Queries Win32_OperatingSystem/Win32_Processor via WMI, reads the computer name, user name, and time zone, and accesses showip[.]net to obtain the external IP, assembling them into the report header.

> **Evidence**: Win32_OperatingSystem@0x48f3c; Win32_Processor@0x46cd8; hxxp://showip[.]net@0x46590; Computer Name/User Name/CPU labels @0x483ac-0x485b4
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e`

### 6. Package and stage stolen data

`T1560.001, T1074.001` · Confidence **High** · Static

Places the collected text, screenshots, and database copies into a temp directory, compresses them into a .zip with Shell.Application CopyHere, and uses it as the mail/upload attachment.

> **Evidence**: ".zip"@0x49304; Namespace/CopyHere@0x49340-0x49354; Temporary Directory * for @0x493d8; shell.application@0x4931c
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e`

### 7. Exfiltrate data via SMTP email

`T1048.003` · Confidence **High** · Static

Creates a CDO.Message object, configures smtpserver, smtpserverport=587, smtpussl, sendusername/sendpassword, attaches the ZIP, and calls send to the configured mailbox.

> **Evidence**: decompiled FUN_00474030@0x474030: CDO.Message/AddAttachment/smtpserver/smtpserverport(0x24b)/sendusername/sendpassword/send; configuration call site FUN_004731a0@0x4731a0
> 
> **Source**: `ref:7e79f91fda` · `ref:eb14a72e60` · `ref:13f3718636`

### 8. HTTP/FTP fallback upload

`T1048.003` · Confidence **High** · Static

After SMTP fails, calls the upload function, constructs "Uploader?id=<id>", and uploads the file as multipart/form-data; it also declares FTP upload primitives such as FtpPutFileA/FtpCreateDirectoryA/InternetConnectA.

> **Evidence**: decompiled FUN_00473480@0x473480 constructs "?id=" and calls FUN_004735f0; FtpPutFileA@0x430fc, FtpCreateDirectoryA@0x4310c, InternetConnectA@0x43190; multipart boundary 3fbd04f5-...@0x4a770
> 
> **Source**: `ref:eea434e22b` · `ref:7b21c91103`

### 9. Exfiltrate via Telegram bot

`T1567` · Confidence **High** · Static

After SMTP/upload fails, uses Microsoft.XMLHTTP to send the stolen file to hxxps://api[.]telegram[.]org/bot<token>/sendDocument?chat_id=<id>&caption=<name>.

> **Evidence**: decompiled FUN_00474a30@0x474a30 concatenates "hxxps://api[.]telegram[.]org/bot" with "/sendDocument?chat_id="/"&caption="; disasm@0x474a88 references 0x44aae4/0x44ad18
> 
> **Source**: `ref:3d2f6ad851` · `ref:ff9b758575` · `ref:7b21c91103`

### 10. Drop SQLite component

`T1027.009, T1105` · Confidence **High** · Static

Embeds a UPX-compressed VBSQLite3.dll in .text (exporting 168 sqlite3_* interfaces), releases it at runtime to C:\Users\Public\Libraries\vbsqlite3.dll for querying browser databases; it also embeds a ConsoleApplication1 console program for Chrome User Data/EncKey processing.

> **Evidence**: embedded PE@0x4078 (UPX0/UPX1, exports VBSQLite3.dll/sqlite3_*); path "C:\Users\Public\Libraries\vbsqlite3.dll"@0x43da0; embedded EXE@0x2c807 (PDB ConsoleApplication1, references Chrome User Data and C:\Users\Public\EncKey)
> 
> **Source**: `ref:bcc8b348f8` · `ref:bd8000b1e4` · `ref:23d31b2d78` · `ref:c60b4d3334` · `ref:22f003073e`

### 11. VBS elevated decode and execution

`T1059.005, T1548.002` · Confidence **High** · Static

Generates C:\Users\Public\strEncodedData.vbs and .txt; the VBS uses ADODB.Stream + MSXML2.DOMDocument bin.base64 decoding to write the file, and requests administrator execution via ShellExecute "wscript.exe" /elevated runas.

> **Evidence**: strEncodedData.vbs@0x46790; Option Explicit@0x468a4; MSXML2.DOMDocument/bin.base64@0x46d18-0x46d38; ShellExecute wscript.exe /elevated runas@0x48084-0x48110; ADODB.Stream@0x47888
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e`

### 12. Self-delete after execution

`T1070.004` · Confidence **High** · Static

Writes HKCU\...\RunOnce\*RD_<random name>, and deletes itself/the temp directory with cmd /c rd /s /q; the * prefix makes the system automatically remove the RunOnce key after execution, which is trace cleanup rather than persistence.

> **Evidence**: HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_@0x4943c; @TITLE Removing@0x494dc; @RD /S /Q "@0x49514; ComSpec /C@0x494b8; RegWrite@0x4952c
> 
> **Source**: `ref:7b21c91103` · `ref:9f3cbc233e`


## IOCs (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| smtp | `mail[.]mokasco[.]com` | 587 | exfil | Static | ⏳ Not observed |
| ftp | `ftp://mail[.]mokasco[.]com` | 21 | exfil | Static | ⏳ Not observed |
| telegram | `hxxps://api[.]telegram[.]org/bot<TOKEN>/sendDocument?chat_id=<CHAT_ID>` | 443 | exfil | Static | ⏳ Not observed |

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `C:\Users\Public\Libraries\vbsqlite3.dll` (high confidence)
- `C:\Users\Public\EncKey` (high confidence)
- `C:\Users\Public\strEncodedData.txt` (high confidence)
- `C:\Users\Public\strEncodedData.vbs` (high confidence)
- `%APPDATA%\Microsoft\Windows\Templates\` (context)
- `%TEMP%\<random name>.zip` (high confidence)

**Registry**

- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_<random name>` (high confidence)
- `HKCU\Software\FTPWare\COREFTP\Sites\` (high confidence)
- `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\` (high confidence)
- `HKCU\Software\Microsoft\Office\15.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\` (high confidence)
- `HKCU\Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `mail[.]mokasco[.]com` | Yes | Static |
| `c2_port` | `587 (SMTP/SSL); 21 (FTP)` | Yes | Static |
| `smtp_user` | `e[.]bautista@mokasco[.]com` | Yes | Static |
| `smtp_password` | `Qz9fqIk0MlKp` | Yes | Static |
| `smtp_to` | `Adam[.]bkheet@mokasco[.]com` | No | Static |
| `ftp_user` | `e[.]bautista@mokasco[.]com` | No | Static |
| `ftp_password` | `Qz9fqIk0MlKp` | No | Static |
| `c2_uri` | `/Uploader?id=<id>; /sendDocument?chat_id=<id>&caption=<name>` | No | Static |
| `gate_url` | `-` | No | Static |
| `telegram_bot_token` | `-` | No | Static |
| `telegram_chat_id` | `-` | No | Static |
| `install_path` | `C:\Users\Public\Libraries\vbsqlite3.dll` | Yes | Static |
| `encryption_algo` | `Chromium: AES-GCM/BCrypt + DPAPI CryptUnprotectData; Firefox NSS: 3DES/AES; ZIP packaging before transfer` | No | Static |
| `multipart_boundary` | `3fbd04f5-b1ed-4060-99b9-fca7ff59c113` | No | Static |
| `campaign_id` | `-` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `mail[.]mokasco[.]com`, `ftp://mail[.]mokasco[.]com`, `hxxps://api[.]telegram[.]org/bot<TOKEN>/sendDocument?chat_id=<CHAT_ID>` (ports 587, 21, 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writing of `C:\Users\Public\Libraries\vbsqlite3.dll`, `C:\Users\Public\EncKey`, and `C:\Users\Public\strEncodedData.txt` and their parent process chains to determine whether they are sample drop or persistence locations.
- **Persistence checks**: check registry `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_<random name>`, `HKCU\Software\FTPWare\COREFTP\Sites\`, and compare against the host's service/scheduled-task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware: the sample has no file encryption, extension rewriting, or ransom-note logic; AES/BCrypt is used only to decrypt browser-saved passwords/keys.
- Do not claim conventional persistence exists: only the RunOnce\*RD_ self-deletion trick was found; no resident Run/RunOnce entry, service installation, or scheduled task was found.
- Do not claim actual outbound connections or successful uploads: this was static analysis plus emulation, and the emulation did not load the VB6 runtime or obtain any network/file API events.
- Do not claim the Telegram channel is configured and usable: the bot token and chat id are empty placeholders in the sample; GateUrl is likewise empty.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Unpacking | No |

**Reason not reproduced**: missing companion files or runtime dependencies.

**Limitations and pending verification**

1. The dynamic channel obtained no behavior: emulation execution produced 0 API events (the VB6 runtime/dependency components failed to load), with no runtime file, registry, or network evidence; reproduced=false.
2. All C2/outbound and theft behaviors are statically recovered (strings, decompilation, embedded PE parsing), so they are marked recoverability=static and pending_dynamic_verify=true.
3. GateUrl, Telegram bot token, and chat id are empty placeholders in the sample, so the exfiltration channel actually enabled cannot be determined; SMTP/FTP credentials are built in, but no actual sending occurred.
4. The embedded VBSQLite3.dll was only statically confirmed as UPX-compressed by reading its export table and was not unpacked in this analysis; the full call chain of ConsoleApplication1 was not restored function by function.
5. No mutex, conventional persistence, wallet file theft, or worm propagation logic was found; these should not be written into the conclusions.

## Evidence Index

<details>
<summary>Expand 20 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:13f3718636` | Sample triage | Hash/entropy/import surface/packing triage: .imphash=63188fba16188090cd2f35054eb46278, 3 sections, no anomalies, packing.score=0 |
| `ref:f819193412` | PE structure analysis | PE32 I386 GUI, entry RVA 0x3F2C, import table RVA 0x75704, resource section 0x78000 |
| `ref:f78901ff4e` | Import table analysis | Imports only MSVBVM60.DLL, 218 VB6 runtime symbols |
| `ref:9f3cbc233e` | String extraction | ASCII 1334 / UTF-16LE 547; flag hits are all alphabet false positives |
| `ref:7e79f91fda` | decompile.function | FUN_00474030 @0x474030: CDO.Message construction, smtpserver/587/SSL, AddAttachment, send |
| `ref:eb14a72e60` | decompile.function | FUN_004731a0 @0x4731a0: loads SMTP/FTP/Telegram configuration and calls the three exfiltration paths in failure order |
| `ref:eea434e22b` | decompile.function | FUN_00473480 @0x473480: constructs Uploader?id= and calls the upload routine |
| `ref:3d2f6ad851` | decompile.function | FUN_00474a30 @0x474a30: concatenates the Telegram bot sendDocument request |
| `ref:ff9b758575` | disasm.function | RVA 0x74a88 disassembly references 0x44aae4(api[.]telegram[.]org/bot) and 0x44ad18(/sendDocument?chat_id=) |
| `ref:66261737bd` | disasm.function | RVA 0x73210 disassembly shows configuration string assignments: StrFtpUser/Pass/Server, two mailboxes, password, mail[.]mokasco[.]com, GateUrl/StrBotToken/ChatID |
| `ref:7b21c91103` | evidence.record | Read-only script extraction: DARKCLOUD V5.0 marker, SMTP/FTP credentials, browser SQL/paths, Telegram template, RunOnce self-deletion, offsets and hashes of two embedded PEs (self-reported evidence) |
| `ref:bcc8b348f8` | PE structure analysis | Embedded PE@0x4078: I386 DLL, UPX0/UPX1 sections, export directory RVA 0x67498 |
| `ref:bd8000b1e4` | pe.exports | Embedded DLL export name VBSQLite3.dll, 168 exports in total (sqlite3_*/sqlite_exec etc.) |
| `ref:23d31b2d78` | unpack.detect | Embedded VBSQLite3.dll judged UPX-packed (confidence 0.9, UPX1 entropy 7.92) |
| `ref:c60b4d3334` | PE structure analysis | Embedded PE@0x2c807: I386 console EXE, 5 sections, PDB=ConsoleApplication1 |
| `ref:22f003073e` | Import table analysis | Embedded console program imports KERNEL32/USER32/SHELL32/ole32/OLEAUT32, including LoadLibrary/GetProcAddress/VirtualAlloc |
| `ref:60f1ec7ecf` | unpack.detect | Main sample judged not packed (packed=false, packer=null) |
| `ref:5aa0b762aa` | dyn.run | Speakeasy emulation: api_calls/file_access/network/registry all empty, no behavior obtained (safety-negative) |
| `ref:9d99c55910` | Cryptographic constant identification | No static constants such as AES S-box hit; cryptographic capability confirmed by API/strings rather than a constant table |
| `dynamic_plan:f29fc4f0` | PE structure analysis | Pure-byte pre-check type pe_exe, recommended tier static_only |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
