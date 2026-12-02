---
title: "Malware Sample Analysis: DepressionLoader (PE · exe · d02f1b96)"
published: 2026-12-01
draft: false
description: "Malicious (medium confidence): DepressionLoader · stealer/loader/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["DepressionLoader","stealer","loader","implant","PE"]
family: "DepressionLoader"
behaviors: ["stealer","loader","implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-DepressionLoader-d02f1b96"
---

> [!WARNING]
> **Verdict: malicious** · family **DepressionLoader** · confidence **medium**
> 
> Aliases: FabricGuard, DepressionDLC, SkyAntiLeak
> 
> Decompilation confirms the sample reads %APPDATA%\discord\Local Storage\leveldb and extracts Discord tokens with regular expressions, and also takes full-screen screenshots and sends them back to v1[.]critworld[.]pw:25505; in the dynamic sandbox the process actively connects to that address after startup, polls /fg.txt and /bans and POSTs /hb, while reporting hostname, username, HWID, CPU and GPU through the Telegram Bot API. With credential theft, host fingerprinting, and remote-control characteristics, it is judged malicious.

## Overview

| Item | Content |
|:--|:--|
| Family | **DepressionLoader** · aliases FabricGuard, DepressionDLC, SkyAntiLeak |
| Confidence | **medium** |
| Behavior class | stealer · loader · implant |
| Difficulty | medium |
| First seen | 2026-12-01 13:39:10 |
| Analysis method | dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Call back to C2 and send heartbeat</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Report host fingerprint and hardware</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Steal Discord tokens</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Screenshot and upload to C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Decrypt Telegram session data</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a` |
| MD5 | _not recorded_ |
| Size | 2,608,128 bytes (2.5 MB) |
| Type | PE · `exe` |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **8** were obtained statically and **2** through dynamic analysis.

### 1. Calling back to C2 and checking in with heartbeats

`T1071.001` · confidence **high** · dynamic

After the process starts it resolves and connects to v1[.]critworld[.]pw:25505, first GETs /bans to obtain the ban/authorization list, then polls /fg.txt at 3–4 second intervals to receive remote commands, and POSTs /hb reporting {hwid,pc,user,start}.

> **Evidence**: dynamic: about 6 seconds after startup DNS query for v1[.]critworld[.]pw, TCP 25505; network log contains GET /bans, GET /fg.txt, POST /hb (body hwid=77d8…, pc/username are the running account information, start=1796146475)
> 
> **Source**: `ref:bb5035cab5` · `ref:1260051dd9`

### 2. Reporting host fingerprint and hardware

`T1082` · confidence **high** · dynamic

Collects the computer name, username, MachineGuid-derived HWID, CPU ProcessorNameString, and GPU DriverDesc, obtains the egress IP and geolocation via api[.]ipify[.]org / icanhazip[.]com / ipwho[.]is, then concatenates them into text and exfiltrates it through the Telegram Bot API sendMessage.

> **Evidence**: dynamic: network log GET /bot8968264833:AAG…/sendMessage?chat_id=8495929916&text=…, the body contains Pc-name/Pc-user/HWID/CPU/GPU/Date; static strings 0x238fb1–0x238fe9 (GPU/CPU/LOCATION/IP/HWID), 0x239108 (SOFTWARE\DepressionLoader)
> 
> **Source**: `ref:bb5035cab5` · `ref:1260051dd9`

### 3. Stealing Discord tokens

`T1539` · confidence **high** · static

Iterates over .log files under %APPDATA%\discord\Local Storage\leveldb, extracts Discord session tokens with the two regexes ([a-zA-Z0-9_-]{23,28}\.[a-zA-Z0-9_-]{6,7}\.[a-zA-Z0-9_-]{25,110}) and mfa\.[a-zA-Z0-9_-]{20,}, and parses id/username/avatar into a local multi-account store.

> **Evidence**: FUN_1400251d0 @0x1400251d0: SHGetFolderPathW(CSIDL_APPDATA)→concatenate \discord\Local Storage\leveldb→iterate and read .log files→two token regexes; strings 0x2395a0/0x2395e8, 0x2396e0 MultiAccountStore
> 
> **Source**: `ref:62dab911bd` · `ref:1260051dd9`

### 4. Screenshotting and uploading to C2

`T1113` · confidence **high** · static

Captures the full screen with GetDC/BitBlt, encodes it as JPEG via GDI+ and saves it to %TEMP%\.temp\.cache\.local\.fabric\.fabricguard\Loader\screen.jpg, then uses InternetConnectW to v1[.]critworld[.]pw:25505 to issue POST /screenshot with X-USER, X-AUTH, X-PC, and X-HWID headers.

> **Evidence**: FUN_14001b450 @0x14001b450: BitBlt→GdipSaveImageToFile(L"screen.jpg")→InternetConnectW(L"v1[.]critworld[.]pw",0x63a1)→HttpOpenRequestW(L"POST",L"/screenshot")→build X-USER/X-AUTH/X-PC headers
> 
> **Source**: `ref:bfd084061c`

### 5. Decrypting Telegram session data

`T1555.003` · confidence **medium** · static

Reads key_data and encrypted session files under %USERPROFILE%\Telegram Desktop\tdata, derives a key with BCrypt PBKDF2 and decrypts account information with AES-CBC (intermediate states such as keydec/infodec/infocnt), and writes accounts into FGTG* state.

> **Evidence**: strings 0x239af0 (\Telegram Desktop\tdata), 0x239b58 keydec/infodec/infocnt, 0x237560 ChainingModeCBC; imports BCryptDeriveKeyPBKDF2/BCryptGenerateSymmetricKey/BCryptDecrypt
> 
> **Source**: `ref:1260051dd9` · `ref:9f2ea30c11`

### 6. Stealing YouTube account information

`T1539` · confidence **medium** · static

Launches a browser with --remote-debugging-port=9222 and injects JS to read location[.]host, ytcfg.get('INNERTUBE_CONTEXT').user, the canonical link and page title, extracts the YouTube username/avatar, and can continue harvesting accounts on the accounts[.]google[.]com login page.

> **Evidence**: strings 0x239df2–0x23ac68 (injected script ytcfg/INNERTUBE_CONTEXT/accounts[.]google), 0x23ba10 (--remote-debugging-port=9222), 0x23abc8 FGYTUSER
> 
> **Source**: `ref:1260051dd9`

### 7. Deploying a Minecraft loader

`T1105` · confidence **high** · static

Downloads jre.zip, minecraft.zip, and mods.zip from the remote end, extracts and installs them, generates a Fabric 1.21.4 version profile and launches KnotClient with javaw, with command-line parameters such as --username, --accessToken, and --uuid reusing the login session.

> **Evidence**: strings 0x2384b0–0x2385f8 (Downloading Java/Minecraft/mods, mods.zip), 0x237bf0 KnotClient, 0x2381b0 -DFabricMcEmu, 0x238320 --accessToken; a download request to cloud /scl/fo/… was dynamically observed
> 
> **Source**: `ref:1260051dd9` · `ref:bb5035cab5`

### 8. Extracting payloads with PowerShell

`T1059.001` · confidence **high** · static

Calls powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath ... -DestinationPath ... -Force" to extract downloaded packages, avoiding the .NET extraction implementation.

> **Evidence**: strings 0x237940 (powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive …"), 0x2378f0/0x237908 (-Force / -DestinationPath)
> 
> **Source**: `ref:1260051dd9`

### 9. Retaining host state in the registry

`T1112` · confidence **medium** · static

Through RegCreateKeyExW/RegSetValueExW it writes values such as FGHOST, FGTILL, FGBANHWID, FGBANIP, FGBANNICK, FGPUSER/FGPUID/FGPAVA, FGDCUSER/FGDCID/FGDCAVA, FGTGUSER/FGTGID/FGTGAVA, FGYTUSER/FGYTAVA under HKCU\SOFTWARE\DepressionLoader, saving ban, authorization, and account state.

> **Evidence**: strings 0x239108 (SOFTWARE\DepressionLoader), 0x239148–0x239530 (FGBANHWID/FGBANIP/FGBANNICK/FGHOST/FGTILL, etc.), 0x239858–0x2399d8 (FGP*/FGDC*/FGTG*/FGYT*); imports RegCreateKeyExW/RegSetValueExW
> 
> **Source**: `ref:1260051dd9` · `ref:9f2ea30c11`

### 10. Self-deletion after startup

`T1070.004` · confidence **medium** · static

Uses cmd.exe /c ping -n 4 127.0.0[.]1 >nul & del /f /q "<own path>" to delay-delete the sample file, reducing on-scene retention.

> **Evidence**: string 0x2390a0 (cmd.exe /c ping -n 4 127.0.0[.]1 >nul & del /f /q)
> 
> **Source**: `ref:1260051dd9`


## IOCs (defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://v1[.]critworld[.]pw:25505/` | 25505 | c2 | static | ⏳ not observed |
| http | `hxxp://v1[.]critworld[.]pw:25505/screenshot` | 25505 | exfil | static | ⏳ not observed |
| telegram | `hxxps://api[.]telegram[.]org/bot8968264833:AAGvJrSY…/sendMessage?chat_id=8495929916` | 443 | exfil | dynamic | observed |
| http | `hxxps://api[.]ipify[.]org/` | 443 | c2 | dynamic | observed |
| http | `hxxps://ipwho[.]is/` | 443 | c2 | dynamic | observed |

### Host

**Dropped paths**

- `%APPDATA%\discord\Local Storage\leveldb`
- `%USERPROFILE%\Telegram Desktop\tdata`
- `%TEMP%\.temp\.cache\.local\.fabric\.fabricguard\Loader\screen.jpg`
- `C:\FabricGuard\Clients\Depression`
- `C:\Users\Public`
- `%APPDATA%\.minecraft\mods`
- `%APPDATA%\.minecraft\versions\Fabric 1.21.4`
- `C:\SkyAntiLeak\loader\cache\config.dat`

**Registry**

- `HKCU\SOFTWARE\DepressionLoader`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `v1[.]critworld[.]pw` | yes | dynamic |
| `c2_port` | `25505` | yes | static |
| `c2_uri_poll` | `/fg.txt,/bans` | yes | dynamic |
| `c2_uri_heartbeat` | `/hb` | yes | dynamic |
| `screenshot_uri` | `/screenshot` | no | static |
| `telegram_bot` | `8968264833:AAGvJrSY…` | yes | dynamic |
| `telegram_chat_id` | `8495929916` | yes | dynamic |
| `user_agent` | `DepressionLoader/1.0` | yes | dynamic |
| `install_path` | `C:\FabricGuard\Clients\Depression` | yes | static |
| `minecraft_version` | `Fabric 1.21.4` | yes | static |
| `encryption_algo` | `AES-CBC (BCrypt) + PBKDF2 (used for Telegram tdata / local config)` | no | static |
| `storage_files` | `config.dat, logins.dat, stats.dat, changelog.dat, tg.log` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not characterize it as ransomware: no file encryption, ransom note, or extension rewriting behavior was found.
- Do not claim all browser/system credentials were stolen: the code and strings show the targets are Discord tokens, Telegram tdata, and YouTube account information, with no generic browser password-store traversal.
- Do not claim service or scheduled-task persistence was established: no service/scheduled-task creation was observed in this run, only static evidence of registry state keys.
- Do not assert theft succeeded on data from an environment without the clients: this run environment had no Discord/Telegram client installed, and token and tdata theft is confirmed only by decompilation.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The dynamic environment had no Discord/Telegram/logged-in browser installed, so token, tdata, and YouTube account theft is supported only by decompilation and string evidence, with no corresponding exfiltration observed.
2. The /screenshot upload was not triggered within the observation window (it may require a remote command or fire after installation completes), and only static call-chain evidence exists.
3. This run obtained no telemetry events for registry writes or file drops; persistence and local file locations are only static import/string evidence.
4. The Java/Minecraft/mods packages are downloaded via cloud-storage links, and network monitoring did not save complete response bodies, so the stage2 installers could not be extracted and analyzed.
5. The encryption details (the exact use of AES-CBC/PBKDF2 and key-derivation parameters) are static inferences and were not runtime-verified.

## Evidence index

<details>
<summary>Expand 11 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:bf8a1cd8af` | static.triage | Hash/imphash/section entropy/packing score |
| `ref:77191f3f14` | static.pe_parse | PE structure and entry point, resource directory |
| `ref:9f2ea30c11` | static.imports | WININET/WS2_32/BCrypt/GDI+/registry imports |
| `ref:1260051dd9` | static.strings | C2, Telegram, path, regex, command-line and other strings |
| `ref:5e7a126095` | static.symbols | Function list and address ranges |
| `ref:62dab911bd` | static.decompile | FUN_1400251d0 reads Discord leveldb and extracts tokens |
| `ref:bfd084061c` | static.decompile | FUN_14001b450 screenshots, writes screen.jpg and POSTs /screenshot |
| `ref:bb5035cab5` | dynamic.sandbox | Real run: C2 heartbeat, Telegram exfiltration, process and memory scan results |
| `c2_evidence:d02f1b96` | Connection evidence extraction | Dynamic network monitoring recorded 9 connection attempts to api[.]ipify[.]org:443, api[.]telegram[.]org:443, ipwho[.]is:443; no complete session captured |
| `telemetry:d02f1b96` | Dynamic telemetry | Dynamic telemetry recorded: 107 process/file events from monitoring components; 1 ETW short-lived process event; 22 tool/system noise items filtered |
| `etw:d02f1b96:4216` | Process event monitoring | Short-lived process event: d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a.exe (pid 4216; MD5=571A9B1D05709DD5E3C4BA20FBED43F5,SHA256=D02F1B968F20A2A19B76C46BB6B8BD7CFA42EBF7A285D356A71FB8769425993A,IMPHASH=7F98BDA3552AC680200501FC76DBA05D) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
