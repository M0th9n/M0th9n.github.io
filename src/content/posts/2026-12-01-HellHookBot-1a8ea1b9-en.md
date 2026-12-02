---
title: "Malware Sample Analysis: HellHookBot (PE · exe · 1a8ea1b9)"
published: 2026-12-01
draft: false
description: "Malicious (confidence medium): HellHookBot · dropper/rat/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["HellHookBot","dropper","rat","stealer","PE"]
family: "HellHookBot"
behaviors: ["dropper","rat","stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-HellHookBot-1a8ea1b9"
---

> [!WARNING]
> **Verdict: malicious** · Family **HellHookBot** · Confidence **medium**
> 
> Aliases: HellHook, HellHook Bot
> 
> The main sample is a 32-bit self-extracting dropper: in the dynamic sandbox it releases the x64 LuciferSniff.exe and the WmiPrvSE.exe disguised as a system component from its own overlay data, and launches both in sequence. WmiPrvSE.exe then copies itself to %APPDATA%\Microsoft\Network, creates the WmiPrvSE_Update scheduled task and an HKCU Run autostart entry, and repeatedly connects back to 176.100.39[.]86:443 and requests version.txt from 176.100.39[.]86:8080. Its strings and code also reveal browser/wallet/Discord/Steam data theft and remote-control capabilities such as terminal, screenshot, webcam, shutdown/BSOD, constituting clear malicious dropper+RAT+stealer behavior.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **HellHookBot** · aliases HellHook, HellHook Bot |
| Confidence | **medium** |
| Behavior class | dropper · rat · stealer |
| Difficulty | medium |
| First seen | 2026-12-01 13:39:09 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Release dual payloads and launch</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as system process</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Create scheduled task persistence</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Write Run-key autostart</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Beacon to hardcoded C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a` |
| MD5 | _not recorded_ |
| Size | 6,461,740 bytes (6.2 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **5** are available statically and **6** were obtained through dynamic analysis.

### 1. Release dual payloads and launch

`T1027.009` · Confidence **high** · dynamic

The 32-bit dropper reads its own file, locates the PAYLOAD_MAGIC header, and according to the offsets/lengths in it releases the 3,869,696-byte LuciferSniff.exe and the 444,543-byte WmiPrvSE.exe to %TEMP%\<random>.tmp, then stealthily launches WmiPrvSE.exe, and then launches LuciferSniff.exe as a disguised interface.

> **Evidence**: extractNamed @ 0x401ef0 (rva 0x1ef0); _WinMain @ 0x4022e0 parses the header; payload header at file offset 0x5bd005 (off1=0x20c405/size=0x3b0c00, off2=0x5bd0ad/size=0x6c87f, filenames LuciferSniff.exe/WmiPrvSE.exe); two child processes and file drops observed at runtime.
> 
> **Source**: `ref:e445499910` · `ref:df8a35c260` · `ref:2d18108fe1` · `ref:146c3d6632`

### 2. Masquerade as a system process name

`T1036.005` · Confidence **high** · dynamic

Names the x64 RAT WmiPrvSE.exe and forges Microsoft version resources (FileDescription=WMI Provider Host, OriginalFilename=WmiPrvSE.exe), installing it into the %APPDATA%\Microsoft\Network directory to blend in with system processes.

> **Evidence**: stage2 version resource CompanyName=Microsoft Corporation / ProductName=Microsoft® Windows® Operating System; dynamic observation of process path C:\Users\analyst\AppData\Roaming\Microsoft\Network\WmiPrvSE.exe, created by the same-named file in the temp directory.
> 
> **Source**: `ref:db4b20558b` · `ref:146c3d6632` · `ref:3b50840332`

### 3. Create scheduled task persistence

`T1053.005` · Confidence **high** · dynamic

First deletes an old task of the same name, then uses schtasks /create /tn "WmiPrvSE_Update" to create a scheduled task pointing to %APPDATA%\Microsoft\Network\WmiPrvSE.exe; at runtime the task file is generated at C:\Windows\System32\Tasks\WmiPrvSE_Update.

> **Evidence**: process telemetry records cmd /c schtasks /delete /tn "WmiPrvSE_Update" /f and schtasks /create /tn "WmiPrvSE_Update" /tr "C:\Users\analyst\AppData\Roaming\Microsoft\Network\Wmi...; and records Task Scheduler generating Tasks\WmiPrvSE_Update.
> 
> **Source**: `ref:b5fffcce7f` · `ref:3b50840332`

### 4. Write autostart registry

`T1547.001` · Confidence **high** · dynamic

Writes value name WmiPrvSE to HKCU\Software\Microsoft\Windows\CurrentVersion\Run with data "C:\Users\analyst\AppData\Roaming\Microsoft\Network\WmiPrvSE.exe", achieving autostart at user logon.

> **Evidence**: registry telemetry: ProcessId 4252 / Image ...\WmiPrvSE.exe / TargetObject ...\CurrentVersion\Run\WmiPrvSE; the WmiPrvSE value appears under the Run key in the collected state.
> 
> **Source**: `ref:cfad35712a`

### 5. Beacon to hardcoded C2

`T1095` · Confidence **high** · dynamic

Uses raw TCP sockets to repeatedly connect to 176.100.39[.]86:443, sends the HELLHOOK_BOT handshake and maintains the heartbeat/command channel.

> **Evidence**: network monitoring records WmiPrvSE.exe(4252) → TCP 176.100.39[.]86:443 multiple times within the analysis window; the IP:port parsing function is at rva 0x1a9d0, and the invalid-input branch sets the default port to 0x1bb(443) (rva 0x1aaab); string HELLHOOK_BOT.
> 
> **Source**: `ref:6aa71bbda5` · `ref:2c4fdd90a4` · `ref:78b5f7b222` · `ref:60a071a43b`

### 6. Poll for updates and download payload

`T1105` · Confidence **high** · dynamic

Periodically (about 40 seconds after startup for the first time, then per minute) requests hxxp://176.100.39[.]86:8080/version.txt and compares it with the local version; if the remote version is higher, it downloads /WmiPrvSE.exe, generates a BAT to overwrite itself and restarts.

> **Evidence**: network monitoring records HTTP GET /version.txt, User-Agent Mozilla/5.0, Host: 176.100.39[.]86:8080; static strings include version.txt, /WmiPrvSE.exe, windowsupdate_new.exe, executeUpdateAndReplace and BAT overwrite logic.
> 
> **Source**: `ref:95779eea92` · `ref:0337b58ab0` · `ref:60a071a43b`

### 7. Steal browsers and wallets

`T1555.003` · Confidence **high** · static

Enumerates Login Data, Cookies, Web Data, History, Bookmarks, Local State and extension Local Extension Settings of Chrome/Edge/Brave/Opera/Firefox, collects desktop wallets such as Exodus, Electrum(-LTC), Atomic, Jaxx, Coinomi, Bitcoin/Litecoin/Dogecoin, Ethereum and extension data such as MetaMask, Coinbase, Binance, Phantom, packages them into steal_<timestamp>.zip and uploads.

> **Evidence**: string table contains %s\browsers\chrome/edge/brave/opera/firefox, \wallets\browser_extensions, \wallets\desktop_wallets, steal_%lu.zip, Compress-Archive; extension IDs nkbihfbeogaeaoehlefnkodbefgpgknn etc.
> 
> **Source**: `ref:60a071a43b` · `ref:cd48f31bd5` · `ref:bf4d9fe95d`

### 8. Collect Discord and Steam credentials

`T1528` · Confidence **high** · static

Copies the Local Storage leveldb of Discord / DiscordCanary / DiscordPTB, Steam's ssfn* and login configuration, and the Epic Games and Battle.net configuration directories, groups them under games\discord/steam/epic/battlenet and sends them back.

> **Evidence**: strings AppData\Roaming\discord\Local Storage\leveldb, discordcanary, discordptb, %s\ssfn*, loginusers.vdf, \games\discord, \games\steam, \games\epic, \games\battlenet.
> 
> **Source**: `ref:60a071a43b` · `ref:cd48f31bd5`

### 9. Remote control and destruction

`T1059.003/T1113/T1125/T1529` · Confidence **high** · static

Built-in remote-control commands: cmd.exe interactive terminal, file listing/upload/download/hide/delete/rename, GDI screenshot, DirectShow webcam streaming, black screen/freeze/lock screen/restart/shutdown/BSOD (RtlRaiseHardError) and self-destruct.

> **Evidence**: strings REMOTE_TERM/REMOTE_FILE_*/REMOTE_SCREENSHOT/REMOTE_WEBCAM_START/REMOTE_BLACKOUT/REMOTE_FREEZE/REMOTE_LOCK/REMOTE_BSOD/REMOTE_SHUTDOWN/SELFDESTRUCT, plus the ntdll!RtlAdjustPrivilege/RtlRaiseHardError import names and taskkill /f /im csrss.exe.
> 
> **Source**: `ref:60a071a43b` · `ref:cd48f31bd5`

### 10. Detect virtual machine environment

`T1497.001` · Confidence **medium** · static

At startup enumerates processes such as vmtoolsd.exe, vboxservice.exe, vboxtray.exe, xenservice.exe, qemu-ga.exe and reads the system version; on hitting a virtualization environment it changes its execution path. The code also imports IsDebuggerPresent.

> **Evidence**: strings vmtoolsd.exe/vboxservice.exe/vboxtray.exe/xenservice.exe/qemu-ga.exe and === 3. ANTI-VM OK ===; import table includes IsDebuggerPresent.
> 
> **Source**: `ref:60a071a43b` · `ref:c6bf1457db`

### 11. Mutex prevents multiple instances

`T1480` · Confidence **high** · static

Creates the global mutex Global\HellHookBot_SingleInstance_Mutex; exits if it already exists, ensuring a single instance and leaving host traces.

> **Evidence**: strings Global\HellHookBot_SingleInstance_Mutex, CleanupMutex, g_Mutex; imports CreateMutexA/OpenMutexA.
> 
> **Source**: `ref:c6bf1457db` · `ref:cd48f31bd5`


## IOC (defanged)

### Network

:::note
**Connection observed dynamically**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `176[.]100[.]39[.]86:443` | 443 | c2 | dynamic | observed |
| http | `hxxp://176[.]100[.]39[.]86:8080/version.txt` | 8080 | download | dynamic | observed |
| http | `hxxp://176[.]100[.]39[.]86:8080/WmiPrvSE[.]exe` | 8080 | download | dynamic | observed |

### Host

**Mutex**

- `Global\HellHookBot_SingleInstance_Mutex`

**Dropped paths**

- `%APPDATA%\Microsoft\Network\WmiPrvSE.exe`
- `%TEMP%\<random>.tmp\WmiPrvSE.exe`
- `%TEMP%\<random>.tmp\LuciferSniff.exe`
- `C:\Users\Public\update_debug[.]log`
- `C:\Users\Public\steal_debug[.]log`
- `C:\Users\Public\screenshot_debug[.]log`
- `C:\Users\Public\webcam_debug[.]log`
- `C:\Users\Public\file_debug[.]log`
- `C:\Users\Public\blackout_debug[.]log`
- `%TEMP%\selfdestruct[.]bat`
- `%TEMP%\update_clean[.]bat`

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE`

**Services**

- `winsvc.exe`
- `WindowsUpdateSvc.exe`

**Scheduled tasks**

- `WmiPrvSE_Update`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `176.100.39[.]86` | yes | static |
| `c2_port` | `443` | yes | static |
| `update_url` | `hxxp://176[.]100[.]39[.]86:8080/version.txt` | yes | static |
| `mutex` | `Global\HellHookBot_SingleInstance_Mutex` | yes | static |
| `install_path` | `%APPDATA%\Microsoft\Network\WmiPrvSE.exe` | yes | dynamic |
| `persistence_task` | `WmiPrvSE_Update` | yes | dynamic |
| `persistence_run_key` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE` | yes | dynamic |
| `encryption_algo` | `AES (encrypted_ping/encrypted_pong; includes AES S-box and inverse S-box, plus CRC32/TEA constants)` | no | static |
| `protocol_handshake` | `HELLHOOK_BOT` | yes | static |
| `campaign_id` | `-` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not judge it as ransomware just because the sample contains AES S-box and CRC32/TEA constants: neither static nor dynamic analysis found file encryption, extension rewriting or ransom notes; its crypto constants serve configuration/network packets.
- Do not describe 176.100.39[.]86:443 as "a usable C2 session established": within the analysis window only multiple TCP connection attempts were observed, with no evidence of handshake responses, command interaction or successful authentication.
- Do not treat LuciferSniff.exe as a completely unrelated clean tool: it is released by the same dropper and executed in the same batch as the RAT; however, whether it actually captures and exfiltrates Wi-Fi/network credentials was not empirically confirmed this time (its interface contains the text "Fictional connection record").
- Do not claim that the scheduled task or registry autostart was verified to take effect after a reboot: only the creation/write actions were observed, and no reboot regression was performed.
- Do not treat WmiPrvSE.exe as a legitimate system component merely because of the Microsoft identifiers in its version resource: its hash, drop location and behavior are all inconsistent with the system WMI service.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `6dd3ee89f1b6d9569d6869798d7a10d74eec1f9057afb01bd53a84ddb2fe5a57`) |

**Limitations and pending verification**

1. The dynamic observation window is about 2 minutes and there is no real external network: on port 443 only connection attempts were seen and no C2 response/commands were obtained, so the c2 item is kept as static and marked pending dynamic confirmation; on 8080 only the HTTP GET for version.txt was seen, and the response content and subsequent download execution were not verified.
2. No browser, wallet, Discord or Steam data was arranged in the guest, so the stealer module was not actually triggered and verified; its capability is judged from the string table, path list and packaging/upload logic.
3. Remote-control capabilities (terminal, screenshot, webcam, black screen, BSOD, shutdown) come from the static command table and API strings and were not delivered item by item for verification.
4. Encrypted fields such as encrypted_ip/encrypted_port in the configuration were not decrypted; the C2 host comes from the plaintext default string and runtime connections, and port 443 comes from runtime connections and the code default value 0x1bb.
5. Family attribution is based on the sample's self-naming strings (HELLHOOK_BOT / mutex / log prefixes), with no external vendor naming cross-validation, so the confidence is medium.
6. The 32-bit dropper's version resource is disguised as LuciferSniff 1.0.0[.]0 (product version 5.6.1), which does not match its real function, so the product origin cannot be determined from it.

## Evidence index

<details>
<summary>Expand 24 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | Main sample sha256/md5/sha1 and size |
| `ev-000002` | scan.imphash | Main sample imphash=80bb3ce6c9b32664c91ff9bbbdc2b96e |
| `ev-000021` | String extraction | String extraction (flag candidate hits are unrelated to this sample) |
| `ev-000028` | Cryptographic constant identification | AES S-box / inverse S-box, CRC32, TEA constant hits |
| `ev-000033` | decompile.ghidra | Decompiled extractNamed @0x401ef0, confirming files are written by offset/length |
| `ev-000035` | decompile.ghidra | Decompiled _WinMain@16 @0x4022e0, confirming it reads itself, locates PAYLOAD_MAGIC, releases and runs two payloads |
| `ref:3c887cf93d` | PE structure parsing | Main sample PE structure: 18 sections, GUI, x86, .rsrc version info, overlay much larger than the image |
| `ref:de012520d2` | Import table parsing | Main sample imports only KERNEL32/msvcrt, consistent with a pure dropper |
| `ref:df8a35c260` | hexdump/parse | Located the overlay payload header: PAYLOAD_MAGIC + offsets/lengths/filenames of the two payloads |
| `ref:e2912e9831` | PE structure parsing | stage2 LuciferSniff.exe (x64, 3.87MB) structure |
| `ref:354fcd06c2` | PE structure parsing | stage2 WmiPrvSE.exe (x64) structure |
| `ref:db4b20558b` | pefile | WmiPrvSE.exe version resource forged as Microsoft WMI Provider Host; LuciferSniff.exe version is 5.6.1 |
| `ref:60a071a43b` | scan/strings | RAT behavior strings: C2, mutex, persistence, stealing, remote control, anti-VM |
| `ref:95779eea92` | network monitor | Runtime HTTP GET /version.txt, Host 176.100.39[.]86:8080 |
| `ref:6aa71bbda5` | network monitor | Runtime WmiPrvSE.exe repeatedly connects to 176.100.39[.]86:443 and 8080 |
| `ref:146c3d6632` | dynamic process telemetry | Process tree: sample(7376)→temp dir WmiPrvSE.exe(4556)→AppData WmiPrvSE.exe(4252) and LuciferSniff.exe(2208) |
| `ref:cfad35712a` | registry telemetry | HKCU Run\WmiPrvSE writes its own path |
| `ref:b5fffcce7f` | process/registry telemetry | schtasks creates/deletes WmiPrvSE_Update and the Tasks file is generated |
| `c2_evidence:1a8ea1b9` | Connection evidence extraction | Dynamic network monitoring recorded 11 connection attempts to 176.100.39[.]86:443, 176.100.39[.]86:8080; no complete session captured |
| `telemetry:1a8ea1b9` | Dynamic telemetry | Dynamic telemetry recorded: Run key added 1, modified 0; monitoring component registry events 1; monitoring component process/file events 131; ETW short-lived process events 4; tool/system noise filtered 22 |
| `etw:1a8ea1b9:7376` | Process event monitoring | Short-lived process event: 1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a.exe (pid 7376; MD5=CC0A85264A7FF146CE12BBBDE622E2A0,SHA256=1A8EA1B940FF4B9F4A7AC1B45E386CAECBC8BCC48FD7296FEE0B54CC2E62279A,IMPHASH=80BB3CE6C9B32664C91FF9BBBDC2B96E) |
| `etw:1a8ea1b9:4556` | Process event monitoring | Short-lived process event: WmiPrvSE.exe (pid 4556; MD5=4098FE8998EB3DA4C7EDFBAC026C95C8,SHA256=6DD3EE89F1B6D9569D6869798D7A10D74EEC1F9057AFB01BD53A84DDB2FE5A57,IMPHASH=AE6B72C088747D8966687089937B1C81) |
| `etw:1a8ea1b9:2208` | Process event monitoring | Short-lived process event: LuciferSniff.exe (pid 2208; MD5=82BEE77BEA03D0E36F2D3E03F85D3C72,SHA256=B1D383E9DAFB9D0D8D19CFCBFDC98DB92F8914AD26AC9E9A4E509110F84FC48E,IMPHASH=0B627C0F30180BC1CE59D797127F8C3F) |
| `etw:1a8ea1b9:4252` | Process event monitoring | Short-lived process event: WmiPrvSE.exe (pid 4252; MD5=4098FE8998EB3DA4C7EDFBAC026C95C8,SHA256=6DD3EE89F1B6D9569D6869798D7A10D74EEC1F9057AFB01BD53A84DDB2FE5A57,IMPHASH=AE6B72C088747D8966687089937B1C81) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
