---
title: "Malware Sample Analysis: SalatStealer (PE · exe · fccddb03)"
listTitle: "SalatStealer · fccddb03"
published: 2026-12-06
draft: false
description: "Malicious (high confidence): SalatStealer · stealer/rat · difficulty medium · dynamic sandbox + static decompilation"
tags: ["SalatStealer", "stealer", "rat", "PE"]
family: "SalatStealer"
behaviors: ["stealer", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-SalatStealer-fccddb03"
---

> [!WARNING]
> **Verdict: Malicious** · Family **SalatStealer** · Confidence **High**
>
> Aliases: Salat, Salat Stealer, salat
>
> This sample is SalatStealer 0.28.2 (x86) compiled with Go 1.24. Static symbols/disassembly show AES-GCM configuration decryption, browser and crypto-wallet credential theft, keylogging, screen and camera capture, remote commands, a SOCKS5 proxy, and scheduled-task persistence; in a live dynamic sandbox it was observed continuously sending 88-byte heartbeats to sa1atik[.]cn after launch and resolving C2 via TON DNS and DoH, behavior consistent with a stealer trojan.

## Overview

| Item | Content |
|:--|:--|
| Family | **SalatStealer** · aliases Salat, Salat Stealer, salat |
| Confidence | **High** |
| Behavior class | stealer · rat |
| Difficulty | medium |
| First seen | 2026-12-05 16:05:22 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb/) |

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
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Beacon to sa1atik[.]cn</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">C2 via TON DNS</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Covert DoH resolution</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Steal browser credentials</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb` |
| MD5 | _Not recorded_ |
| Size | 12,570,112 bytes (12.0 MB) |
| Type | PE · `exe` |
| IMPHASH | `1aae8bf580c846f39c71c05898e57e88` |
| TLSH | `T12FC65C11FACB54F6F9036831416BB27F23315D048B28DB9BEB583B6BF877691186A305` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 6.64 (`.reloc`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**12** behaviors in total, each backed by evidence; **9** are statically available and **3** were obtained through dynamic analysis.

### 1. Decrypt embedded config

`T1140` · Confidence **High** · Static

At startup it derives a key from MD5, decrypts the embedded configuration block with AES-GCM, and assembles 3 candidate C2 endpoints at 0xFADE48.

> **Evidence**: main.dec@0x4D3070 calls crypto/aes.NewCipher@0x6215F0 and crypto/cipher.NewGCM@0x53D580; main.main@0x4D5310 writes 0xFADE48/0xFADE4C/0xFADE50.
>
> **Source**: `ev-000036` · `ref:2e279dcbd4` · `ref:599f2f0fe3`

### 2. Beacon to sa1atik[.]cn

`T1071.001` · Confidence **High** · Dynamic

After running, it resolves and contacts sa1atik[.]cn:443 roughly every 15 seconds, sending GET /sa1at/ with an 88-byte request body, Content-Type application/octet-stream, and User-Agent Go-http-client/1.1.

> **Evidence**: Dynamic sandbox network monitoring logs and monitoring component DNS records: PID 4632 has been continuously requesting sa1atik[.]cn since 01:16:21, GET /sa1at/, Content-Length: 88.
>
> **Source**: `ev-000037` · `ref:83d535059d`

### 3. C2 via TON DNS

`T1102` · Confidence **High** · Dynamic

Resolves remoteadministratortool[.]ton via tonapi[.]io and submits the webratxaye1 record to the TON API's dnsresolve method, using the TON domain as a C2 discovery/update channel.

> **Evidence**: Dynamic requests GET hxxps://tonapi[.]io/v2/dns/remoteadministratortool[.]ton/resolve and POST ton[.]access[.]orbs[.]network/.../runGetMethod, with the stack decoding to ton\0webratxaye1.
>
> **Source**: `ev-000037` · `ref:83d535059d`

### 4. Covert DoH resolution

`T1071.004` · Confidence **High** · Dynamic

Sends DoH/HTTP3 queries to dns[.]google, cloudflare-dns[.]com, and 1.1.1[.]1 on port 443, bypassing local DNS logs and hijacking.

> **Evidence**: Network monitoring records continuous UDP/TCP requests from PID 4632 to dns[.]google, cloudflare-dns[.]com, and 1.1.1[.]1:443; the binary embeds three DoH query templates.
>
> **Source**: `ev-000037` · `ev-000036`

### 5. Steal browser credentials

`T1555.003` · Confidence **High** · Static

Enumerates Chrome/Edge/Brave/Firefox/Yandex and other browsers, reads Login Data, Cookies, and Web Data, and uses IElevator/App-Bound decryption plus DPAPI master-key unwrapping to export accounts, cookies, and autofill data.

> **Evidence**: Functions main.getChromeLogins@0x4F2CE0, main.getChromeCookies@0x4F3470, main.getGeckoLogins@0x4EAB20, main.getChromeAutofils@0x4EC040, main.GetAppBoundKey@0x4FCB50; strings Login Data, Local State, key4.db, nssPrivate.
>
> **Source**: `ev-000036` · `ref:3d2efa9057` · `ref:5e7492eeb5`

### 6. Impersonate SYSTEM to read DPAPI

`T1134.001` · Confidence **High** · Static

Finds lsass.exe and duplicates and impersonates the SYSTEM token to decrypt DPAPI-protected browser and system data.

> **Evidence**: Functions main.findLsassProcess@0x4F8D00, main.getSystemToken@0x4F9220, main.impersonateSystem@0x4F9580, main.DPAPI@0x4F96D0; strings failed to find LSASS process / failed to impersonate SYSTEM.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 7. Steal wallets and Steam data

`T1005` · Confidence **High** · Static

Collects data from multiple crypto wallets including Exodus, AtomicWallet, MetaMask, Trust Wallet, and TonKeeper, and parses Steam loginusers.vdf/ssfn plus Discord and Telegram session files.

> **Evidence**: main.getBC@0x4DE1A0, main.getSteams@0x4EF0D0, main.parseVdf@0x4EEDA0, main.getDiscord@0x4EB770; strings SteamTokens.txt, DiscordTokens.txt, TelegramDesktop\tdata, Jaxx/Exodus/AtomicWallet/TonKeeper.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 8. Global keylogging

`T1056.001` · Confidence **High** · Static

Registers a global window event hook via SetWinEventHook, records ordinary keys, function keys, and special keys, and combines them with the foreground window title and clipboard contents into a keystroke log.

> **Evidence**: main.startKeylogger@0x4CA9E0, main.runKeylogger@0x4D1D30, main.keyPressCallback@0x4D16E0, main.SetWinEventHook@0x4D1430, main.specialKeyName@0x4D0BA0; strings [AFK] and the special key name table.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 9. Screen and webcam capture

`T1113` · Confidence **High** · Static

Enumerates multiple monitors and continuously captures/pushes screen streams, while downloading %TEMP%\ffmpeg.exe for webcam and microphone capture.

> **Evidence**: main.getScreen@0x4D2150, main.sendScreen@0x4D2310, main.screenStream@0x4CACF0, main.getWebcams@0x4CBB50, main.getMics@0x4CBE00; string ${TEMP}\ffmpeg.exe.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 10. Remote commands and file retrieval

`T1059.003` · Confidence **High** · Static

Accepts remote instructions over a WebSocket session, executes cmd.exe commands, starts an interactive shell, and downloads/uploads files and packages directories for exfiltration.

> **Evidence**: main.(*wsSess).shellCommand@0x4C9DD0, startShell@0x4CA110, execCommand@0x4C7630, main.downloadFile@0x4CAED0, main.zipFiles@0x4CCD40; strings cmd.exe, /PID, taskkill.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 11. Establish a SOCKS5 proxy

`T1090` · Confidence **High** · Static

Embeds a SOCKS5 server plus p2p/proxy forwarding logic, turning the victim host into a remotely usable proxy node.

> **Evidence**: main.p2pSocks@0x4CD7F0, main.proxySocks@0x4CDA50, main.(*socks5Conn).Serve@0x4CE340, main.(*wsSess).p2p@0x4CF4C0.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`

### 12. Scheduled-task persistence

`T1053.005` · Confidence **Medium** · Static

Copies itself to a random directory under %APPDATA% and persists as bibawinv.exe, creates a randomly named scheduled task via taskmaster, and also writes the HKCU Run registry key for autostart.

> **Evidence**: main.staticinstall@0x4DA4F0, main.newTask@0x4DB4A0, main.getRandomFolders@0x4DB1F0; strings bibawinv.exe, CurrentVersion\Run, Software\Microsoft\Windows\CurrentVersion.
>
> **Source**: `ev-000036` · `ref:3d2efa9057`


## IOC (defanged)

### Network

> Grading criteria: network targets are all sample-specific addresses, treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Not yet verified on the real server side**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://sa1atik[.]cn/sa1at/` | 443 | c2 | Dynamic | Observed |
| other | `remoteadministratortool[.]ton` | 443 | c2 | Static | ⏳ Not observed |
| other | `webratxaye1[.]ton` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `Global\version` (high confidence)

**Dropped paths**

- `%APPDATA%\bibawinv.exe` (context)
- `%TEMP%\ffmpeg.exe` (high confidence)
- `%TEMP%\chunk` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `sa1atik[.]cn` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/sa1at/` | Yes | Dynamic |
| `c2_resolver` | `remoteadministratortool[.]ton; webratxaye1 record (TON DNS)` | No | Static |
| `encryption_algo` | `AES-GCM (config decryption); DPAPI/App-Bound Encryption (browser keys)` | No | Static |
| `mutex` | `Global\version` | No | Static |
| `install_path` | `%APPDATA%\bibawinv.exe` | No | Static |
| `build_version` | `0.28.2 (x86)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://sa1atik[.]cn/sa1at/`, `remoteadministratortool[.]ton`, and `webratxaye1[.]ton` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: Investigate the creation/writes of `%TEMP%\ffmpeg.exe` and `%TEMP%\chunk` and their parent process chains to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: Check the registry key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and compare it against the host's service/scheduled-task baseline.
- **Detection clue**: Use the mutex `Global\version` as a process/memory scanning signature.

> The above is a draft of handling recommendations based on this report's evidence; verify in the target environment before deploying blocking/alerting rules.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- Do not assert that this run successfully stole and exfiltrated browser credentials, wallet, or session data; dynamic analysis only confirmed the C2 heartbeat, DoH, and TON DNS resolution.
- Do not classify the sample as ransomware, a miner, or a pure downloader; no file encryption, mining, or standalone payload delivery was found.
- Do not attribute the disabled Defender real-time protection to the sample; that state was present in the pre-run baseline.
- Do not assert the true ownership or geolocation of the C2 domains or TON records; domain resolution results came from the controlled sandbox's spoofed DNS.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The configuration is AES-GCM encrypted, and the full plaintext configuration was not recovered offline; the C2 and TON records come from live run observations, and no plaintext sa1atik[.]cn exists in the static file.
2. Browser/wallet theft or data exfiltration was not observed within the sandbox window; those capabilities are supported by static evidence from function names, imports, and strings.
3. The complete HTTP response body was not captured; the C2 determination is based on the full request line/headers captured by network monitoring and on monitoring component DNS resolution records.
4. %APPDATA%\bibawinv.exe and Global\version in host_iocs are candidates derived from static strings/functions and require manual review.
5. Defender real-time protection and similar states during the sandbox run are pre-set baseline and cannot be attributed to the sample; no registry/scheduled-task creation events were observed.

## Evidence Index

<details>
<summary>Expand 10 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash & fingerprint | sha256=fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb |
| `ref:64533050ca` | PE structure parsing | PE32 i386, entry RVA 0x79370, 6 sections, no anomalies |
| `ref:5e7492eeb5` | Import table parsing | Imports only 44 symbols from KERNEL32.DLL, consistent with Go static linking |
| `ref:3d2efa9057` | String extraction | The flag false positive is actually a QUIC/HTTP3 constant; browser/wallet/Steam/Telegram paths and DoH templates found |
| `ev-000036` | evidence.record | Static analysis of the Go pclntab function table and embedded strings, confirming the salat module and key functions |
| `ref:83d535059d` | Dynamic analysis platform | Live sandbox detonation of PID 4632, timeline and dump artifacts (no child processes, 0 suspicious) |
| `ev-000037` | evidence.record | Network monitoring/telemetry parsing: sa1atik[.]cn GET /sa1at/ heartbeat, TON DNS and DoH resolution |
| `c2_evidence:fccddb03` | Connection evidence extraction | Dynamic network monitoring recorded 12 connection attempts to sa1atik[.]cn:443; no complete session captured |
| `telemetry:fccddb03` | Dynamic telemetry | Dynamic telemetry recorded: 235 monitoring component process/file events; 1 ETW short-lived process event; 24 filtered tool/system noise entries |
| `etw:fccddb03:4632` | Process event monitoring | Short-lived process event: fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb.exe (pid 4632; MD5=FBD1E3B2DB5DEDF2507E06C7DEB6D57F,SHA256=FCCDDB035E9D1D61FAB8298D384DA68A4E29705EAF19CBF1D2D3FD8524FE14BB,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
