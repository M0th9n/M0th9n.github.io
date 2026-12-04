---
title: "Malware Sample Analysis: SourceUse HVNC (PE · exe · fbe23807)"
listTitle: "SourceUse HVNC · fbe23807"
published: 2026-12-03
draft: false
description: "Malicious (medium confidence): SourceUse HVNC · rat/backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["SourceUse HVNC", "rat", "backdoor", "PE"]
family: "SourceUse HVNC"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-SourceUse-HVNC-fbe23807"
---

> [!WARNING]
> **Verdict: Malicious** · Family **SourceUse HVNC** (uncertain) · Confidence **Medium**
> 
> Aliases: sourceuse, SU-HVNC, WinUpdate HVNC
> 
> The sample is an HVNC remote-control implant built with Go/cgo: its embedded configuration is wrapped at the end of the file with the SRCUSECFG1 magic plus an 8-byte XOR key, and decryption yields four C2 servers, a 32-character shared secret, and an agent_id; the code includes screen capture (BitBlt/GetDIBits+WebP), hidden desktop (CreateDesktopW/winsta0\default), keyboard/mouse injection, UIA clicking/text retrieval, clipboard reading, session 0 restart into the user desktop, self-deletion, and Task Manager termination. In real execution the process continuously issues WebSocket Upgrade requests to the four configured C2s carrying X-SU-Secret, which is clear remote-control communication behavior.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **SourceUse HVNC** · Aliases sourceuse, SU-HVNC, WinUpdate HVNC · _uncertain_ |
| Confidence | **Medium** |
| Behavior classes | rat · backdoor |
| Difficulty | medium |
| First seen | 2026-12-02 06:36:31 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">WebSocket callback to C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Rotates across multiple servers</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Screen capture on hidden desktop</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Run browser on hidden desktop</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270` |
| MD5 | _not recorded_ |
| Size | 6,813,984 bytes (6.5 MB) |
| Type | PE · `exe` |
| IMPHASH | `9b5884549c7a85969e1781bb9f3329f4` |
| TLSH | `T137665A07FCA569E9C0AED1308A769122BB317C491B2127E71B90F7382F76BD06D79358` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 6.29 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **9** are obtainable statically and **2** were obtained through dynamic analysis.

### 1. Decrypt embedded config

`T1027` · Confidence **High** · Static

It searches the end of its own file for the SRCUSECFG1 magic, reads the 4-byte length preceding it, then decrypts the JSON configuration (server list, secret, agent_id, salt, heartbeat interval) with a bitwise rotating XOR using the 8-byte key su5x0r7Q.

> **Evidence**: 0x14024250a XOR loop (movzx r8d,[rcx+rdx] / movzx r9d,[key+r10] / xor r8d,r9d / mov [rax+rcx],r8b), key table @0x140400664 = 'su5x0r7Q'; end-of-file 0x112 length + 'SRCUSECFG1'
> 
> **Source**: `ref:cca50fcf1d` · `ref:8a1770bead` · `ref:40a107068f`

### 2. WebSocket callback to C2

`T1071.001` · Confidence **High** · Dynamic

It sends WebSocket upgrade requests to the configured servers: GET /ws/agent-hvnc?aid=c08a4920, carrying Connection: Upgrade, Upgrade: websocket, Sec-WebSocket-Key, and the authentication header X-SU-Secret.

> **Evidence**: dynamic sandbox network log: process 4548 GET /ws/agent-hvnc?aid=c08a4920 HTTP/1.1; Host: copperlark[.]cyou:80; X-SU-Secret: 2560e8219851aadbdd52c3d2bd307aca
> 
> **Source**: `ref:6991c99673` · `ref:888d55cba8`

### 3. Rotates across multiple servers

`T1008` · Confidence **High** · Dynamic

Within about 3 to 5 seconds it connects in turn to copperlark[.]cyou:80, copperlark[.]cyou:443, 93.152.221[.]172:7777, and driftwillow[.]cyou:443, forming multi-channel callback and failover.

> **Evidence**: all four Hosts appear in the dynamic sandbox network log; system event telemetry records DNS queries from process 4548 for copperlark[.]cyou and driftwillow[.]cyou (from 02:30:16)
> 
> **Source**: `ref:888d55cba8` · `ref:27bf35963f` · `ref:97042b42c8`

### 4. Screen capture on a hidden desktop

`T1113` · Confidence **High** · Static

It captures window images with GDI screen grabbing (BitBlt/StretchBlt/GetDIBits), encodes them into WebP frames with chai2010/webp, and sends them over WebSocket; the capture targets include browser windows such as Chrome/Edge/Brave/Opera/Vivaldi/Firefox.

> **Evidence**: symbols main.(*capturer).grab/wallLoop, main.(*webpFrameEncoder).encode; strings BitBlt/StretchBlt/GetDIBits/PatBlt and github[.]com/chai2010/webp@v1.4.0
> 
> **Source**: `ref:a14bd68c9a` · `ref:6eac364fdf` · `ref:80cc79420d`

### 5. Create a hidden desktop to run a browser

`T1564.003` · Confidence **High** · Static

It calls CreateDesktopW to create a hidden desktop, switches to it with SetThreadDesktop, launches the browser with --user-data-dir, and posts its window on winsta0\default so that the victim host cannot see the browsing session.

> **Evidence**: strings CreateDesktopW/SetThreadDesktop/winsta0\default/--user-data-dir/hvnc-browser/hvnc-stealth-; functions main.createHiddenDesktop/spawnOnDesktop
> 
> **Source**: `ref:d5c4e0a077` · `ref:6eac364fdf`

### 6. Keyboard/mouse injection and UIA operations

`T1219` · Confidence **High** · Static

It simulates mouse and keyboard input through SendInput, MapVirtualKeyW, ScreenToClient, and so on; through UIA interfaces (uiaClickAt/uiaClickInWindow/uiaCopyText/uiaTextSelection) it remotely clicks controls and reads control text.

> **Evidence**: functions main.sendMouseButton/handleInput/inputThread/uiaClickAt/uiaCopyText; strings SendInput/MapVirtualKeyW/ScreenToClient
> 
> **Source**: `ref:80cc79420d` · `ref:a14bd68c9a`

### 7. Read clipboard text

`T1115` · Confidence **High** · Static

It opens the clipboard and reads its text content, and together with UIA text selection sends back content copied on the victim host.

> **Evidence**: functions main.readClipboard/main.uiaTextSelection; strings OpenClipboard/GetClipboardData/CloseClipboard/copytext/getclip
> 
> **Source**: `ref:d5c4e0a077` · `ref:80cc79420d`

### 8. Session 0 restart into the user desktop

`T1134.002` · Confidence **High** · Static

When it detects that it is running in a non-interactive session, it uses WTSQueryUserToken to obtain the console user token, restarts itself in the interactive session with that token, and sanitizes environment variables such as USERPROFILE.

> **Evidence**: strings session 0: respawned from user temp %s (pid %d), session 0: WTSQueryUserToken failed, env sanitized; functions main.reexecInUserSession/sanitizeUserEnv
> 
> **Source**: `ref:d5c4e0a077` · `ref:80cc79420d`

### 9. Terminate Task Manager and browsers

`T1562.001` · Confidence **High** · Static

It enumerates windows and processes, terminates Taskmgr.exe, and cleans up leftover browser processes and orphan modules to reduce the chance of detection.

> **Evidence**: functions main.killTaskmgr/killChildren/killOrphanModules/killbrowsers; strings Taskmgr.exe, tasklist, taskkill, robocopy, profiles
> 
> **Source**: `ref:80cc79420d` · `ref:919bcdebe1`

### 10. Self-deletion and old module cleanup

`T1070.004` · Confidence **High** · Static

On run or exit it deletes its own file and cleans up old-version modules and temporary files to reduce on-disk traces.

> **Evidence**: functions main.selfDelete/main.cleanOldModules/main.sameFile; calls os.RemoveAll/filepath.Glob
> 
> **Source**: `ref:80cc79420d`

### 11. SOCKS5 proxy support

`T1090` · Confidence **Medium** · Static

It uses the SOCKS5 proxy dialer implementation of gorilla/websocket, and can connect to C2 through a proxy.

> **Evidence**: symbols github[.]com/gorilla/websocket.proxy_SOCKS5/(*proxy_socks5).Dial; string socks5
> 
> **Source**: `ref:a14bd68c9a` · `ref:80cc79420d`


## IOC (defanged)

### Network

> Grading note: the network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have already been verified in a controlled environment.

:::note
**Connection observed dynamically**: the sample actually opened TCP connections to this target (retrying several times within a short period).
:::

:::caution
**Still unverified on the real server side**: the connections/handshakes above were completed with a locally controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://copperlark[.]cyou:80` | 80 | c2 | dynamic | observed |
| http | `hxxps://copperlark[.]cyou:443` | 443 | c2 | dynamic | observed |
| http | `hxxp://93[.]152[.]221[.]172:7777` | 7777 | c2 | dynamic | observed |
| http | `hxxps://driftwillow[.]cyou:443` | 443 | c2 | dynamic | observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for troubleshooting reference only.

**Drop paths**

- `%USERPROFILE%\hvnc.log` (high confidence)
- `%APPDATA%\hvnc-browser-*` (high confidence)
- `%TEMP%\hvnc-stealth-*` (high confidence)
- `%TEMP%\hvnc-note-*` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `copperlark[.]cyou; driftwillow[.]cyou; 93[.]152[.]221[.]172` | yes | static |
| `c2_ports` | `80, 443, 7777` | yes | static |
| `c2_uri` | `/ws/agent-hvnc?aid=c08a4920` | yes | static |
| `auth_header` | `X-SU-Secret: 2560e8219851aadbdd52c3d2bd307aca` | yes | static |
| `agent_id` | `c08a4920` | yes | static |
| `interval` | `15` | no | static |
| `config_encoding` | `trailing 10-byte magic SRCUSECFG1; the 4 bytes before it are the plaintext length; body XOR-rotated with the 8-byte key su5x0r7Q` | yes | static |
| `salt` | `6cf898642a67bf14` | no | static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxp://copperlark[.]cyou:80`, `hxxps://copperlark[.]cyou:443`, `hxxp://93[.]152[.]221[.]172:7777`, `hxxps://driftwillow[.]cyou:443` (ports 80, 443, 7777); use DNS/proxy logs to trace back historical resolution and connections to the same targets.
- **Host side**: investigate the creation/writing of `%USERPROFILE%\hvnc.log`, `%APPDATA%\hvnc-browser-*`, `%TEMP%\hvnc-stealth-*` and their parent process chain to determine whether they are sample drop or persistence locations.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## Don't Misread This

:::important
The following conclusions are **easy to get wrong**; keep them in mind when citing this report.

- Do not judge that the payload uses AES encryption based only on AES S-box/SHA-256 constants: these constants come from the Go standard library TLS/crypto, and the sample shows no custom AES payload wrapper.
- No registry Run key, service, or scheduled task writes were observed, so the sample cannot be claimed to have persistence.
- No browser passwords, cookies, wallets, or bulk file theft were observed, so it cannot be classified as a stealer.
- No lateral movement or ransomware encryption behavior was observed, so it must not be reported as worm/ransomware.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | no |

**Limitations and open questions**

1. The C2 addresses, ports, URI, secret, and agent_id come from static decryption of the embedded configuration; although a complete WebSocket Upgrade request was observed dynamically, no server response was recorded, so a successful C2 session is unconfirmed, and the related entries are recorded as static with pending_dynamic_verify retained.
2. No registry Run key, service, scheduled task, or Startup folder writes were observed within the dynamic run window, so persistence capability cannot be confirmed.
3. The sample was run in an interactive session and did not trigger the session 0 restart path; that capability is inferred from static code and strings.
4. The anti-debugging fragments (rdtsc timing, int 2Dh, cpuid, GetThreadContext) were not confirmed by call chain and are not treated as behavior conclusions.
5. In the sandbox baseline, Defender real-time/behavior monitoring was off (an environment preset), so it cannot be inferred from this that the sample modified security software.
6. No winupdate.json/sourceuse.json was observed being written to disk; the related file names appear only as built-in naming strings.

## Evidence Index

<details>
<summary>Show 25 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:a1f59d7ca0` | Sample triage | sha256/imphash/12 sections/entropy/import-export statistics, no packing signal |
| `ref:c1d6726a93` | PE structure parsing | AMD64 GUI PE, 12 sections, exports _cgo_stub_export, imagebase 0x140000000 |
| `ref:a65cc8c585` | Import table parsing | 112 imported symbols, KERNEL32 + CRT; network APIs loaded dynamically via strings |
| `ref:28523a63b5` | pe.exports | sole export _cgo_stub_export (DLL name a.out.exe), indicating a cgo build |
| `ref:a14bd68c9a` | String extraction | 18069 ASCII strings, including HVNC/browser/clipboard/anti-debugging related text |
| `ref:190972ccdd` | Cryptographic constant identification | AES/SHA-256/CRC32/base64 constants (from the Go standard library and TLS) |
| `ref:795d301e48` | unpack.detect | no packing signal |
| `ref:e4f3fb8f76` | unpack.antidebug | static hits on GetThreadContext/rdtsc/int 2Dh/cpuid (call chain unverified) |
| `ref:22b7b2e47b` | script | parsed Go buildinfo: go1.26.4, path sourceuse/hvnc, mod sourceuse, dependencies webp v1.4.0/gorilla-websocket v1.5.3, CGO_ENABLED=1 |
| `ref:40a107068f` | script | identified a 288-byte overlay: 278 bytes of data + 10-byte SRCUSECFG1 magic |
| `ref:8a1770bead` | script | disassembled the 0x140242500 region, locating the 8-byte rotating XOR decryption loop and the key table address 0x140400664 |
| `ref:cca50fcf1d` | script | decrypted the embedded configuration with su5x0r7Q, yielding JSON with server(s)/secret/agent_id/salt/interval |
| `ref:d5c4e0a077` | String extraction | context hits for CreateDesktopW/winsta0/hvnc-browser/SRCUSECFG1/winupdate.json/X-SU-Secret and more |
| `ref:919bcdebe1` | String extraction | context hits for /ws/agent-hvnc?aid=, tasklist/taskkill/robocopy/profiles/findapps and other command strings |
| `ref:80cc79420d` | String extraction | Go symbol table: main.(*capturer)/webpFrameEncoder/uia*/readClipboard/reexecInUserSession/selfDelete and more |
| `ref:6eac364fdf` | script | field-by-field output of the decrypted configuration, with hits on browser/clipboard/keyboard-related keywords |
| `ref:8ffed7f0ae` | Dynamic analysis platform | real dynamic detonation: sample started as PID 4548, memory dumps collected at 2 time points, rolled back after collecting network and telemetry |
| `ref:97042b42c8` | Dynamic analysis platform | timeline: sample created at 02:30:06, wrapped up at 02:33:05, no child process candidates |
| `ref:888d55cba8` | Dynamic analysis platform | network log: DNS/HTTP records for four C2s, including GET /ws/agent-hvnc?aid=c08a4920 and X-SU-Secret |
| `ref:6991c99673` | Dynamic analysis platform | full header sample of the WebSocket Upgrade request (Host copperlark[.]cyou:80) |
| `ref:27bf35963f` | Dynamic analysis platform | system event telemetry: DNS queries by PID 4548 for copperlark[.]cyou/driftwillow[.]cyou |
| `ref:3960387611` | Dynamic analysis platform | process telemetry: only analysis tools/system rundll32, no sample-spawned child processes |
| `c2_evidence:fbe23807` | Connection evidence extraction | dynamic network monitoring recorded 227 connection attempts to 93.152.221[.]172:7777, copperlark[.]cyou:443, copperlark[.]cyou:80, driftwillow[.]cyou:443; no complete session captured |
| `telemetry:fbe23807` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 271; ETW short-lived process events 1; tool/system noise filtered 22 entries |
| `etw:fbe23807:4548` | Process event monitoring | short-lived process event: fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270.exe (pid 4548; MD5=4EDE02125CDB941619A747804E6B1B41,SHA256=FBE2380741FB39DB648FA3254702C3ADE2BFB722FDD34FDDEBDB3C680E2A5270,IMPHASH=9B5884549C7A85969E1781BB9F3329F4) |

</details>

---

_This sample is not shared; IOCs are defanged. For security research only._
