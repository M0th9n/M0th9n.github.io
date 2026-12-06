---
title: "Malware Sample Analysis: DTS Stealer (PE · exe · 8efe1f04)"
listTitle: "DTS Stealer · 8efe1f04"
published: 2026-12-05
draft: false
description: "Malicious (low confidence): DTS Stealer · stealer/rat/downloader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["DTS Stealer", "stealer", "rat", "downloader", "PE"]
family: "DTS Stealer"
behaviors: ["stealer", "rat", "downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-05-DTS-Stealer-8efe1f04"
---

> [!WARNING]
> **Verdict: Malicious** · Family **DTS Stealer** (doubtful) · Confidence **Low**
> 
> Aliases: DTS, Discord Token Stealer
> 
> Static evidence shows the sample carries an embedded PE encrypted with a single-byte XOR, which after decryption is used for App-Bound Encryption key extraction and browser credential theft, and it includes syscall-level remote process injection; during dynamic execution the sample was observed self-spawning a --miner-bootstrap child process, writing an HKCU Run autostart entry, resolving the C2 domain av[.]bombay[.]st via DoH, and reporting a full host fingerprint via HTTPS POST /<random path>?action=init. The credential-theft and remote-control intent is clear, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **DTS Stealer** · aliases DTS, Discord Token Stealer · _doubtful_ |
| Confidence | **Low** |
| Behavior class | stealer · rat · downloader |
| Difficulty | hard |
| First seen | 2026-12-05 13:23:30 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt resource payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">syscall remote injection</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Steal browser data</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Extract Chrome ABE key</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write boot autostart</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405` |
| MD5 | _not recorded_ |
| Size | 3,832,320 bytes (3.7 MB) |
| Type | PE · `exe` |
| IMPHASH | `83ec2854f0fedbef5d926efe60a21b4e` |
| TLSH | _not collected_ |
| Compile time | 2024-08-19 07:59:47 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.53 (`99eSNYW`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **7** are statically obtainable and **4** were obtained through dynamic analysis.

### 1. Decrypt resource payload

`T1027` · Confidence **High** · Static

After startup it reads RCDATA entry #10 (236544 bytes) from the resource directory, decrypts the embedded AMD64 PE with a single-byte 0x5A XOR, and parses the Bootstrap entry offset within it.

> **Evidence**: Resource RVA 0x3820a0; after decoding, MZ at offset 160, PE timestamp 0x6B14ADE1; output sha256 c97e82e6be001b3cb4c89c743de90873d59eb302d3863688077278cc7f7124ef
> 
> **Source**: `ev-000021`

### 2. syscall remote injection

`T1055` · Confidence **High** · Static

In the target process it allocates memory via syscalls, writes the decrypted payload and parameters, changes protection to PAGE_EXECUTE_READ, and creates a remote thread via syscall to execute (logs: Allocating memory in target process via syscall / Creating remote thread via syscall).

> **Evidence**: 0x14022cca0 (RVA 0x22cca0) decompilation shows the NtAllocate/NtWrite/NtProtect/NtCreateThread sequence; log strings at RVA 0x2f16e0 and 0x2f1800
> 
> **Source**: `ev-000020` · `ev-000022`

### 3. Steal browser data

`T1555.003` · Confidence **High** · Static

It embeds SQLite and nlohmann::json, and collects Chrome, Edge, and Brave cookies, saved passwords, bank cards, and IBANs classified as COOKIES/PASSWORDS/CARDS/IBANS/TOKENS.

> **Evidence**: Strings COOKIES:/PASSWORDS:/CARDS:/IBANS:/TOKENS: start at RVA 0x2F1A08; SQLite core strings near RVA 0x2A9BE0
> 
> **Source**: `ev-000017`

### 4. Extract Chrome ABE key

`T1555.003` · Confidence **High** · Static

The embedded component reads app_bound_encrypted_key from Local State in the Chrome/Edge/Brave user directories, and injects into chrome.exe chromelevator-style to call the decryption interface; there is also a Copilot App-Bound Encryption variant.

> **Evidence**: Embedded PE strings app_bound_encrypted_key, \Google\Chrome\User Data\Local State, \BraveSoftware\Brave-Browser\User Data\Local State; main program RVA 0x2F18A0 App-Bound Encryption Key, 0x2F1CD8 chromelevator hint
> 
> **Source**: `ev-000021` · `ev-000017`

### 5. Harvest Discord tokens

`T1528` · Confidence **High** · Static

Using a forged Discord client UA, it accesses interfaces such as /users/@me, billing, guilds, relationships, and connections, collecting token accounts, Nitro type, billing (PayPal, card last digits), servers, and friend relationships, with DTS_DISCORD_MAX_ACCOUNTS limiting the harvest count.

> **Evidence**: String /users/@me at RVA 0x28AEF0, billing and premium_type immediately after, DTS_DISCORD_MAX_ACCOUNTS at RVA 0x28AC98; forged Discord UA at 0x28A930
> 
> **Source**: `ev-000017`

### 6. Streaming screen exfiltration

`T1113` · Confidence **Medium** · Static

It captures the desktop via Media Foundation/DXGI and pushes frames to the controller as h264_init/h264_frame JSON messages (including keyframe flag, timestamp, frame size, AVC configuration), falling back to GDI screenshots on failure.

> **Evidence**: RVA 0x29B570 {"type":"h264_init"...}, 0x29B5D0 h264_frame, 0x29B620 screen_error; mf.dll/mfplat.dll/d3d11.dll/dxgi.dll appear in the dynamic memory module list
> 
> **Source**: `ev-000017` · `call:call_43446735282c455694961930`

### 7. Write boot autostart

`T1547.001` · Confidence **High** · Dynamic

At runtime it writes HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery with the value "%APPDATA%\Local\WindowsRecovery\Update.exe", keeping boot autostart under the guise of system recovery.

> **Evidence**: Dynamic registry monitoring: PID 3968 (the sample itself) SetValue Run\WindowsRecovery; the value was absent from the pre-run baseline and present after the run; the sample statically also contains Software\Microsoft\Windows\CurrentVersion\Run and RunOnce strings
> 
> **Source**: `call:call_43446735282c455694961930`

### 8. Call back to C2 and report fingerprint

`T1071.001` · Confidence **High** · Dynamic

It calls back to av[.]bombay[.]st with HTTPS POST /<6-character random string>?action=init, carrying X-License-Key and stub_version=1.3.9, and reports host fingerprints such as computer name, username, OS, volume serial, CPU/GPU/disk/BIOS/SMBIOS/SID/MAC.

> **Evidence**: Dynamic HTTP capture: POST /bYvvt8?action=init, Host: av[.]bombay[.]st, Content-Type: application/x-www-form-urlencoded, Content-Length: 1235; the request body starts with computer_name= and hwid_ fields
> 
> **Source**: `call:call_43446735282c455694961930`

### 9. DoH resolution of C2 domain

`T1071.001` · Confidence **High** · Dynamic

Bypassing local DNS, it sends DoH requests (/dns-query and /resolve) to 1.1.1[.]1, 1.0.0[.]1, and 8.8.8[.]8 to resolve av[.]bombay[.]st and irm.sthmiy5ucbcuk3.exe, then connects directly to the results.

> **Evidence**: Dynamic network log: GET /dns-query?name=av[.]bombay[.]st&type=A (Host 1.1.1[.]1); GET /resolve?name=irm.sthmiy5ucbcuk3.exe&type=A (Host 8.8.8[.]8); then direct TCP to 443
> 
> **Source**: `call:call_43446735282c455694961930`

### 10. Self-spawn bootstrap child process

`T1036` · Confidence **High** · Dynamic

About 2 seconds after startup it re-executes a copy of itself with the command line --miner-bootstrap (parent process 3968 → child process 1160); the child then performs DoH resolution and requests the irm.sthmiy5ucbcuk3.exe host.

> **Evidence**: Process creation event: CommandLine "...8efe1f04...exe" --miner-bootstrap, ParentPid=3968, CurrentDirectory=C:\Windows\system32; statically only mode strings such as --com / --spawn-system exist
> 
> **Source**: `call:call_43446735282c455694961930`

### 11. Fingerprint collection and anti-analysis

`T1497.001` · Confidence **High** · Static

Reads hardware fingerprints such as cpu_brand, mac_address, gpu_name, disk_serial, cpu_signature, gpu_pnp_id, SMBIOS, and Windows ID, and uses cpuid, rdtsc, PEB access, and IsDebuggerPresent for VM/debugger detection.

> **Evidence**: Strings cpu_brand/mac_address/gpu_name/disk_serial start at RVA 0x289D90; anti-debug code rdtsc @RVA 0x20D198, cpuid @0x760C6, PEB gs:[0x60] @0x682A5, int 2Dh @0x7BB50
> 
> **Source**: `ev-000017` · `call:call_26976f1540cd43a29eee8c8d`


## IOC (defanged)

### Network

> Grading basis: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**The real server side remains unverified**: the above connections/handshakes were completed with a local controlled emulation service, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://av[.]bombay[.]st/` | 443 | c2 | Dynamic | Observed |
| dns | `irm[.]sthmiy5ucbcuk3[.]exe` | 443 | download | Dynamic | Observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%APPDATA%\Local\WindowsRecovery\Update.exe` (context)
- `C:\ProgramData\dts_abe_` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery` (high confidence)
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `av[.]bombay[.]st` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/<6-character random string>?action=init` | Yes | Dynamic |
| `license_key` | `E011-C7FE-6217-01C7` | Yes | Dynamic |
| `stub_version` | `1.3.9` | Yes | Dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0[.]0 Safari/537.36` | No | Dynamic |
| `hwid_fields` | `computer_name,username,os_version,volume_serial,cpu_id,total_ram,disk_serial,bios_serial,baseboard,gpu_name,mac_address,windows_id,user_sid,screen_res,smbios_hash,smbios_uuid,system_manufacturer,system_model,cpu_signature,gpu_pnp_id,machine_guid` | No | Dynamic |
| `install_path` | `%APPDATA%\Local\WindowsRecovery\Update.exe` | No | Dynamic |
| `staging_dir` | `C:\ProgramData\dts_abe_` | No | Static |
| `payload_encoding` | `single-byte XOR 0x5A (resource RCDATA #10)` | Yes | Static |
| `embedded_payload_sha256` | `c97e82e6be001b3cb4c89c743de90873d59eb302d3863688077278cc7f7124ef` | No | Static |
| `discord_account_limit_env` | `DTS_DISCORD_MAX_ACCOUNTS` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://av[.]bombay[.]st/`, `irm[.]sthmiy5ucbcuk3[.]exe` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: investigate the creation/writes of `C:\ProgramData\dts_abe_` and the parent process chain, to confirm whether it is a sample drop or persistence location.
- **Persistence triage**: check registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`, `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`, and compare against the host service/scheduled-task baseline.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not judge it a miner merely from the --miner-bootstrap argument: no mining pool connections, hashing processes, or miner programs were observed this time.
- Do not judge it ordinary database/tool software because it statically links SQLite and nlohmann::json: both are used to parse browser databases and construct C2 messages.
- Do not claim that credentials or screen frames were actually stolen this time: the sandbox had no browser login state, and no credential/frame data exfiltration was observed.
- Do not classify it as ransomware: no file encryption, extension tampering, or ransom note was found.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. No C2 response packet was obtained; the license_key, stub_version, and URI pattern in the config all come from the request body, and the server-delivered command set was not observed.
2. Chrome was not installed or logged in within the sandbox, so chrome.exe injection and actual App-Bound key extraction did not occur; they are confirmed only by decompiled code and embedded component strings.
3. The H264 screen stream depends on the media stack and an interactive desktop; this time only the related module loads and protocol strings were observed, with no frame data exfiltration.
4. The anti-VM logic returned vm_detected=0 in the hardware-spoofed sandbox; branch behavior under a real VM/analysis environment was not observed.
5. Key configuration key names and command names use compile-time string encryption and could not all be statically recovered; key names follow the dynamic request body.
6. No mining process or mining-pool traffic matching the --miner-bootstrap name was observed; its real purpose could not be confirmed.
7. No successful exfiltration of credentials, cookies, or screen frames was observed, and the dropped WindowsRecovery\Update.exe file itself was not obtained (only the autostart registry write was seen).

## Evidence Index

<details>
<summary>Expand 13 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash calculation | sha256=8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405, md5=b8edd79ca225251682a8da3b3e04ec3d |
| `ev-000002` | Import table parsing | imphash=83ec2854f0fedbef5d926efe60a21b4e; 6 DLLs, 228 imports, no wininet/ws2_32 static imports |
| `ev-000003` | Triage and section table | 6 randomly named sections, entropy 3.6-6.5, packing score 0, no structural anomalies |
| `ev-000017` | String scan | ASCII 12812 / UTF16LE 287; includes COOKIES/PASSWORDS/CARDS/IBANS/TOKENS, h264_init/h264_frame, DTS_DISCORD_MAX_ACCOUNTS, chromelevator, etc. |
| `ev-000020` | Decompilation | FUN_14022cca0 decompilation: decrypt payload, parse Bootstrap entry, syscall allocate/write/PAGE_EXECUTE_READ/create remote thread |
| `ev-000021` | Script analysis | Resource RCDATA #10 XOR 0x5A decrypts a 236544-byte PE64, sha256 c97e82e6…, containing app_bound_encrypted_key and Local State paths |
| `ev-000022` | Script analysis | Capstone cross-references locate the injection function 0x14022cca0 and syscall injection log strings RVA 0x2f16e0/0x2f1800 |
| `call:call_43446735282c455694961930` | Dynamic sandbox (network capture + process/registry monitoring) | Process 3968 self-spawns --miner-bootstrap child 1160; writes HKCU Run\WindowsRecovery; DoH resolves av[.]bombay[.]st and POST /bYvvt8?action=init reports HWID |
| `call:call_26976f1540cd43a29eee8c8d` | Anti-debug static identification | IsDebuggerPresent, OutputDebugString, rdtsc, int 2Dh, PEB gs:[0x60], cpuid, 7 items in total |
| `c2_evidence:8efe1f04` | Connection evidence extraction | Dynamic network monitoring recorded 5 connection attempts to av[.]bombay[.]st:443 and irm[.]sthmiy5ucbcuk3[.]exe:443; no complete session captured |
| `telemetry:8efe1f04` | Dynamic telemetry | Dynamic telemetry recorded: Run key added 1, modified 0; monitoring component process/file events 115; ETW short-lived process events 2; filtered tool/system noise 23 |
| `etw:8efe1f04:3968` | Process event monitoring | Short-lived process event: 8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405.exe (pid 3968; MD5=B8EDD79CA225251682A8DA3B3E04EC3D,SHA256=8EFE1F04BCEB5E0ABE63740C19C9AF3F5F7615B4E577590215D35AB01381F405,IMPHASH=83EC2854F0FEDBEF5D926EFE60A21B4E) |
| `etw:8efe1f04:1160` | Process event monitoring | Short-lived process event: 8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405.exe (pid 1160; MD5=B8EDD79CA225251682A8DA3B3E04EC3D,SHA256=8EFE1F04BCEB5E0ABE63740C19C9AF3F5F7615B4E577590215D35AB01381F405,IMPHASH=83EC2854F0FEDBEF5D926EFE60A21B4E) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
