---
title: "Malware Sample Analysis: VRM Stealer (other · msi · d54ce2d7)"
published: 2026-11-29
draft: false
description: "Malicious (medium confidence): VRM Stealer · stealer/loader/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["VRM","stealer","loader","injector","MSI"]
family: "VRM"
behaviors: ["stealer","loader","injector"]
formats: ["MSI"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Installer dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-VRM-Stealer-d54ce2d7"
---

> [!WARNING]
> **Verdict: malicious** · Family **VRM Stealer** (disputed) · Confidence **medium**
> 
> Aliases: Phantom-Labs VRM Stealer, VRM
> 
> In the dynamic sandbox, msiexec executed a custom action from a disguised installer, dropping and running C:\Windows\Installer\MSIE61F.tmp (PID 3360); during the run window this process repeatedly resolved 95wormbiggan[.]net / 95catsharkboss[.]net and sent POSTs to /sync carrying the fixed token VRM-x9k4p2Q8rTmL5Ws1, campaign ID main, and an EK: prefixed public key; the msedge process then continued querying the same C2s. The MSI contains no real product files and embeds a 5.9MB unsigned PE, consistent with a loader plus infostealer payload.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **VRM Stealer** · aliases Phantom-Labs VRM Stealer, VRM · _disputed_ |
| Confidence | **medium** |
| Behavior class | stealer · loader · injector |
| Difficulty | hard |
| First seen | 2026-11-28 20:51:09 |
| Analysis method | Installer dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d54ce2d797d20cb33ac751e5b1360853c49bed410f81a392f052833f877f10b1/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguised Poly Lens installer</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Custom action runs embedded EXE</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drops temp copy and runs it</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Dual-domain sync heartbeat</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Fixed token marks campaign</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `d54ce2d797d20cb33ac751e5b1360853c49bed410f81a392f052833f877f10b1` |
| MD5 | _Not recorded_ |
| Size | 6,017,024 bytes (5.7 MB) |
| Type | other · `msi` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **3** are obtainable statically and **7** were obtained through dynamic analysis.

### 1. Disguised Poly Lens installer

`T1036.005` · Confidence **high** · Static

The MSI properties masquerade as Poly Lens Desktop 1.4.2 / Poly Inc., set ARPSYSTEMCOMPONENT=1 to hide it from "Add/Remove Programs", and the File table is empty with no real product files at all; after installation succeeds, only vendor registry markers remain.

> **Evidence**: Property table ProductName=Poly Lens Desktop, Manufacturer=Poly Inc., ARPSYSTEMCOMPONENT=1; File table 0 rows
> 
> **Source**: `call:c09592f7c56142d2ba799ac8` · `call:5364c6a4e1b845da80da72ef`

### 2. Custom action runs embedded EXE

`T1218.007` · Confidence **high** · Static

The CustomAction table has a single action, 5kB22tys (Type=2, Source=5XZlsRHL), executed directly by msiexec at InstallExecuteSequence number 710 with no Condition, running the 5,945,344-byte PE in the Binary table.

> **Evidence**: CustomAction 5kB22tys | 2 | 5XZlsRHL; InstallExecuteSequence 710; Binary.5XZlsRHL extracted as PE32+ x64
> 
> **Source**: `call:c09592f7c56142d2ba799ac8` · `call:de35eca1db454f989a757aaf`

### 3. Drops a temporary copy and runs it

`T1204.002` · Confidence **high** · Dynamic

The install log shows action 5kB22tys starting at 04:58:10 and returning 1 at 04:59:58; system telemetry shows C:\Windows\Installer\MSIE61F.tmp (PID 3360, High integrity) being created and run at the same time, indicating the MSI dropped the embedded PE into the Installer directory and then executed it.

> **Evidence**: msi_install.log: Doing action: 5kB22tys → Action ended ... Return value 1; telemetry Process Create: C:\Windows\Installer\MSIE61F.tmp PID 3360
> 
> **Source**: `call:e5887ae2788b44419d3a2bc3` · `call:5325b88e079c4450b5e24761`

### 4. Dual-domain sync heartbeat

`T1071.001` · Confidence **high** · Dynamic

MSIE61F.tmp (PID 3360) repeatedly resolved 95wormbiggan[.]net and 95catsharkboss[.]net and sent POST /sync to port 443 of both domains; requests came roughly every 3-5 seconds and continued until the install action ended.

> **Evidence**: Network monitor: MSIE61F.tmp (3360) requested TCP 192.0.2[.]123:443, POST /sync, Host: 95wormbiggan[.]net / 95catsharkboss[.]net; telemetry DNS queries for the same domains
> 
> **Source**: `call:f0ec35bd56e149ecb6ff5d79` · `call:5325b88e079c4450b5e24761`

### 5. Fixed token identifies the campaign

`T1071.001` · Confidence **high** · Dynamic

Each /sync request carries X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1, X-Campaign-ID: main, and an incrementing X-Ts, forming a trackable fixed campaign fingerprint.

> **Evidence**: POST /sync headers X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1; X-Campaign-ID: main; X-Ts: 1795985895/900/905…
> 
> **Source**: `call:f0ec35bd56e149ecb6ff5d79`

### 6. Rotating spoofed browser UAs

`T1036.005` · Confidence **high** · Dynamic

Consecutive requests to the same C2 rotate among User-Agents such as Chrome/134, Chrome/135, Chrome/136, Edg/135, and Edg/136, blending the heartbeat into normal browser traffic.

> **Evidence**: In the network monitor log, /sync User-Agents vary among Chrome/134.0.0[.]0, Chrome/135, Chrome/136, Edg/135, Edg/136
> 
> **Source**: `call:f0ec35bd56e149ecb6ff5d79`

### 7. Public-key-shaped heartbeat body

`T1071.001` · Confidence **medium** · Dynamic

The POST body is 133 bytes: EK:04 plus a 128-digit hex string, different every time, matching the form of an ephemeral elliptic-curve public key and used for key negotiation at check-in rather than plaintext upload.

> **Evidence**: Content-Length: 133; body b' EK:0453ede2…' / EK:04c70e… / EK:04fb78… varying repeatedly
> 
> **Source**: `call:f0ec35bd56e149ecb6ff5d79`

### 8. Shifting communication to msedge

`T1055` · Confidence **medium** · Dynamic

Before exiting, the payload launched msedge.exe (PID 6044, 04:59:56); from 05:00 onward that process continuously resolved 95wormbiggan[.]net and 95catsharkboss[.]net. Memory forensics extracted an approximately 5.98MB module dump from this process, suggesting communications were migrated into the browser process.

> **Evidence**: Process Create msedge.exe PID 6044; subsequent Dns query entries for 95wormbiggan[.]net / 95catsharkboss[.]net with Image=msedge.exe; memory dump 2cd3a790000.msedge.exe 5,980,838 bytes
> 
> **Source**: `call:5325b88e079c4450b5e24761` · `call:9aaef3ab82404ddeb96b899e`

### 9. Writes vendor registry markers

`T1112` · Confidence **high** · Dynamic

The installation writes HKLM\SOFTWARE\PolyInc value v=1 and registers a hidden Uninstall entry with Poly Lens publisher information to maintain the disguise.

> **Evidence**: install log RegOpenKey HKLM\Software\PolyInc + RegAddValue v=1; telemetry registry event writes Uninstall\{1A3C686C-…}\URLUpdateInfo, Publisher=Poly Inc.
> 
> **Source**: `call:e5887ae2788b44419d3a2bc3` · `call:5325b88e079c4450b5e24761`

### 10. Embedded high-capacity container section

`T1027.009` · Confidence **high** · Static

The embedded PE has only 9 sections and no Authenticode signature, and its import table lists only standard CRT/system libraries; a 5,768,704-byte .textbss section carries container data, with the magic 0x3e8f4a71c62b9d05 visible at offset 0x2941, and the key network capability is absent from the static import table.

> **Evidence**: PE32+ x64, 9 sections, .textbss raw=5,768,704; SHA256 d204ed9c…; offset 0x2941 matches 05 9d 2b c6 71 4a 8f 3e; import table has no WinHTTP/WinINet/WS2_32
> 
> **Source**: `call:de35eca1db454f989a757aaf` · `call:5325b88e079c4450b5e24761`


## IOCs (defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a locally controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://95wormbiggan[.]net/sync` | 443 | c2 | dynamic | observed |
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | dynamic | observed |

### Host

**Drop path**

- `%WINDIR%\Installer\MSIE61F.tmp`

**Registry**

- `HKLM\SOFTWARE\PolyInc`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{1A3C686C-DEB6-478B-8F92-CE5B35A6BAAF}`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net; 95catsharkboss[.]net` | Yes | dynamic |
| `c2_port` | `443` | Yes | dynamic |
| `c2_uri` | `/sync` | Yes | dynamic |
| `http_auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | Yes | dynamic |
| `campaign_id` | `main` | No | dynamic |
| `beacon_body_format` | `EK:04<128-digit hex> (about every 3-5 seconds, 133 bytes)` | No | dynamic |
| `user_agent_pool` | `Chrome/134-136, Edge/135-136 rotation` | No | dynamic |
| `install_disguise` | `Poly Lens Desktop 1.4.2 / Poly Inc. / ProductCode {1A3C686C-DEB6-478B-8F92-CE5B35A6BAAF}` | No | static |
| `custom_action` | `5kB22tys (Type=2, Source=5XZlsRHL, Sequence=710)` | Yes | static |
| `embedded_payload_sha256` | `d204ed9c87578e35044c65aa9a8c2a4145c4497286b8265267994967f0a50488` | Yes | static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not assert that the sample actually stole browser, wallet, or instant-messaging credentials: only a public-key-encrypted uplink heartbeat was observed this time; no credential reads or large-scale data exfiltration were captured.
- Do not classify it as ransomware or a wiper: there was no file encryption, ransom note, or destructive operation during the run window.
- Do not treat it as legitimate vendor software or a signed program merely because Poly Inc./Poly Lens Desktop strings appear: the PE has no Authenticode signature, and the MSI contains no real product files.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Installer dynamic analysis + static decompilation |
| Unpacking | Yes (stage2 `d204ed9c87578e35044c65aa9a8c2a4145c4497286b8265267994967f0a50488`) |

**Limitations and pending verification**

1. The emulated network only recorded requests and obtained no real C2 responses, so subsequently delivered modules or instructions cannot be confirmed.
2. The .textbss container of the embedded PE was not decrypted offline, and the payload's internal credential-collection implementation was not verified function by function; the stealer classification rests on protocol tokens and family fingerprints.
3. No creation of persistence such as services, scheduled tasks, or Run keys was observed; C2 resolution appeared in the msedge process, but whether it is injection still requires further memory comparison.
4. Sandbox preprocessing disabled Defender real-time protection; the sample not being blocked in this environment does not mean it would also evade detection in a real environment.
5. No credential reads, file drops (other than the temporary copy), or exfiltrated data content were captured within the dynamic window.

## Evidence Index

<details>
<summary>Expand 11 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `call:0c28bab595704f28942430e3` | file identification | Confirmed the sample SHA256 and Composite Document/MSI type |
| `call:c09592f7c56142d2ba799ac8` | MSI database parser | Property/CustomAction/InstallExecuteSequence/File tables: disguised properties, the 5kB22tys action, no product files |
| `call:de35eca1db454f989a757aaf` | archive extractor | Extracted Binary.5XZlsRHL as a 5,945,344-byte PE32+, SHA256 d204ed9c… |
| `call:5364c6a4e1b845da80da72ef` | string scanner | Poly Lens Desktop, Poly Inc., ProductCode/UpgradeCode strings inside the MSI |
| `call:c1f3ee69b0044f0a8f678541` | sandbox watch | Detonated the real msiexec, producing install logs, memory dumps, and network monitoring archives |
| `call:e5887ae2788b44419d3a2bc3` | install log analysis | Action 5kB22tys ran 04:58:10-04:59:58 and returned 1; wrote HKLM\Software\PolyInc v=1 |
| `call:f0ec35bd56e149ecb6ff5d79` | network monitoring | Captured /sync POSTs, both C2 domains, the VRM token, campaign main, UA rotation, and EK: bodies |
| `call:5325b88e079c4450b5e24761` | system telemetry | MSIE61F.tmp PID3360 creation and DNS queries; later msedge PID6044 queries; container magic and PE section information |
| `call:9aaef3ab82404ddeb96b899e` | memory forensics | Parsed the process memory dump inventory and msedge module dump metadata |
| `c2_evidence:d54ce2d7` | Connection evidence extraction | Dynamic network monitoring recorded 30 connection attempts to 95catsharkboss[.]net:443, 95wormbiggan[.]net:443; no complete session was captured |
| `telemetry:d54ce2d7` | Dynamic telemetry | Dynamic telemetry recorded: 5 registry events from monitoring components; 141 process/file events from monitoring components; 23 tool/system noise entries filtered |

</details>

---

_The sample in this report is not public; IOCs are defanged and are provided for security research only._
