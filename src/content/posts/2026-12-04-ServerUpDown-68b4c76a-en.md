---
title: "Malware Sample Analysis: ServerUpDown (PE · exe · 68b4c76a)"
listTitle: "ServerUpDown · 68b4c76a"
published: 2026-12-04
draft: false
description: "Malicious (medium confidence): ServerUpDown · backdoor/rat · difficulty hard · dynamic sandbox + static decompilation"
tags: ["ServerUpDown", "backdoor", "rat", "PE"]
family: "ServerUpDown"
behaviors: ["backdoor", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-ServerUpDown-68b4c76a"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ServerUpDown** (doubtful) · Confidence **Medium**
> 
> Aliases: server_updown, Rust WebSocket backdoor
> 
> The sample is a UPX-packed 32-bit Rust program that restores the complete payload in memory after execution; the payload implements a TLS WebSocket server, binds 0.0.0[.]0:443 and 0.0.0[.]0:50030 waiting for inbound control connections, executes remote commands through cmd /c and CreateProcessW, and handles file transfer through the !upload/!down branches. The above remote command execution and file transfer capabilities are jointly proven by decompiled branches, strings, and import call chains, constituting a typical backdoor/remote-control capability.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ServerUpDown** · aliases server_updown, Rust WebSocket backdoor · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | backdoor · rat |
| Difficulty | hard |
| First seen | 2026-12-03 10:08:15 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Stays resident after launch</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">In-memory unpack restores payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Listen on two ports for connections</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Establish TLS WebSocket channel</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1573.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Execute remote shell commands</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e` |
| MD5 | _not recorded_ |
| Size | 1,131,008 bytes (1.1 MB) |
| Type | PE · `exe` |
| IMPHASH | `e88562bf8146321e8b42bd6a34959a10` |
| TLSH | `T1013523F9C81F8079DBD85236738B54D9923E90F1A4ABA5B83C6FB4E1C432BC568C4D24` |
| Compile time | 2026-05-14 08:22:35 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.93 (`UPX1`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**6** behaviors in total, each backed by evidence; **4** are statically available and **2** were obtained through dynamic analysis.

### 1. Stays resident after launch

`T1204.002` · Confidence **High** · Dynamic

After being dropped, the sample creates an independent process and keeps running without exiting on its own, maintaining the host environment for subsequent inbound control sessions.

> **Evidence**: The dynamic timeline shows pid 5340 appearing about 6 seconds after delivery and staying alive; the process creation event records the image path, with the parent process being the command-line parser.
> 
> **Source**: `ref:161ddc568e` · `ref:ae29a28dfd`

### 2. In-memory unpack restores the payload

`T1027.010` · Confidence **High** · Dynamic

The UPX stub decompresses itself in memory; the original high-entropy packer sections are restored to an executable payload, so the memory image no longer matches the on-disk file.

> **Evidence**: Static: UPX0/UPX1/UPX2 sections, UPX1 entropy 7.931, entry point in UPX1; dynamic: the memory scan report shows 1 unpacked section, 6845 patches, and modified section headers, and the dump image's SHA-256 differs from the on-disk file.
> 
> **Source**: `ref:7d8d70c4f0` · `ref:56d580d9ee` · `ref:8fd2a0b737` · `ref:ae29a28dfd`

### 3. Listens on two ports for connections

`T1571` · Confidence **High** · Static

The payload calls socket/bind/listen/accept to establish inbound listeners on 0.0.0[.]0:443 and 0.0.0[.]0:50030, waiting for the controller to connect.

> **Evidence**: 0x4150b7 mov dword [edx], 0x598e18 (points to "0.0.0[.]0:443"); 0x428a61 call socket, 0x428b6e call bind, 0x428b7f call listen, 0x4156f1 call accept; plus the "0.0.0[.]0:50030" bind configuration at 0x598e30.
> 
> **Source**: `ref:b787ab9964` · `ref:ec289e69ba` · `ref:892307ba9f`

### 4. Establishes a TLS WebSocket channel

`T1573.002` · Confidence **High** · Static

It uses a rustls server and tokio-tungstenite to complete the WebSocket handshake and rcgen to generate a self-signed certificate, providing an encrypted WebSocket transport channel for control commands.

> **Evidence**: Dependency paths include tokio-tungstenite-0.23.1, tungstenite-0.23.0, rustls-0.23.37, rcgen-0.13.2; strings include Sec-WebSocket-Key/Sec-WebSocket-Version and TLS handshake status text.
> 
> **Source**: `ref:da3fe8cb78` · `ref:53f689e4dd` · `ref:892307ba9f`

### 5. Executes remote shell commands

`T1059.003` · Confidence **High** · Static

After receiving a control command, it assembles a cmd /c command line and calls CreateProcessW to start a child process, achieving arbitrary command execution.

> **Evidence**: "cmd/c" at 0x598e64 and "/c" at 0x598e67 are assembled; the call dword ptr [0x598164] at rva 0xe130b is CreateProcessW; control branches distinguish commands by prefixes such as !upload.
> 
> **Source**: `ref:fe0d03012b` · `ref:ec289e69ba` · `ref:ebf0c586d4` · `ref:892307ba9f`

### 6. Uploads and downloads remote files

`T1105` · Confidence **Medium** · Static

The command dispatch function recognizes the !upload and !down prefixes, handling local file exfiltration and remote file writes to disk respectively, and uses NtCreateFile/NtWriteFile/NtReadFile to complete file I/O.

> **Evidence**: In the decompiled FUN_00408b6c, the FUN_004ae5d9("!upload", 7) branch and the "Saved file!" prompt; the command table "!upload!down!addlife!check!stop" at 0x598c88; rva 0x4baa0/0xee042 call NtCreateFile/NtWriteFile respectively.
> 
> **Source**: `ref:ebf0c586d4` · `ref:892307ba9f` · `ref:ec289e69ba`


## IOC (defanged)

### Network

> Grading basis: the network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in the controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `0[.]0[.]0[.]0:443` | 443 | c2 | Static | ⏳ Not observed |
| tcp | `0[.]0[.]0[.]0:50030` | 50030 | c2 | Static | ⏳ Not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `listen_addr` | `0[.]0[.]0[.]0:443 and 0[.]0[.]0[.]0:50030` | Yes | Static |
| `transport` | `TLS WebSocket server (tokio-tungstenite + rustls, self-signed certificate generated with rcgen)` | Yes | Static |
| `command_prefixes` | `!upload / !down / !addlife / !check / !stop` | Yes | Static |
| `encryption_algo` | `TLS 1.2/1.3 (aws-lc-rs cipher suites)` | No | Static |
| `auth_token` | `47c6235b4d2611184` | No | Static |
| `license_state` | `Survival Time / addlife (days; hint: Must Less than 30)` | No | Static |
| `process_spawn` | `cmd /c <remote command>` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `0[.]0[.]0[.]0:443` and `0[.]0[.]0[.]0:50030` (ports 443, 50030); use DNS/proxy logs to trace historical resolutions and connections to the same targets.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not conclude persistence: no Run key, service, or scheduled task writes were observed during execution; the services and root certificate newly added in the telemetry all belong to the analysis environment's own components.
- Do not treat 0.0.0[.]0:443/50030 as remote C2 addresses: they are local listening endpoints, and no DNS/HTTP session toward external addresses occurred within the sample's run window.
- Do not conclude credential theft or ransomware: no lsass/browser data access or file encryption behavior was observed; the comsvcs module dump appearing in memory belongs to the analysis environment's forensic mechanism.
- Do not conclude it is a downloader: the sample itself does not actively pull a second-stage payload; it only has server-side logic waiting for inbound commands.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `b6fe1703b9cae207b712b7282cd2cfcd133e7f02dba6a1105958502ee7c988d3`) |

**Limitations and pending verification**

1. Within the dynamic window the sample's inbound control ports received no operator session, and the network logs contain no outbound connections from the sample process, so remote command execution and file transfer can only be proven by the static call chain and no runtime session sample was obtained.
2. The WebSocket frame format, authentication handshake details and multi-client session management were not fully recovered; only the command prefixes and transport stack were confirmed.
3. The business meaning of authorization fields such as addlife/Survival Time is inferred from strings and branches and was not triggered for verification at runtime.
4. The sample is a local-listening backdoor; the binary contains no statically extractable remote domain or IP, so the c2 field records the listening endpoints and marks them pending dynamic verification.
5. The analysis target is a 32-bit PE; no payloads of other architectures or external configuration files were found.

## Evidence Index

<details>
<summary>Expand 8 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000010` | Sample triage | Packing verdict 85%: UPX section names, very few imports, W^X sections |
| `ev-000007` | PE structure parsing | PE structure: 3 sections, entry RVA 0x27B7B0, abnormal export directory |
| `ev-000012` | String extraction | Payload strings: command table, listening addresses, authorization text |
| `ev-000017` | Cryptographic constant identification | SHA-256/base64 constant hits, corroborating the Rust TLS stack |
| `ev-000021` | decompile.ghidra | Decompiled FUN_00408b6c: !upload command branch |
| `ev-000022` | decompile.ghidra | Decompiled FUN_00408b6c: command dispatch state machine |
| `telemetry:68b4c76a` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 128; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:68b4c76a:5340` | Process event monitoring | Short-lived process event: 68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e.exe (pid 5340; MD5=1BFE2B9493128574907A8279256A8BCC,SHA256=68B4C76A2280E3C31130D4DE12B12DFD479A476F347F5B4A58CB2483D74ABA7E,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
