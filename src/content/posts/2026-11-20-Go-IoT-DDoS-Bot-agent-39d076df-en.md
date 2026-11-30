---
title: "Malware Sample Analysis: Go-IoT-DDoS-Bot(agent) (ELF · elf · 39d076df)"
published: 2026-11-20
draft: true
description: "Malicious (confidence medium): Go-IoT-DDoS-Bot(agent) · botnet · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["Go-IoT-DDoS-Bot", "botnet", "ELF"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-Go-IoT-DDoS-Bot-agent-39d076df"
---

> [!WARNING]
> **Verdict: malicious** · family **Go-IoT-DDoS-Bot(agent)** (tentative) · confidence **medium**
> 
> Aliases: Go Mirai variant, Go-language IoT DDoS botnet
> 
> The sample is a statically linked Go program whose main-package functions and strings clearly implement an IoT botnet: on startup it writes a crontab @reboot entry for persistence, registers with a hardcoded HTTP C2 and periodically polls for tasks, spreads itself by scanning random IPs on port 2323 with 36 Mirai-style Telnet credential pairs, and can launch UDP/TCP/raw-packet SYN/ACK floods. The behavior chain is cross-validated by disassembly, the symbol table, and constants, so malice is clear; this run's dynamic execution channel could not be started, so no on-host behavioral corroboration was obtained.

## At a glance

| Item | Details |
|:--|:--|
| Family | **Go-IoT-DDoS-Bot(agent)** · aliases Go Mirai variant, Go-language IoT DDoS botnet · _tentative_ |
| Confidence | **medium** |
| Behavior class | botnet |
| Difficulty | medium |
| First seen | 2026-11-20 10:35:35 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/39d076dfe1818490d1d8b009a4481ea5cc2182a460a974f3705b528ed3229d95/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Write crontab autostart</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Register and report profile</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">45s heartbeat keepalive</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Poll for issued tasks</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Telnet credential brute force</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1110.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `39d076dfe1818490d1d8b009a4481ea5cc2182a460a974f3705b528ed3229d95` |
| MD5 | _not recorded_ |
| Size | 6,287,522 bytes (6.0 MB) |
| Type | ELF · `elf` |

## Behavior analysis

**10** behaviors in total, each backed by evidence, all of it obtainable statically.

### 1. Write crontab autostart

`T1053.003` · confidence **high** · static

persist takes its own executable path and runs sh -c "(crontab -l 2>/dev/null | grep -v <own path>; echo '@reboot <own path> >/dev/null 2>&1') | crontab -", achieving autostart at boot while avoiding duplicate entries.

> **Evidence**: 0x663b00 main.persist; 0x76764e crontab cleanup/write template; 0x75ab63 "@reboot %s >/dev/null 2>&1\n"; 0x4caa60 os.executable
> 
> **Source**: `ev-000017` · `ev-000023`

### 2. Register and report profile

`T1071.001` · confidence **high** · static

register collects bot_id, hostname, arch, and the Go version, builds a JSON, and sends it via HTTP POST to the C2's /bot/register; on failure it retries every 5 seconds until it succeeds.

> **Evidence**: 0x660960 main.register; string /bot/register; 0x4ceb40 os.hostname, 0x532520 net.Interfaces, 0x4d2e80 crypto/sha256.Sum256; 0x4c9720 os.Getenv
> 
> **Source**: `ev-000018` · `ev-000023`

### 3. 45-second heartbeat keepalive

`T1071.001` · confidence **high** · static

heartbeat sends a JSON containing bot_id and status to the C2's /bot/heartbeat every 45 seconds, maintaining the controller's online list.

> **Evidence**: 0x660c40 main.heartbeat; 0xa7a358200=45,000,000,000ns; endpoint /bot/heartbeat; 0x752b5c "bot_id"
> 
> **Source**: `ev-000016` · `ev-000023`

### 4. Poll for issued tasks

`T1071.001` · confidence **high** · static

pollLoop GETs /cmd?bot_id=<id> every 3 seconds, parses the returned JSON task list, launches a goroutine per task to execute it, and POSTs /cmd/ack to report back on completion.

> **Evidence**: 0x660d20 main.pollLoop; 0x754594 "/cmd?bot_id="; 0x4f32c0 encoding/json.Unmarshal; 0x458c40 goroutine launch; endpoint /cmd/ack
> 
> **Source**: `ev-000019` · `ev-000023`

### 5. Telnet credential brute force

`T1110.001` · confidence **high** · static

telnetSpray embeds 36 account/password pairs; against a target host it opens a TCP connection for each pair, sends the username and password, reads the echo, and judges the login successful from markers such as "busybox"/"linux".

> **Evidence**: 0x6631a0 main.telnetSpray; 36-pair credential table at .data 0x9f9c60 (admin/admin, root/vizxv, root/xc3511, root/hi3518, root/Zte521, root/oelinux123, support/support, ubnt/ubnt, cisco/cisco, etc.); 0x527680 net.DialTimeout 4s
> 
> **Source**: `ev-000020` · `ev-000023`

### 6. Scan port 2323

`T1046` · confidence **medium** · static

scannerLoop generates one random public IPv4 every 20 seconds and connects to its 2323/TCP port with a 1.2-second timeout; on success it hands the host to the Telnet brute-force module to continue.

> **Evidence**: 0x662ce0 main.scannerLoop; 0x662540 main.randIP; port immediate 0x913=2323; timeout 0x47868c00=1.2s; interval 0x4a817c800=20s
> 
> **Source**: `ev-000023`

### 7. Report open devices

`T1046` · confidence **medium** · static

For each target found open by the scan it records ip/port and POSTs it to the C2's /report, informing the controller of infectable devices.

> **Evidence**: 0x662ce0 branch calls 0x65ffe0 main.post, path 0x752e4c "/report"; log format 0x753b3a "open %s:%d"
> 
> **Source**: `ev-000023`

### 8. UDP flood attack

`T1498.001` · confidence **high** · static

udpFlood resolves the target host:port, opens a UDP connection, and at the task's pps (default 10000) loops sending 1024-byte random payloads until the task expires.

> **Evidence**: 0x661940 main.udpFlood; 0x5413c0 net.ResolveUDPAddr, 0x5415c0 net.dialUDP, 0x539640 conn.Write; 1024-byte buffer; dispatch default 0x2710=10000
> 
> **Source**: `ev-000022` · `ev-000023`

### 9. TCP connection flood

`T1498.001` · confidence **high** · static

tcpFlood repeatedly opens TCP connections to the target port (2-second timeout), writes 512 bytes of data, then closes, pacing by the task's pps.

> **Evidence**: 0x661d60 main.tcpFlood; 0x527680 net.DialTimeout (2s=0x77359400); write length 0x200=512; dispatch branches for task types tcp/ssh
> 
> **Source**: `ev-000021` · `ev-000023`

### 10. Spoofed-source packet flood

`T1498.001` · confidence **high** · static

rawFlood creates a raw socket, randomizes the source IP/port and builds IP/TCP packets (with checksums), and sends SYN- or ACK-flagged packets per task type, one round roughly every 100ms.

> **Evidence**: 0x662200 main.rawFlood; 0x263e20 main.rawSocket; 0x662540 main.randIP; 0x2626e0 main.buildPacket (checksums); 0x263ee0 main.sendRaw; dispatch branches syn=2, ack=16
> 
> **Source**: `ev-000021` · `ev-000023`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed in the network-isolated analysis environment, and the real C2's responses and issued content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://2[.]26[.]145[.]96[:]8080` | 8080 | c2 | static | ⏳ not observed |

### Host

**Scheduled task**

- `crontab entry: @reboot <sample's own executable path> >/dev/null 2>&1 (old entries with the same name are cleaned via grep -v before writing)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxp://2.26.145[.]96:8080 (default value, can be overridden by the C2_URL environment variable)` | yes | static |
| `c2_port` | `8080` | yes | static |
| `c2_secret` | `0136f40a6c1e38a33b912a3a40ad4ca30c309d5785ea6c71 (X-C2-Secret default, can be overridden by the C2_SECRET environment variable)` | yes | static |
| `c2_uri_register` | `/bot/register` | yes | static |
| `c2_uri_heartbeat` | `/bot/heartbeat` | yes | static |
| `c2_uri_task` | `/cmd?bot_id=` | yes | static |
| `c2_uri_ack` | `/cmd/ack` | yes | static |
| `c2_uri_report` | `/report` | yes | static |
| `http_header` | `X-C2-Secret` | yes | static |
| `scan_port` | `2323` | yes | static |
| `scan_interval_sec` | `20` | no | static |
| `heartbeat_interval_sec` | `45` | no | static |
| `task_poll_interval_sec` | `3` | no | static |
| `register_retry_interval_sec` | `5` | no | static |
| `telnet_credential_pairs` | `36` | no | static |
| `attack_types` | `syn\|ack\|ssh\|tcp\|udp (default pps: raw=5000, tcp=64, udp=10000)` | no | static |
| `encryption_algo` | `no custom encryption; the C2 is plaintext HTTP with only an X-C2-Secret header` | no | static |

## Do not misjudge

:::important
The conclusions below are **easily misjudged**; take care when citing this report.

- Do not treat the AES/SHA-256/base64/CRC32 constants found in the scan as the sample's own crypto used for C2 traffic: these constants come from the Go standard library (crypto/tls, crypto/sha256, encoding/base64, hash/crc32); the actual C2 is plaintext HTTP using only the static X-C2-Secret header.
- Do not classify it as ransomware or a stealer: no file encryption, browser-credential reading, or data-packaging exfiltration logic was found; the built-in Telnet credential table exists to break into IoT devices and is not a stealing module.
- Do not claim a real C2 session or successful outbound connection was observed: this run's dynamic execution channel could not be started; the C2 address, secret, and protocol were all recovered statically and are unverified on a real host.
- Do not call it a downloader/dropper: no functions or strings for HTTP download, dropping to disk, or launching a second-stage payload were found.
:::

## Analysis method and limitations

| Item | Details |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | no |

**Limitations and items pending verification**

1. This run's dynamic execution channel could not be started (the instance returned guest_rc=0 but no execution results/events); dyn_exec, dyn_trace, and cross-architecture runs produced no behavioral, network, or file events, so every conclusion comes from static disassembly, the symbol table, and constant extraction, with no real-host replay verification.
2. The C2 address 2.26.145[.]96:8080, the X-C2-Secret, and the protocol endpoints were recovered statically from code and .rodata only; no real session was observed, so whether the C2 is currently alive and what its responses look like are both unknown.
3. The derivation inputs of bot_id (the concatenation order of hostname and network-interface data) were inferred from the call sequence; actual values were not captured dynamically.
4. No tasks issued by the controller were obtained, so attack parameters (pps/concurrency/duration) were inferred only from default constants in the code.
5. The ELF symbol table is stripped, but the Go pclntab retains function names; the decompiler recognizes Go function boundaries poorly, so function semantics were cross-confirmed via disassembled call targets and constants.

## Evidence index

<details>
<summary>Expand 10 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000016` | decompile.function | main.main @0x663c60: seeds the RNG, calls botIDInit/persist/register, starts the heartbeat and scannerLoop goroutines, and enters pollLoop |
| `ev-000017` | decompile.function | main.persist @0x663b00: os.executable + sh -c writes an @reboot crontab entry |
| `ev-000018` | decompile.function | main.register @0x660960: builds a bot_id/host/arch/version JSON and POSTs /bot/register, retrying every 5 seconds |
| `ev-000019` | decompile.function | main.pollLoop @0x660d20: GETs /cmd?bot_id= every 3 seconds and dispatches tasks |
| `ev-000020` | decompile.function | main.telnetSpray @0x6631a0: iterates 36 credential pairs attempting Telnet logins and recognizes busybox/linux |
| `ev-000021` | decompile.function | main.runTask @0x661100: calls dispatch to execute tasks and acknowledges to /cmd/ack |
| `ev-000022` | decompile.function | main.udpFlood @0x661940: UDP connection + looped sending of 1024-byte payloads |
| `ev-000023` | evidence.record | custom script parsing Go pclntab and .rodata/.data: recovered main.* addresses, C2 defaults/secret, endpoints, the persistence command, 36 Telnet credential pairs, scan and heartbeat intervals, task types, and default pps |
| `ev-000009` | cryptographic constant identification | AES S-box hit, confirmed to come from the Go standard library rather than custom crypto in the sample |
| `ev-000011` | cryptographic constant identification | SHA-256 round constants hit, used for bot_id derivation (crypto/sha256.Sum256) |

</details>

---

_The sample in this report is not public; the IOCs are defanged; for security research only._
