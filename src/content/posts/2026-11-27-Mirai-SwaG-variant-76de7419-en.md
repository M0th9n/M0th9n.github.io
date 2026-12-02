---
title: "Malware Sample Analysis: Mirai (SwaG variant) (ELF · elf · 76de7419)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: medium): Mirai (SwaG variant) · botnet/downloader/backdoor · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Mirai","botnet","downloader","backdoor","ELF"]
family: "Mirai"
behaviors: ["botnet","downloader","backdoor"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-Mirai-SwaG-variant-76de7419"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Mirai (SwaG variant)** (unconfirmed) · Confidence **medium**
> 
> Aliases: Mirai, SwaG
> 
> This sample is a 32-bit ARM statically linked ELF; after launch it immediately loops outbound to a fixed IP on 9050/TCP, reads/enumerates process names under /proc, attempts to write /etc/init.d and /etc/rc.local, and masquerades its own process name as a kernel worker thread; the static strings also contain a Telnet weak-password list, several IoT exploit paths, self-copy download scripts and more than ten DDoS commands. The static capability surface is consistent with the dynamically observable behavior, so it is judged a malicious IoT botnet program with high confidence.

## Overview

| Item | Content |
|:--|:--|
| Family | **Mirai (SwaG variant)** · aliases Mirai, SwaG · _unconfirmed_ |
| Confidence | **medium** |
| Behavior class | botnet · downloader · backdoor |
| Difficulty | hard |
| First seen | 2026-11-27 12:46:03 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/76de7419d9fac818374757a04a882adf73954f0b7cd963e4c2f3ea12120404e8/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Loops outbound to C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Attempts boot autostart write</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037.004</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as kernel worker</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Enumerates and kills rivals</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Telnet weak-password brute force</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1110.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `76de7419d9fac818374757a04a882adf73954f0b7cd963e4c2f3ea12120404e8` |
| MD5 | _not recorded_ |
| Size | 919,492 bytes (897.9 KB) |
| Type | ELF · `elf` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **6** are statically available and **4** were obtained through dynamic analysis.

### 1. Loops outbound to C2

`T1095` · Confidence **high** · Dynamic

After startup the program creates a TCP socket and connects to 77[.]239[.]124[.]181:9050, retrying repeatedly at about 4-second intervals after failure; in the isolated network all attempts return ENETUNREACH and no session is established.

> **Evidence**: strace: connect(3,{sin_port=htons(9050),sin_addr=77.239.124[.]181})=-1 ENETUNREACH, then clock_nanosleep 4s and repeat; string 0xa11b4 is the C2 IP
> 
> **Source**: `ev-000007` · `ev-000009`

### 2. Attempts to write boot autostart

`T1037.004` · Confidence **high** · Dynamic

During startup it checks and attempts to write /etc/init.d/xs.main and /etc/rc.local to establish boot autostart; this run was non-root, so the relevant accesses were denied with EACCES/ENOENT.

> **Evidence**: strace: access("/etc/init.d",W_OK)=-EACCES, access("/etc/rc.local",W_OK)=-ENOENT; strings 0x9ffa4 /etc/init.d, 0x9ffb0 /etc/init.d/xs.main, 0x9ffd8 /etc/rc.local
> 
> **Source**: `ev-000009` · `ev-000003`

### 3. Masquerades as a kernel worker thread

`T1036.005` · Confidence **high** · Dynamic

Sets its own process name to the [kworker/0:%d] form, masquerading as a Linux kernel worker thread to reduce the chance of manual discovery.

> **Evidence**: strace reads of /proc/97/comm and /proc/182/comm return "[kworker/0:7]" and "[kworker/0:5]"; string 0x9fff0 "[kworker/0:%d]"
> 
> **Source**: `ev-000009` · `ev-000003`

### 4. Enumerates and kills competing processes

`T1057` · Confidence **high** · Dynamic

Traverses /proc/<pid>/comm, matching known botnet/watchdog process names and attempting to terminate them, so as to monopolize the infected device and remove competing malware.

> **Evidence**: strace shows consecutive openat of /proc/<pid>/comm and reads of process names (init, sh, sleep, SessionLeader, Relay, detonate and others); strings 0x9ff80 /proc/%s/comm, 0x9ff94 /proc/%d/exe
> 
> **Source**: `ev-000009` · `ev-000003`

### 5. Telnet weak-password brute force

`T1110.001` · Confidence **high** · Static

Embeds about 40 common IoT/router Telnet passwords (xc3511, Zte521, hi3518, 7ujMko0admin, vizxv, klv123 and others) and the Login/Password prompts, attempts to log in to 23/TCP targets, and installs itself on success.

> **Evidence**: rodata 0xa240c-0xa25b0 password table, 0xa257c "Login:", 0xa25a4 "Password:"; 0xa25bc wget/curl command that downloads telnet.sh
> 
> **Source**: `ev-000003`

### 6. Multi-vulnerability automatic propagation

`T1190` · Confidence **high** · Static

Embeds HTTP exploit paths and command-injection payloads for devices such as Realtek, Hikvision, GoAhead, Netgear, D-Link, Zyxel, GPON, Shellshock and UPnP, and after exploitation downloads the matching-architecture payload from 79[.]132[.]141[.]139:9052 and executes it.

> **Evidence**: rodata 0xa2a04 netgear setup.cgi injection, 0xa2aac/0xa2c0c luci/cgi-bin injection, 0xa2d24 /shell injection, 0xa2978 hedwig.cgi, 0xa206b Shellshock, 0xa21c8 realtek; payload URLs contain 79.132.141[.]139:9052
> 
> **Source**: `ev-000003`

### 7. Self-replication delivers matching architectures

`T1105` · Confidence **high** · Static

When handling the !selfrep command it downloads swag.armv7l / swag.mips / swag.mipsel from the server according to the target architecture, chmod 777 and executes, achieving cross-device self-replication.

> **Evidence**: rodata 0xa17f0-0xa1940 !selfrep propagation vectors; 0xa2340 downloads swag.armv7l/swag.mipsel/swag.mips and chmod 777; 0xa1dcc realtek-specific download command
> 
> **Source**: `ev-000003`

### 8. Opens a remote shell

`T1059.004` · Confidence **high** · Static

Supports the !openshell and !shellcmd commands, invoking /bin/sh, /bin/bash or /bin/busybox to run the delivered command and return the "%s 2>&1" output, forming a remote-control backdoor.

> **Evidence**: rodata 0xa1954 "!openshell", 0xa1960 "!shellcmd ", 0xa196c "%s 2>&1", plus the /bin/bash, /bin/sh, /bin/busybox strings
> 
> **Source**: `ev-000003`

### 9. Launches multi-vector DDoS

`T1498` · Confidence **high** · Static

Embeds attack methods such as udpplain, udp-raw, tcp-raw, http, https-flood, discord, flood, synack, xmas, sslflood and h2flood plus parameters such as psize/srcport/gport/usleep; once controlled it can launch volumetric and application-layer DDoS against targets.

> **Evidence**: rodata 0xa1a28-0xa1aa4 attack method names, 0xa1988-0xa1a20 parameter keys such as psize/srcport/httpmode/gport/gre_proto/usleep/conns
> 
> **Source**: `ev-000003`

### 10. Built-in Discord interface

`T1102` · Confidence **low** · Static

Embeds Discord API v9 endpoints such as gateway, users/@me, channels, guilds, webhooks and oauth2/applications together with a Bot authorization header, possibly as a fallback control/reporting channel; no actual request was observed this time.

> **Evidence**: rodata 0xa0314 /api/v9/gateway, 0xa035c /api/v9/webhooks, 0xa0085 "Authorization: Bot %08x.%s"; no DNS/HTTP requests within the dynamic window
> 
> **Source**: `ev-000003` · `ev-000009`


## IOCs (Defanged)

### Network

:::caution
**Pending dynamic verification**: The above addresses were obtained by static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `77[.]239[.]124[.]181` | 9050 | c2 | Static | ⏳ Not observed |
| http | `hxxp://79[.]132[.]141[.]139:9052/swag[.]mips` | 9052 | download | Static | ⏳ Not observed |
| http | `hxxp://77[.]239[.]124[.]181:9052/swag[.]mips` | 9052 | download | Static | ⏳ Not observed |

### Host

**Drop paths**

- `/etc/init.d/xs.main`
- `/etc/rc.local`
- `/dev/watchdog`
- `/dev/misc/watchdog`
- `/dev/watchdog0`
- `/dev/watchdog1`
- `/usr/bin/watchdogd`
- `/usr/sbin/watchdog`
- `/bin/sw_watchdog`
- `/tmp`
- `/var`
- `/dev/shm`
- `/proc/self/comm`
- `/proc/%s/comm`
- `/proc/net/route`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `77[.]239[.]124[.]181` | Yes | Static |
| `c2_port` | `9050` | Yes | Static |
| `payload_hosts` | `79[.]132[.]141[.]139:9052, 77[.]239[.]124[.]181:9052` | No | Static |
| `persist_paths` | `/etc/init.d/xs.main; /etc/rc.local` | No | Static |
| `masquerade_name` | `[kworker/0:%d]` | No | Static |
| `selfrep_payloads` | `swag.mips, swag.mipsel, swag.armv7l, swag-h2, swag-tls` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not classify it as ransomware or an infostealer: no evidence of file encryption, browser credentials/wallets/keylogging was found, and its main capabilities are propagation, remote control and DDoS.
- Do not claim that /etc/init.d or /etc/rc.local were successfully written: this run executed as non-root and the write checks returned EACCES/ENOENT, which only proves a persistence attempt.
- Do not claim that a C2 session was obtained or commands were received: all connect attempts returned ENETUNREACH and no request/response occurred.
- Do not describe 79[.]132[.]141[.]139:9052 as a dynamically confirmed download server: that address comes only from static exploit strings and cannot be verified in the offline dynamic environment.
- Do not assert that the Discord interface is the main C2: only endpoint and authorization-header strings were seen, and no actual traffic was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and Pending Verification**

1. The dynamic run took place in an isolated network, all connect attempts returned ENETUNREACH and no C2 session was established, so the C2 command protocol, task delivery and configuration decryption results could not be dynamically confirmed.
2. The process ran under a non-root account, the writes to /etc/init.d and /etc/rc.local were denied, and persistence can only be shown as an attempt rather than a successful drop.
3. No swag.* self-replication/stage2 payload was captured, so follow-on components could not be analyzed.
4. Family naming relies on the internal swag payload prefix and the Mirai-style command set, lacking vendor signature/multi-engine naming cross-validation, so the name is uncertain.
5. The sample is stripped with mixed ARM/Thumb instructions and lacks function-level symbols, so some logic was inferred from strings and dynamic system calls.
6. The actual purpose of the Discord API code (fallback C2, reporting or credential abuse) did not appear in the dynamic window and cannot be confirmed.

## Evidence Index

<details>
<summary>Expand 4 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000003` | String extraction | ASCII/UTF16 string extraction, 4378 ASCII strings in total; used to locate the Telnet password table, exploit paths, !selfrep/!openshell commands, DDoS method names and swag payload names |
| `ev-000007` | dyn.exec | Real run of the ARM ELF under qemu-user inside hardened WSL; the end of the trace shows connect to 77.239.124[.]181:9050 returning ENETUNREACH, retried after 4 seconds |
| `ev-000009` | dyn.trace.strace | Full strace (544 calls): /etc/init.d and /etc/rc.local write attempts, /proc/<pid>/comm enumeration, [kworker/0:N] process name, consecutive connect to 9050 |
| `ev-000049` | decompile.ghidra | Ghidra function-level decompilation capability check; the sample body is stripped mixed ARM/Thumb code, used to help confirm the control flow |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
