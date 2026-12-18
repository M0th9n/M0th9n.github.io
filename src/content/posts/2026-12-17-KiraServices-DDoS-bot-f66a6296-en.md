---
title: "Malware Sample Analysis: KiraServices DDoS bot (ELF · elf · f66a6296)"
listTitle: "KiraServices DDoS bot · f66a6296"
published: 2026-12-17
draft: false
description: "Malicious (medium confidence): KiraServices DDoS bot · botnet/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["KiraServices DDoS bot", "botnet", "implant", "ELF"]
family: "KiraServices DDoS bot"
behaviors: ["botnet", "implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-KiraServices-DDoS-bot-f66a6296"
---

> [!WARNING]
> **Verdict: Malicious** · Family **KiraServices DDoS bot** (uncertain) · Confidence **medium**
> 
> Aliases: KiraServices, kiraservices[.]shop bot, Linux DDoS bot
> 
> The sample is a 32-bit statically linked stripped ELF. After startup it detaches from the terminal via setpgid/fork/setsid and closes the standard file descriptors, uses prctl to disguise the process name as system service names such as uhttpd/ksoftirqd and attempts to rewrite /proc/<pid>/cmdline; it contains multi-directory self-copy code and persistence code for systemd, /etc/init.d, /etc/rc.local and crontab, uses XOR-0x3a-encoded kiraservices[.]shop as the C2 domain and resolves the node through a custom DNS query to 8.8.8[.]8:53, then connects to TCP port 6621 with a ChaCha20-encrypted protocol (static key 00..1f); the command dispatcher registers 27 handler functions, including DDoS payloads such as UDP/TCP floods. Within the dynamic window, daemonization, process-name disguise, persistence path probing, anti-debug probing and DNS attempts to 8.8.8[.]8:53 were observed; because the isolated environment has no network and no privileges, no C2 session was established, no persistence files were dropped, and no actual attack was launched.

## Overview

| Item | Content |
|:--|:--|
| Family | **KiraServices DDoS bot** · aliases KiraServices, kiraservices[.]shop bot, Linux DDoS bot · _uncertain_ |
| Confidence | **medium** |
| Behavior class | botnet · implant |
| Difficulty | medium |
| First seen | 2026-12-15 12:43:08 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f66a62965163c944159a5f88b98362c6354ba646330a61ba937e59b5776ffc1c/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Double-detach and run in background</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Disguise process name, rewrite cmdline</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Multi-path self-copy and persistence</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Probe writable directories</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Detect debugger environment</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `f66a62965163c944159a5f88b98362c6354ba646330a61ba937e59b5776ffc1c` |
| MD5 | _not recorded_ |
| Size | 91,860 bytes (89.7 KB) |
| Type | ELF · `elf` |
| TLSH | `T1DA935BC1E253E8F5ED1705751137E33B4B37F539102DDA97DBA8AA32BCA2600D5262AC` |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **7** are statically recoverable and **3** were obtained through dynamic analysis.

### 1. Double-detach and run in background

`T1564` · Confidence **high** · dynamic

After startup it calls setpgid(0,0), fork and setsid; the parent returns and exits immediately, the child closes file descriptors 0/1/2 and continues running in the background, and binds local 127.0.0[.]1:39123 as a single-instance lock.

> **Evidence**: 0x8050e30 main calls 0x80541f1(setpgid), 0x8053ee9(syscall 2 fork) and 0x8054223(syscall 0x42 setsid); 0x80509a0 binds 127.0.0[.]1:39123; dynamic tracing observed setpgid(0,0), fork returning 243, close(0/1/2) and bind(127.0.0[.]1:39123)=0.
> 
> **Source**: `ev-000006` · `ev-000007` · `ev-000008` · `ev-000009`

### 2. Disguise process name and rewrite the command line

`T1036.005` · Confidence **high** · dynamic

It uses prctl(PR_SET_NAME) to change the process name to decoy names such as nginx/apache/lighttpd/sshd/telnetd/uhttpd/dropbear/systemd/kworker, and tries to open /proc/<pid>/cmdline with O_WRONLY to write a random 10-character string to hide the real command line; within the dynamic window the process name was observed set to uhttpd and ksoftirqd, open("/proc/243/cmdline", O_WRONLY) returned EACCES, and the write returned EBADF.

> **Evidence**: 0x8053780 calls prctl(PR_SET_NAME, decoy) and writes the decoy name to /proc/%d/cmdline; 0x8050760 writes a random name to /proc/%d/cmdline; dynamic tracing observed prctl(PR_SET_NAME, "uhttpd"/"ksoftirqd"), open("/proc/243/cmdline", O_WRONLY)=-1 EACCES, write(-1, "nwlrbbmqbh", 10)=-1 EBADF.
> 
> **Source**: `ev-000013` · `ev-000022` · `ev-000023` · `ev-000024`

### 3. Multi-path self-copy and persistence

`T1543.002` · Confidence **high** · static

It reads /proc/self/exe and generates random 10-character file names to copy itself into /usr/local/bin, /usr/local/lib, /opt, /var/lib, /usr/bin, /usr/sbin, /usr/lib, /tmp, /var/tmp, /dev/shm and other directories; after dropping it also writes a randomly named systemd unit and runs systemctl enable, writes an /etc/init.d script and modifies /etc/rc.local.

> **Evidence**: 0x8051f60 (FUN_08051f60) reads /proc/self/exe and traverses directories to self-copy, constructing /etc/systemd/system/%s.service, systemctl enable %s.service, /etc/init.d/%s and /etc/rc.local write contents.
> 
> **Source**: `ev-000014`

### 4. Probe writable directories

`T1083` · Confidence **high** · dynamic

Within the dynamic window it performs access/statfs probes in turn on /usr/local/bin, /usr/local/lib, /opt, /var/lib, /usr/bin, /usr/sbin, /lib, /usr/lib, /tmp, /var/tmp, /dev/shm; system directories return EACCES, only /tmp, /var/tmp and /dev/shm allow writes, but no persistence file was created this time (fs_changes=0).

> **Evidence**: dynamic tracing observed access("/usr/local/bin", F_OK)=0, access("/usr/local/bin", W_OK)=-1 EACCES, and probed the following directories one by one; the post-run snapshot reports fs_changes=0.
> 
> **Source**: `ev-000027` · `ev-000006`

### 5. Detect debugger environment

`T1622` · Confidence **high** · static

It reads /proc/self/status looking for TracerPid, calls ptrace(PTRACE_TRACEME), and checks the LD_PRELOAD, LD_AUDIT and STRACE environment variables, exiting on a hit; the static comparison logic uses 11 bytes (including the trailing NUL), making the TracerPid line match fail, and under tracing TracerPid=239 and ptrace returning EPERM still did not stop the main loop.

> **Evidence**: 0x8053620 (FUN_08053620) opens /proc/self/status, compares 11 bytes against "TracerPid:", calls ptrace(PTRACE_TRACEME) and getenv("LD_PRELOAD")/"LD_AUDIT"/"STRACE"; dynamic tracing observed reading TracerPid: 239 and ptrace=-1 EPERM.
> 
> **Source**: `ev-000011`

### 6. XOR-decode built-in string table

`T1027` · Confidence **high** · static

It initializes a 20-entry string table and decodes the 0x3a byte-wise XOR-encoded strings on demand: index 0 is kiraservices[.]shop (C2 domain), index 1 is about to cum inside a femboy btw (output banner), index 3 is TSource Engine Query (attack payload), plus path fragments /proc/, /exe, /fd.

> **Evidence**: 0x80539c0 copies table entries such as 0x805cb64 to table 0x8061800; 0x8053920 decodes byte-wise XOR with the 0x805f260 entry table; bytes 51 53 48 5b... at 0x805cb64 XOR 0x3a give kiraservices[.]shop; 0x8050a32, 0x8050f7d and 0x804f17b use indices 0/1/3 respectively.
> 
> **Source**: `ev-000064` · `ev-000068` · `ev-000069`

### 7. DNS-resolve the C2 node domain

`T1071.004` · Confidence **high** · static

It constructs custom DNS A queries sent to 8.8.8[.]8:53 to resolve kiraservices[.]shop, retrying up to 5 times; the results are filtered to exclude private and reserved addresses such as 127/10/192.168/172.16-31/100.64-127/169.254/198.18-19, a public IP is chosen randomly, port 6621 is set, and a non-blocking TCP socket connection is initiated.

> **Evidence**: 0x8053160 (FUN_08053160) constructs a domain A query to sockaddr 8.8.8[.]8:53 and parses the reply; 0x8050a20 (FUN_08050a20) takes kiraservices[.]shop at index 0, filters reserved addresses and writes _DAT_080617a6=0xdd19 (network-order port 6621); dynamic tracing observed repeated connect(2, 8.8.8[.]8:53)=-1 ENETUNREACH.
> 
> **Source**: `ev-000066` · `ev-000063` · `ev-000067` · `ev-000069`

### 8. ChaCha20-decrypt C2 commands

`T1573` · Confidence **high** · static

After establishing the connection it waits for a 4-byte handshake value, initializes ChaCha20 with the constant expand 32-byte k, uses the built-in static 32-byte key (00..1f) and a 12-byte nonce filled by repeating the handshake value, reads a 2-byte length, performs 20-round ChaCha20 decryption on the payload, and hands it to the command parser.

> **Evidence**: 0x804fb10 writes 0x61707865/0x3320646e/0x79622d32/0x6b206574 (expand 32-byte k), the key pointer 0x805c660 contains 00 01 ... 1f; 0x804fd10 performs 20-round ChaCha20 XOR decryption; the main loop 0x8051a12 initializes state and 0x8051a9a calls decryption.
> 
> **Source**: `ev-000062` · `ev-000061` · `ev-000007`

### 9. Parse and dispatch attack commands

`T1498.001` · Confidence **high** · static

It parses the decrypted command into a 4-byte big-endian target IP, a flag byte, a target entry count and 5-byte entries (4-byte IP + 1-byte port/flag), and calls 0x80481f0 to dispatch by opcode in a 27-entry handler table; table entries cover opcode 0x00..0x1a and include UDP/TCP flood and other attack handlers.

> **Evidence**: 0x80482b0 (FUN_080482b0) parses target IP, flags, entry count and 5-byte targets; 0x8048630 (FUN_08048630) registers 27 handlers (opcode 0x00..0x1a) into table 0x805f540, where 0x13=FUN_080494e0 and 0x1a=FUN_0804bc50.
> 
> **Source**: `ev-000017` · `ev-000019`

### 10. Built-in UDP and TCP flood payloads

`T1498.001` · Confidence **high** · static

The attack handlers embed multiple flood payloads: the UDP handler loops sending empty packets, ASCII padding, TSource Engine Query and an Actor slogan string to the target IP:port; the TCP handler builds a WebSocket/HTTP packet containing "GET /?v=9&encoding=json HTTP/1.1 Host: gateway.discord.gg" and sends it in a loop.

> **Evidence**: 0x804bc50 (FUN_0804bc50) creates an AF_INET/SOCK_DGRAM socket and loops sending four payload types (including the 0x805be24 Actor string); 0x80494e0 (FUN_080494e0) allocates a buffer, fills the Discord gateway GET packet and sends it in a loop; 0x804f0e0 uses the TSource Engine Query at index 3.
> 
> **Source**: `ev-000016` · `ev-000018` · `ev-000069`


## IOC (defanged)

### Network

> Grading policy: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `kiraservices[.]shop` | 6621 | c2 | static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for triage reference only.

**Dropped paths**

- `/etc/systemd/system/<random>.service` (high confidence)
- `/etc/init.d/<random>` (high confidence)
- `/etc/rc.local` (high confidence)
- `/usr/local/bin/<random>` (high confidence)
- `/usr/local/lib/<random>` (high confidence)
- `/opt/<random>` (high confidence)
- `/var/lib/<random>` (high confidence)
- `/usr/bin/<random>` (high confidence)
- `/usr/sbin/<random>` (high confidence)
- `/usr/lib/<random>` (high confidence)
- `/tmp/<random>` (high confidence)
- `/var/tmp/<random>` (high confidence)
- `/dev/shm/<random>` (high confidence)

**Services**

- `random-named systemd service /etc/systemd/system/<random>.service, enabled via systemctl enable <random>.service` (high confidence)

**Scheduled tasks**

- `crontab @reboot entry: (crontab -l 2>/dev/null; echo '@reboot <persistence_path> &') | crontab -` (high confidence)

### Config

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `kiraservices[.]shop` | yes | static |
| `c2_port` | `6621` | yes | static |
| `dns_resolver` | `8.8.8[.]8:53 (custom DNS A query)` | yes | static |
| `encryption_algo` | `ChaCha20 (20 rounds); static 32-byte key 00 01 02 ... 1f; 12-byte nonce filled by repeating the 4-byte handshake value` | yes | static |
| `process_name_pool` | `nginx, apache, lighttpd, sshd, telnetd, uhttpd, mini_httpd, dropbear, systemd, kthreadd, ksoftirqd, kswapd, kworker` | yes | static |
| `persistence_mechanisms` | `random-named self-copy + systemd unit + /etc/init.d script + /etc/rc.local + crontab @reboot` | yes | static |
| `attack_command_table` | `opcode 0x00..0x1a, 27 handler functions in total, including DDoS payloads such as UDP/TCP floods` | yes | static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `kiraservices[.]shop` (port 6621); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: check for creation/writes of `/etc/systemd/system/<random>.service`, `/etc/init.d/<random>`, `/etc/rc.local` and their parent process chain, to confirm whether they are sample drop or persistence locations.
- **Persistence check**: inspect the service `random-named systemd service /etc/systemd/system/<random>.service, enabled via systemctl enable <random>.service`; the scheduled task `crontab @reboot entry: (crontab -l 2>/dev/null; echo '@reboot <persistence_path> &') | crontab -`, and compare against the host service/scheduled-task baseline.

> The above are draft handling recommendations based on this report's evidence; blocking/alerting rules need validation in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- It must not be judged ransomware or an infostealer trojan: the sample has no file encryption, ransom note, keylogging or browser/credential collection logic; its core capability is persistent remote control and DDoS flooding.
- Do not treat gateway.discord.gg as the real C2: this string sits in the Host header of TCP flood packets constructed by FUN_080494e0 and is attack payload disguise/amplification content; the actual C2 domain is kiraservices[.]shop.
- Do not claim a C2 session was established, attack commands were received or a DDoS was actually launched: the isolated environment has no network, all DNS queries returned ENETUNREACH, and no kiraservices[.]shop resolution result, TCP 6621 connection or command exchange was observed.
- Do not assert that 89.190.156[.]145 decoded from the XOR table is a confirmed C2: the current code only copies the index 18 table entry during initialization and shows no call site that decodes or uses index 18; it can only serve as a lead pending verification.
- Do not describe the TracerPid check as successfully bypassed: the static comparison matches "TracerPid:" by 11 bytes (including the NUL), causing the line match to fail, and ptrace(TRACEME) returns false on EPERM; under dynamic tracing TracerPid=239 still did not stop the main loop, which is a check implementation flaw rather than an active bypass.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The dynamic run was in a network-less isolated namespace; all DNS queries to 8.8.8[.]8:53 returned ENETUNREACH, so kiraservices[.]shop could not be resolved and no TCP 6621 session could be established; the C2 domain, port and ChaCha20 command protocol are recovered only by static analysis, and the c2 entry is marked static with pending_dynamic_verify=true.
2. The sample ran as unprivileged user uid 1000; write probes to directories such as /usr/local/bin, /opt, /var/lib, /usr/bin returned EACCES, and no persistence files were observed to actually land (fs_changes=0); the persistence paths, service names and crontab behavior come from decompiled code.
3. The sample contains anti-debugging checks such as TracerPid/LD_PRELOAD/LD_AUDIT/STRACE/ptrace, but the static comparison includes the trailing NUL byte, which invalidates the TracerPid line match; under dynamic tracing TracerPid=239 still did not trigger exit; the effectiveness of anti-debugging can only be inferred from code logic.
4. The family name is inferred from the built-in C2 domain kiraservices[.]shop and the DDoS functionality, without third-party vendor naming or signature cross-validation, so family.uncertain=true.
5. The IP string 89.190.156[.]145 decoded from the XOR table has no decode/use site by index 18 in the current code (only copied during table initialization) and was not adopted as a C2 IOC.

## Evidence index

<details>
<summary>Expand 25 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000006` | dyn.exec | isolated network-less dynamic run: exit=0, no stdout, post-run snapshot shows leftover background process (pid=91, name nginx-like) |
| `ev-000007` | decompile.function | main function FUN_08050e30 decompilation: daemonization, persistence calls, C2 main loop, handshake and ChaCha20 decryption path |
| `ev-000008` | decompile.function | FUN_08053ee9 is a wrapper for int 0x80 syscall 2 (fork) |
| `ev-000009` | decompile.function | FUN_08054223 is a wrapper for int 0x80 syscall 0x42 (setsid) |
| `ev-000011` | decompile.function | FUN_08053620 reads TracerPid from /proc/self/status, calls ptrace(TRACEME) and checks LD_PRELOAD/LD_AUDIT/STRACE |
| `ev-000013` | decompile.function | FUN_08053780 malicious prctl process-name disguise and /proc/<pid>/cmdline rewrite |
| `ev-000014` | decompile.function | FUN_08051f60 multi-directory self-copy, systemd unit, /etc/init.d and /etc/rc.local persistence |
| `ev-000016` | decompile.function | FUN_0804bc50 creates a UDP socket and loops sending four flood payload types (including the Actor slogan string) |
| `ev-000017` | decompile.function | FUN_080482b0 parses the decrypted command: target IP, flags, entry count, 5-byte target list entries |
| `ev-000018` | decompile.function | FUN_080494e0 builds a WebSocket/HTTP GET flood packet with Host: gateway.discord.gg and sends it in a loop |
| `ev-000019` | decompile.function | FUN_08048630 registers 27 attack handler functions (opcode 0x00..0x1a) into 0x805f540 |
| `ev-000022` | dyn.trace | dynamic trace: open("/proc/243/cmdline", O_WRONLY) returns EACCES, command-line rewrite failed |
| `ev-000023` | dyn.trace | dynamic trace: write(-1, "nwlrbbmqbh", 10) returns EBADF, random process name write failed |
| `ev-000024` | dyn.trace | dynamic trace: open("/proc/243/cmdline", O_WRONLY) again returns EACCES |
| `ev-000027` | dyn.trace | dynamic trace: access("/usr/local/bin", F_OK)=0, subsequent write-permission probes on system directories denied |
| `ev-000061` | decompile.function | FUN_0804fd10 performs 20-round ChaCha20 blocks and XOR decryption |
| `ev-000062` | decompile.function | FUN_0804fb10 writes the expand 32-byte k constant and initializes ChaCha20 state, key and nonce |
| `ev-000063` | decompile.function | FUN_08050a20 takes the domain resolution result at index 0, filters reserved addresses, sets port 0xdd19 (6621) and triggers connection |
| `ev-000064` | decompile.function | FUN_080539c0 copies encoded strings such as 0x805cb64 into index table 0x8061800 |
| `ev-000066` | decompile.function | FUN_08053160 sends custom DNS queries to 8.8.8[.]8:53 and parses A records, extracting the IPv4 address list |
| `ev-000067` | decompile.function | FUN_08053850 returns the string pointer and length from table 0x8061800 by index |
| `ev-000068` | decompile.function | FUN_08053920 byte-wise XOR-decodes the string table with the 0x805f260 entry table |
| `ev-000069` | evidence.record | script XOR-0x3a decoding and cross-validation: kiraservices[.]shop, TSource Engine Query, /proc path fragments, 89.190.156[.]145 (unused) and port 6621 |
| `dynamic_plan:f66a6296` | PE structure parsing | pure-byte precheck type elf, suggested tier wsl_hardened, anti-debug grade high_confidence_evasion |
| `anti-debug:call_c82616f859ed43098d7ba5c5` | dyn.anti_debug.verified | dyn_trace output detects debugger/tracer: TracerPid: 239 |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
