---
title: "Malware Sample Analysis: CatStorm (ELF · elf · 8faa3fb0)"
published: 2026-11-27
draft: false
description: "Malicious (medium confidence): CatStorm · botnet/miner · difficulty medium · dynamic sandbox + static decompilation"
tags: ["CatStorm","botnet","miner","ELF"]
family: "CatStorm"
behaviors: ["botnet","miner"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-CatStorm-8faa3fb0"
---

> [!WARNING]
> **Verdict: malicious** · Family **CatStorm** (uncertain) · Confidence **medium**
> 
> Aliases: catstorm, Go DDoS bot, Mirai-like Go botnet
> 
> The sample is a Go botnet that names itself catstorm/Bot: it hardcodes C2 45.198.224[.]75:443, uses custom public DNS resolution, installs multiple systemd/cron persistence mechanisms, masquerades as a kernel thread, and embeds 24 L4/L7 flood methods plus XMRig mining invocation. Dynamic execution confirmed rewriting /proc/self/comm to [kworker/0:0] and attempting to drop a 0755 executable copy, so both malicious intent and capability are verifiable.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **CatStorm** · Aliases catstorm, Go DDoS bot, Mirai-like Go botnet · _Uncertain_ |
| Confidence | **Medium** |
| Behavior class | botnet · miner |
| Difficulty | medium |
| First seen | 2026-11-26 18:16:24 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8faa3fb07b27c86e5c588d251d392e1f7a7beebee217285bfe0bc7832ad0c72f/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as kernel worker thread</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Install systemd service</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Write boot cron job</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Drop persistence copy</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Connect hardcoded C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `8faa3fb07b27c86e5c588d251d392e1f7a7beebee217285bfe0bc7832ad0c72f` |
| MD5 | _Not recorded_ |
| Size | 6,619,351 bytes (6.3 MB) |
| Type | ELF · `elf` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **7** are statically available and **3** were obtained through dynamic analysis.

### 1. Masquerade as a kernel worker thread

`T1036.005` · Confidence **high** · Dynamic

After startup the process rewrites /proc/self/comm with the 13-byte string [kworker/0:0], so ps/top show a kernel worker thread and the real executable stays hidden.

> **Evidence**: 0x2f528c process.Hide references the 13-byte string at 0x402475; dynamic record write(3,"[kworker/0:0]",13) -> /proc/self/comm
> 
> **Source**: `ev-000014` · `ev-000043` · `ev-000016` · `ev-000037`

### 2. Install a systemd service

`T1543.002` · Confidence **high** · Static

It writes /etc/systemd/system/bot-update.service with the unit description disguised as System Update Service, sets Restart=always and RestartSec=10, and registers it for boot via systemctl enable/start.

> **Evidence**: 0x2f6aa8 installSystemd: /etc/systemd/system/bot-update.service, Description=System Update Service, Restart=always, WantedBy=multi-user.target, systemctl
> 
> **Source**: `ev-000011` · `ev-000041` · `ev-000004`

### 3. Write a boot cron job

`T1053.003` · Confidence **high** · Static

Through installCron/installCronDir it generates a @reboot job and a system-update job running every 10 minutes, writes them to /etc/cron.d/system-update and /tmp/.cron, then loads them with crontab, forming a scheduled resurrection chain.

> **Evidence**: 0x2f66c4 installCron: @reboot root system-update, */10 * * * *; 0x2f68c8 references /tmp/.cron
> 
> **Source**: `ev-000011` · `ev-000042` · `ev-000004`

### 4. Drop a persistence copy

`T1037` · Confidence **medium** · Dynamic

In non-Android environments it copies itself to a writable system path with 0755 permissions; during dynamic execution the operation was denied by non-root privileges (EACCES), but the attempt did occur.

> **Evidence**: 0x2f6290 pickPersistPath -> 0x2f64a0 copyFile; dynamic record openat(..., O_WRONLY|O_CREAT|O_TRUNC, 0755) = EACCES, followed by exit_group(1)
> 
> **Source**: `ev-000012` · `ev-000043` · `ev-000016` · `ev-000041`

### 5. Connect to hardcoded C2

`T1095` · Confidence **high** · Static

It opens a long-lived connection via net.Dial("tcp", "45.198.224[.]75:443") with TCP keepalive enabled, sends a registration packet beginning with REGISTER linux mips that carries host fingerprints such as memory and disk, and retries after a 6-second timeout on failure.

> **Evidence**: 0x2f8954 main.main: string headers 0x64b498->45.198.224[.]75, 0x64b4a0->443; net.Dial(tcp,...), SetKeepAlive, SetKeepAlivePeriod, concatstring3(REGISTER linux mips ...)
> 
> **Source**: `ev-000010` · `ev-000042` · `ev-000041`

### 6. Custom DNS resolution of C2

`T1071.004` · Confidence **high** · Static

The built-in resolver queries 1.1.1[.]1:53, 1.0.0[.]1:53, 8.8.8[.]8:53 and 8.8.4[.]4:53 directly, bypassing the host DNS configuration; failures are retried in a loop.

> **Evidence**: 0x2f8688 main.resolveDomain: four 10-byte x.x.x.x:53 constants at 0x401194/0x40119e/0x4011a8/0x4011b2
> 
> **Source**: `ref:cfbdb6d94c` · `ev-000042`

### 7. Launch DDoS on command

`T1498.001` · Confidence **high** · Static

It embeds 24 L4/L7 flood implementations under catstorm/Bot/Methods (udp/tcp/syn/ack/pps/dns/http/discord/minecraft/ssh/fortnite and others), dispatched by method name through startAttack from C2 commands and executed concurrently.

> **Evidence**: catstorm/Bot/Methods/l4.Synflood, l4.Udpflood, l7.Httpflood and others; the main.main method table includes priv-flood/tcp-bypass/udp-bypass/sock-flooder/http-huricane; 0x2fbf98 main.startAttack handles argument parsing and dispatch
> 
> **Source**: `ref:62bfd893a3` · `ev-000041` · `ev-000004`

### 8. Spawn XMRig mining

`T1496` · Confidence **medium** · Static

MoneroMiner launches a miner named xmrig-mips with the -o, -u, -k, --donate-level 0 and --no-color arguments and supports stratum+tcp:// pool addresses, turning the controlled device into a Monero miner.

> **Evidence**: 0x2e5140 Methods.MoneroMiner references -o, -u, -k, stratum+tcp://, --donate-level, 0, --no-color, xmrig-mips
> 
> **Source**: `ev-000013` · `ev-000042`

### 9. Self-update replaces the binary

`T1105` · Confidence **medium** · Static

C2 delivers UPDATE_OK/UPDATE_FAIL semantics, and the update file lands at /tmp/.upd to download and replace the current sample, sustaining long-term control.

> **Evidence**: 0x2fb8ec main.main.func1 references /tmp/.upd, UPDATE_OK, UPDATE_FAIL; the main program uses /tmp/.google as a temporary working path
> 
> **Source**: `ev-000004` · `ev-000042` · `ev-000041`

### 10. Anti-debugging and anti-dump

`T1622` · Confidence **medium** · Dynamic

Protect starts 3 guardian goroutines and calls prctl(PR_SET_DUMPABLE,0) and prctl(PR_SET_PTRACER,0), disabling core dumps and blocking debugger attachment; the guardian goroutines self-check periodically to maintain residency.

> **Evidence**: 0x2f7190 process.Protect creates 3 closures; dynamic record prctl(PR_SET_DUMPABLE, SUID_DUMP_DISABLE)=0, prctl(PR_SET_PTRACER,0)=0
> 
> **Source**: `ev-000015` · `ev-000043` · `ev-000016`


## IOC (Defanged)

### Network

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, so the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `45.198.224[.]75` | 443 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `/etc/systemd/system/bot-update.service`
- `/etc/cron.d/system-update`
- `/etc/init.d/system-update`
- `/etc/profile.d/system-update.sh`
- `/etc/rc.local`
- `/usr/lib/systemd/systemd-update`
- `/lib/systemd/systemd-update`
- `/tmp/.upd`
- `/tmp/.cron`
- `/tmp/.google`
- `/data/local/tmp`

**Services**

- `bot-update.service`

**Scheduled tasks**

- `@reboot root system-update`
- `*/10 * * * * system-update`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `45.198.224[.]75` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_protocol` | `tcp; the first uplink packet starts with REGISTER linux mips, includes memory/disk fingerprints, and enables TCP keepalive` | Yes | Static |
| `dns_resolvers` | `1.1.1[.]1:53,1.0.0[.]1:53,8.8.8[.]8:53,8.8.4[.]4:53` | No | Static |
| `persist_units` | `bot-update.service; /etc/cron.d/system-update; /etc/init.d/system-update; /etc/profile.d/system-update.sh; /etc/rc.local` | No | Static |
| `update_path` | `/tmp/.upd` | No | Static |
| `miner_binary` | `xmrig-mips` | No | Static |
| `miner_args` | `-o <pool> -u <wallet> -k --donate-level 0 --no-color (the pool supports stratum+tcp://)` | No | Static |
| `attack_methods` | `priv-flood,tcp-bypass,udp-bypass,sock-flooder,http-huricane,udp-pps,minecraft,tcp-stomp,monero and others` | No | Static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; note them when citing this report.

- Cannot be judged as ransomware: the sample contains no file encryption, extension rewriting or ransom notes, and its profit motive points clearly to DDoS and mining.
- Cannot be judged as a stealer: no browser credentials, wallet files, keylogging or data-exfiltration logic were seen; the registration packet only reports host fingerprints such as memory/disk.
- Cannot be judged as a worm: no scanning, password brute force, exploitation or lateral-propagation code was found; the C2 command surface focuses on attacks, mining and updates.
- Cannot assert the C2 is live without a session: the analysis network was isolated, only the static address and registration string exist, and no C2 request/response was obtained.
- Cannot assert a run mode from the adjacent string full alone: the string sits in the config area but is not referenced by code, so its meaning is unknown.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic instance ran with non-root privileges, so persistence file writes were denied with EACCES and the actual drop and autostart of the systemd service or cron jobs could not be observed.
2. The dynamic network namespace was isolated and the sample issued no socket/connect/sendto; the C2 address, port and REGISTER protocol are all statically recovered and await re-verification in a networked environment.
3. The sample contains only one ELF header (its own) and no embedded xmrig-mips miner was found; the miner's actual origin (update channel or external delivery) was not observed.
4. The adjacent string full in the config area is not referenced by any code and may be a leftover or disabled field, so the run mode cannot be inferred from it.
5. Go closures and linker string merging reduced the readability of some decompiled pseudocode; key fields were cross-checked using string headers, instruction immediates and dynamic records.
6. No scanning/brute force/exploitation behavior was observed, so the existence of an initial intrusion vector outside the sample cannot be determined.

## Evidence Index

<details>
<summary>Expand 15 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:0b39dfcefc` | static.elf | ELF structure: MIPS32 big-endian, EXEC, statically linked, no interp, contains .gopclntab/.go.buildinfo |
| `ev-000004` | static.strings | String extraction: 15087 ASCII strings, hits include REGISTER linux mips, xmrig-mips, UPDATE_OK, system update paths |
| `ev-000005` | static.crypto | Identified AES S-box/inverse S-box, SHA-256 constants and base64 alphabet, consistent with Go standard-library crypto |
| `ev-000010` | decompile | main.main decompilation: Hide/Protect/Persist -> RunSpeedtest -> resolveDomain -> net.Dial(tcp, host:443) -> register -> retry |
| `ev-000011` | decompile | process.Persist decompilation: isAndroid branch, pickPersistPath, async persistLoop |
| `ev-000012` | decompile | process.pickPersistPath decompilation: walks candidate paths and calls copyFile |
| `ev-000013` | decompile | Methods.MoneroMiner decompilation: builds -o/-u/-k/--donate-level/--no-color arguments and invokes xmrig-mips |
| `ev-000014` | decompile | process.Hide decompilation: rewrites the process name, references the 13-byte string [kworker/0:0] |
| `ev-000015` | decompile | process.Protect decompilation: creates 3 guardian closures and registers signal handling |
| `ev-000016` | dynamic.trace | Isolated-instance dynamic execution: 1976 syscalls, including /proc/self/comm writes and a 0755 creation attempt, no network calls |
| `ref:62bfd893a3` | disasm | main.startAttack disassembly: flood argument parsing, concurrent workers and method dispatch |
| `ref:cfbdb6d94c` | disasm | main.resolveDomain disassembly: four public DNS resolver constants |
| `ev-000041` | script | Go build info and pclntab parsing: module catstorm/Bot, GOARCH=mips, 6148 functions and key function addresses |
| `ev-000042` | script | .data string header decoding: C2 45.198.224[.]75, port 443, REGISTER prefix, DNS resolvers, method names and persistence paths |
| `ev-000043` | script | Dynamic syscall filtering: process-name masquerading, 0755 creation EACCES, prctl anti-debugging, no network calls, exit_group(1) |

</details>

---

_The sample in this report is not public, IOCs are defanged, for security research only._
