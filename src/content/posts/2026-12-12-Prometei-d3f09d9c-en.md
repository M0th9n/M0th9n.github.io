---
title: "Malware Sample Analysis: Prometei (ELF · elf · d3f09d9c)"
listTitle: "Prometei · d3f09d9c"
published: 2026-12-12
draft: false
description: "Malicious (high confidence): Prometei · backdoor/botnet/miner · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Prometei", "backdoor", "botnet", "miner", "ELF"]
family: "Prometei"
behaviors: ["backdoor", "botnet", "miner"]
formats: ["ELF"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-12-Prometei-d3f09d9c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Prometei** · Confidence **High**
> 
> Aliases: Prometei botnet, Prometei mining botnet, HashPowerProject campaign
> 
> Static and real-execution evidence agree: the sample is a statically linked, symbol-stripped x86-64 ELF embedding the Prometei characteristic path /cgi-bin/prometei.cgi, Tor/I2P fallback C2, module names such as uplugplay/msdtc/updatecheckerd/pdefenderd and mining command strings; after real execution in an isolated Linux environment, malicious behaviors were observed including self-copying as crashed.dump, writing @reboot cron, attempting to modify /etc/hosts, calling back to 177.221.180[.]26:80, DNS external-network probing, listening on 89/TCP and host fingerprint collection.

## Overview

| Item | Content |
|:--|:--|
| Family | **Prometei** · Aliases Prometei botnet, Prometei mining botnet, HashPowerProject campaign |
| Confidence | **High** |
| Behaviors | backdoor · botnet · miner |
| Difficulty | medium |
| First seen | 2026-12-10 06:40:09 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d3f09d9c37d3010e0d09fdb06f9831ad601ec17497841d5036621814faf0bcc8/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguises as crash dump, self-copies</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Writes cron boot autostart</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Installs systemd service</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Calls back to hardcoded CGI C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Listens on port 89 backdoor</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `d3f09d9c37d3010e0d09fdb06f9831ad601ec17497841d5036621814faf0bcc8` |
| MD5 | _Not recorded_ |
| Size | 1,288,875 bytes (1.2 MB) |
| Type | ELF · `elf` |
| TLSH | `T1B8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **4** are statically obtainable and **6** were obtained through dynamic analysis.

### 1. Disguises as crash dump and self-copies

`T1036.005` · Confidence **High** · Dynamic

The process reads /proc/self/exe, writes itself to %HOME%/crashed.dump, chmod +x, deletes the original temporary path and re-executes with the -Dcomsvc argument, forming a resident copy disguised as a crash dump.

> **Evidence**: strace: openat("/home/analyst/crashed.dump", O_WRONLY|O_CREAT|O_TRUNC) + fchmodat(...,0755) + unlink("/tmp/det.MSrQgz/prog") + execve("/home/analyst/crashed.dump", ["-Dcomsvc"])
> 
> **Source**: `ev-000056` · `ev-000008`

### 2. Writes cron boot autostart

`T1053.003` · Confidence **High** · Dynamic

Generates task.cron containing @reboot /home/analyst/crashed.dump -cron and calls crontab task.cron to install a user-level scheduled task; it fails due to insufficient privileges under the non-root analysis account.

> **Evidence**: strace: write(7,"@reboot /home/analyst/crashed.dump -cron\n",41) then execve("/bin/sh",["sh","-c","crontab task.cron"])
> 
> **Source**: `ev-000056`

### 3. Installs systemd service

`T1543.002` · Confidence **High** · Static

Constructs /lib/systemd/system/uplugplay.service (Type=forking, ExecStart pointing to the install directory) and runs systemctl daemon-reload/enable/start for system-level persistence, while using uplugplay and upnpsetup to disguise as UPnP-related services.

> **Evidence**: inline construction at 0x423e78 of "[Unit]...Description=UPnP Play...Type=forking..." and "/lib/systemd/system/uplugplay.service", plus systemctl call strings
> 
> **Source**: `ev-000053` · `ev-000057`

### 4. Calls back to hardcoded CGI C2

`T1071.001` · Confidence **High** · Dynamic

Connects to the hardcoded C2 177.221.180[.]26:80 over IPv4 TCP and communicates using the /cgi-bin/p.cgi and /cgi-bin/prometei.cgi paths and Tor/I2P fallback addresses; the network was isolated in this analysis, the connection returned ENETUNREACH, and no session was obtained.

> **Evidence**: strace: connect(6,{AF_INET,sin_port=htons(80),sin_addr=inet_addr("177.221.180[.]26")}) = -1 ENETUNREACH; hardcoded URLs at .data off 0x136140/0x136180/0x1361c0/0x136200
> 
> **Source**: `ev-000056` · `ev-000057` · `ev-000055`

### 5. Listens on port 89 backdoor

`T1571` · Confidence **High** · Dynamic

Creates an AF_INET/TCP socket, sets send/receive timeouts and attempts bind 0.0.0[.]0:89, listen(4096) as a remote-control/reverse-connection entry point; under a non-root environment bind returns EACCES but listen is still called.

> **Evidence**: strace: socket(AF_INET,SOCK_STREAM,IPPROTO_TCP) + bind(...,htons(89),0.0.0[.]0)=-1 EACCES + listen(22,4096)=0
> 
> **Source**: `ev-000008` · `ev-000056`

### 6. Collects host fingerprints

`T1082` · Confidence **High** · Dynamic

Executes hostnamectl, dmidecode --type baseboard, dmidecode, uptime, uname -a, and reads /proc/cpuinfo, /proc/meminfo, /etc/os-release etc., collecting hardware, virtualization and system version information for C2 reporting.

> **Evidence**: strace: execve("/usr/bin/hostnamectl"), execve("/usr/sbin/dmidecode",["dmidecode","--type","baseboard"]), execve("/usr/bin/uname",["uname","-a"])
> 
> **Source**: `ev-000056` · `ev-000055`

### 7. DNS probes external egress

`T1016` · Confidence **High** · Dynamic

Sends c[.]root-servers[.]net and dns[.]google queries to 8.8.8[.]8 and 1.1.1[.]1 over 53/UDP, and attempts to append to /etc/hosts, to determine external network connectivity and the resolution environment.

> **Evidence**: strace: sendto(*, "\0\10\1\0...c\froot-servers\3net",...,8.8.8[.]8:53) and sendto(...,1.1.1[.]1:53); openat("/etc/hosts",O_WRONLY|O_CREAT|O_APPEND)=-1 EACCES
> 
> **Source**: `ev-000056`

### 8. Remote commands and file retrieval

`T1041` · Confidence **High** · Static

Built-in HTTP C2 protocol parser handling getinfo/sysinfo, file upload/download (fgetnormal/fgetcrypt), copy (fcopy), SHA-256 verification, process/PID queries and command execution according to _CMD commands, returning files via Content-disposition.

> **Evidence**: 0x420760 parses "_CMD" and "GET / HTTP/1.1\r\ninfo: ..."; 0x502ca4-0x502e8d contains command strings such as fsha256/fgetnormal/fgetcrypt/fcopy/chkport
> 
> **Source**: `ev-000050` · `ev-000055`

### 9. Built-in mining task commands

`T1496` · Confidence **Medium** · Static

Contains mining-related identifiers and commands such as HashPowerProject, start_mining and stop_mining; it can start/stop mining components after receiving C2 commands, a resource-hijacking capability.

> **Evidence**: .rodata 0x1026ab "HashPowerProject", 0x102f5b "start_mining", 0x1031a1 "stop_mining"
> 
> **Source**: `ev-000057` · `ev-000055`

### 10. Defense-disabling and lateral modules

`T1562.001, T1021.002` · Confidence **Medium** · Static

Bundles module names such as pdefenderd, netwalker/netsync/walker, tbind/tcp_bind and updatecheckerd plus pkill updatecheckerd logic, providing security component disabling, intranet probing/spreading and module update capabilities.

> **Evidence**: .rodata 0x1030f7 "pdefenderd", 0x103117 "netsync", 0x103126 "netwalker", 0x102f8d "pkill updatecheckerd"; referenced at 0x4234a3/0x4277ea
> 
> **Source**: `ev-000057` · `ev-000055` · `ev-000052`


## IOC (defanged)

### Network

> Grading: all network targets are sample-specific addresses, treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed in the network-isolated analysis environment, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi` | 80 | c2 | Static | ⏳ not observed |
| http | `hxxp://dummy[.]zero/cgi-bin/prometei[.]cgi` | 80 | c2 | Static | ⏳ not observed |
| http | `hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei[.]cgi` | 443 | c2 | Static | ⏳ not observed |
| http | `hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei[.]cgi` | 80 | c2 | Static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `/usr/sbin/uplugplay` (high confidence)
- `/etc/uplugplay` (high confidence)
- `/etc/CommId` (high confidence)
- `/usr/sbin/msdtc` (high confidence)
- `/usr/sbin/msdtc2` (high confidence)
- `/usr/sbin/msdtc3` (high confidence)
- `/lib/systemd/system/uplugplay.service` (high confidence)
- `/etc/pcc0` (high confidence)
- `/etc/pcc1` (high confidence)
- `%HOME%/.ssh/pcc0` (high confidence)
- `%HOME%/crashed.dump` (high confidence)
- `%CWD%/task.cron` (high confidence)

**Services**

- `uplugplay.service` (high confidence)
- `upnpsetup` (high confidence)
- `msdtc` (high confidence)
- `msdtc2` (high confidence)
- `msdtc3` (high confidence)

**Scheduled tasks**

- `@reboot <install_path>/crashed.dump -cron` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi; hxxp://dummy[.]zero/cgi-bin/prometei[.]cgi; hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei[.]cgi; hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei[.]cgi` | Yes | Static |
| `c2_uri` | `/cgi-bin/p.cgi, /cgi-bin/prometei.cgi` | Yes | Static |
| `c2_port` | `80, 443` | Yes | Static |
| `encryption_algo` | `SHA-256 + base64 (HTTP parameter/payload encoding); embedded 16-byte key material hr9f244U7KMUIM5f` | Yes | Static |
| `campaign_id` | `HashPowerProject` | No | Static |
| `version` | `v4.44L_Unix64` | No | Static |
| `auth_key` | `Qwdrosd3grdsfFsz` | No | Static |
| `install_path` | `/usr/sbin/uplugplay` | Yes | Static |
| `config_path` | `/etc/uplugplay, /etc/CommId` | No | Static |
| `persistence` | `cron @reboot + systemd uplugplay.service` | Yes | Static |
| `parent_tracking` | `ParentIP, ParentHostname` | No | Static |
| `command_set` | `getinfo, sysinfo, ver_ext, fgetnormal, fgetcrypt, fcopy, fsha256, get_pid, tbind, chkport, tcp_bind, start_mining, stop_mining, pdefenderd, netwalker, netsync, set_cc0, set_cc1, extip` | No | Static |

## Detection and mitigation recommendations

- **Network side**: Block or closely monitor `hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi`, `hxxp://dummy[.]zero/cgi-bin/prometei[.]cgi`, `hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei[.]cgi`, `hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei[.]cgi` (ports 80, 443); use DNS/proxy logs to trace historical resolution and connections to the same targets.
- **Host side**: Check the creation/writing of `/usr/sbin/uplugplay`, `/etc/uplugplay`, `/etc/CommId` and their parent process chain to determine whether they are the sample's drop or persistence locations.
- **Persistence check**: Check the services `uplugplay.service`, `upnpsetup`; the scheduled task `@reboot <install_path>/crashed.dump -cron`, and compare with the host's service/scheduled task baseline.

> The above is a draft remediation recommendation based on the evidence in this report; validate in the target environment before deploying blocking/alerting rules.

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- 177.221.180[.]26 or other hardcoded addresses must not be marked as confirmed usable C2: only one connect attempt was observed, returning ENETUNREACH, with no request/response session at all.
- It must not be asserted that the sample has actually performed mining: only strings and commands such as HashPowerProject/start_mining were found; no miner process or mining-pool connection was observed.
- It must not be classified as ransomware/wiping software: no file encryption, ransom note or disk destruction behavior was found.
- The sample must not be judged incapable of persistence or backdoor functions just because cron, systemd and the port 89 bind failed as non-root in this analysis; the related install logic is confirmed by static and syscall evidence.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and to-be-verified**

1. The dynamic environment had no network, so only a C2 connection attempt (ENETUNREACH) was obtained; C2 sessions, issued commands and the actual mining configuration could not be verified.
2. The analysis account was non-root, causing /etc/hosts writes, crontab installation, systemd service installation and the 89/TCP bind to fail; the intent of these behaviors is confirmed by code and syscall sequences, but the final effect was not observed.
3. No external intelligence such as vendor engines, YARA or public sandbox reports was available; the family determination is based on the sample's own strong characteristic strings and behaviors.
4. The complete decryption flow for the config/key was not recovered; encryption_algo is inferred from SHA-256, base64 constants and the enckey parameter, and the concrete encryption mode still needs further dynamic verification.
5. Actual execution of lateral movement and defense-disabling modules was not observed; only the existence of the related module names and command strings was confirmed.

## Evidence index

<details>
<summary>Expand 12 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000049` | decompile.ghidra | Decompiled 0x423b23: Usermode install, constructs %HOME%/crashed.dump and chmod +x |
| `ev-000053` | decompile.ghidra | Decompiled 0x423e78: System install, constructs systemd unit and systemctl commands |
| `ev-000050` | decompile.ghidra | Decompiled 0x420760: HTTP C2 protocol and _CMD command handling, file upload |
| `ev-000052` | decompile.ghidra | Decompiled main function 0x425fbe: startup, path selection, module argument dispatch |
| `ev-000055` | String extraction | Strings: /cgi-bin/p.cgi template, pkill updatecheckerd, HTTP file transfer fields, etc. |
| `ev-000057` | evidence.record | .data section extraction: plaintext/Tor/I2P C2, install path, service names, HashPowerProject, version and key material |
| `ev-000008` | dyn.exec | Real execution in hardened isolated environment: Starting.../Usermode install...Fail, 89/TCP listen attempt, terminated on timeout |
| `ev-000056` | evidence.record | Syscall log timeline: self-copy restart, cron install, C2 connection attempt, DNS probing, host information collection |
| `ev-000003` | Crypto constant identification | SHA-256 initialization constants hit |
| `ev-000004` | Crypto constant identification | SHA-256 round constants hit |
| `ev-000005` | Crypto constant identification | standard base64 alphabet hit |
| `dynamic_plan:d3f09d9c` | PE structure parse | pure-byte precheck type elf, suggested tier wsl_hardened, anti-debug grade none |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
