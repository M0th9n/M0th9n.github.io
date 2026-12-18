---
title: "Malware Sample Analysis: Go DDoS Bot (bot.go) · (ELF · elf · ffcb35e0)"
listTitle: "botnet · ffcb35e0"
published: 2026-12-17
draft: false
description: "Malicious (medium confidence): Go DDoS Bot (bot.go) · botnet · difficulty medium · dynamic sandbox + static decompilation"
tags: ["botnet", "ELF"]
behaviors: ["botnet"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-Go-DDoS-Bot-bot.go-ffcb35e0"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Go DDoS Bot (bot.go)** (uncertain) · Confidence **medium**
> 
> Aliases: Linux DDoS bot, Go botnet client
> 
> Within the analysis window, real execution observed background daemonization, creation of a single-instance lock file and a bot identifier file, execution of scheduled-task persistence commands, and multiple connection attempts to a fixed C2; static unpacking confirms it is a Go-written Linux DDoS client containing a register/poll/submit task loop and UDP/TCP/HTTP/DNS flood functions, with clear malicious control and attack capabilities.

## Overview

| Item | Content |
|:--|:--|
| Family | **Go DDoS Bot (bot.go)** · aliases Linux DDoS bot, Go botnet client · _uncertain_ |
| Confidence | **medium** |
| Behavior class | botnet |
| Difficulty | medium |
| First seen | 2026-12-17 03:17:57 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-unpack UPX stub</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Create single-instance lock file</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Generate and cache bot ID</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Daemonize and re-execute</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Persist via cron job</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9` |
| MD5 | _not recorded_ |
| Size | 2,204,172 bytes (2.1 MB) |
| Type | ELF · `elf` |
| TLSH | `T1F3A533CA0E33DF026AD179B477AC8A585AD9FC050EB1C647BCFAB115C7792EA4930C91` |

## Behavior analysis

**8** behaviors in total, each backed by evidence; **2** are statically recoverable and **6** were obtained through dynamic analysis.

### 1. Self-unpack UPX stub

`T1027.002` · Confidence **high** · static

The UPX 3.96-packed ELF64 program self-unpacks in memory at runtime, releasing the Go 1.22.5-compiled Linux/x86-64 main program (build source /opt/bot/bot.go).

> **Evidence**: the file tail at 0x219923 contains '$Info: This file is packed with the UPX executable packer ... UPX 3.96', and 0x21a1dc/0x21a1e8 contain the UPX! header; static unpacking yields a 5,210,264-byte Go program, sha256=19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff.
> 
> **Source**: `ref:3f5135c26c` · `ref:f1a3f0cdec` · `ref:bef293411c` · `ref:796eaa2fb9`

### 2. Create single-instance lock file

`T1564.001` · Confidence **high** · dynamic

After startup it creates and probes /tmp/.botprobe, then deletes it; it creates /tmp/.botlock as a single-instance file lock and writes the current process ID to /tmp/.botpid to prevent duplicate runs.

> **Evidence**: dynamic observation saw /tmp/.botprobe created then unlinked, /tmp/.botlock opened with O_RDWR|O_CREAT, and /tmp/.botpid written with '349'; after the run /tmp/.botlock and /tmp/.botpid remained.
> 
> **Source**: `ev-000006` · `ref:77a03b8c67` · `ref:5126ab2f53`

### 3. Generate and cache bot ID

`T1074.001` · Confidence **high** · dynamic

On first run it generates a 16-byte bot identifier and saves it to /tmp/.botid; later registration and polling stages read the identifier from this file as the node identity.

> **Evidence**: the first run created /tmp/.botid(16B); the trace log shows later opens of /tmp/.botid with O_RDONLY; unpacked symbols include main.getBotID.
> 
> **Source**: `ev-000006` · `ref:5126ab2f53` · `ref:796eaa2fb9`

### 4. Daemonize and re-execute

`T1564` · Confidence **high** · dynamic

It calls setsid to detach from the terminal, then re-execve's itself via the current executable path; after the parent exits, the daemon stays resident and maintains the C2 communication loop.

> **Evidence**: the syscall trace records setsid=349 and execve('/tmp/<run>/prog'); a post-run process snapshot shows pid 349 resident, with file descriptors including eventpoll and pipe.
> 
> **Source**: `ev-000006` · `ref:77a03b8c67` · `ref:5126ab2f53`

### 5. Persist via cron job

`T1053.003` · Confidence **high** · dynamic

Through /bin/sh -c it calls grep and echo, attempting to append two cron entries (every-minute and @reboot self-execution) to /etc/crontabs/root and /var/spool/cron/crontabs/root; within the analysis window the writes failed because the directories do not exist or permissions are insufficient.

> **Evidence**: the trace log shows 4 /bin/sh -c commands including '* * * * * <self> >/dev/null 2>&1' and '@reboot <self> >/dev/null 2>&1'; openat('/etc/crontabs/root')=ENOENT, openat('/var/spool/cron/crontabs/root')=EACCES.
> 
> **Source**: `ref:77a03b8c67` · `ref:5126ab2f53`

### 6. Check old instances and parent process

`T1622` · Confidence **medium** · dynamic

It enumerates processes and reads /proc/<pid>/exe to look for old instances; the trace log shows reading /proc/341/exe yields /usr/bin/strace, indicating that under the tracer it perceives the parent process as an external tracing tool, but it does not abort the main behavior because of this.

> **Evidence**: the trace log records readlinkat(AT_FDCWD, '/proc/341/exe', '/usr/bin/strace', 128)=15; unpacked symbols include main.killOldInstances and main.acquireLock.
> 
> **Source**: `ref:77a03b8c67` · `ref:5126ab2f53` · `ref:796eaa2fb9`

### 7. Connect to C2 and poll tasks

`T1071.001` · Confidence **high** · dynamic

It uses Go net/http to access the register, poll and result-submit endpoints of hxxps://196[.]251[.]102[.]78:443/api (main.register/poll/submit); within the analysis window, due to network isolation, only multiple connect attempts to 196[.]251[.]102[.]78:443 were observed and no session was established.

> **Evidence**: unpacked file 0x2d79c3 contains the string 'hxxps://196.251.102[.]78:443/api'; the dynamic trace shows socket(AF_INET, SOCK_STREAM) and connect(..., 196.251.102[.]78:443); symbols include main.register, main.poll, main.submit.
> 
> **Source**: `ref:3b1c8fc7aa` · `ref:5126ab2f53` · `ref:77a03b8c67`

### 8. Execute DDoS flood attacks

`T1498.001` · Confidence **high** · static

It parses main.Task from tasks delivered by C2 and dispatches to main.udpFlood, main.tcpFlood, main.httpFlood, main.dnsFlood, carrying out UDP/TCP/HTTP/DNS traffic flood attacks against target hosts.

> **Evidence**: after unpacking, the Go symbol table retains main.launchAttack, main.udpFlood, main.tcpFlood, main.httpFlood, main.dnsFlood and type:.eq.main.Task; no C2 task was obtained within the analysis window, so none was actually triggered.
> 
> **Source**: `ref:796eaa2fb9` · `ref:3b1c8fc7aa`


## IOC (defanged)

### Network

> Grading policy: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://196[.]251[.]102[.]78:443/api` | 443 | c2 | static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for triage reference only.

**Mutex**

- `/tmp/.botlock` (high confidence)

**Dropped paths**

- `/tmp/.botid` (high confidence)
- `/tmp/.botlock` (high confidence)
- `/tmp/.botpid` (high confidence)
- `/tmp/.botprobe` (high confidence)
- `/etc/crontabs/root` (high confidence)
- `/var/spool/cron/crontabs/root` (high confidence)

**Scheduled tasks**

- `cron: * * * * * <self> >/dev/null 2>&1` (high confidence)
- `cron: @reboot <self> >/dev/null 2>&1` (high confidence)

### Config

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `196[.]251[.]102[.]78` | yes | static |
| `c2_port` | `443` | yes | static |
| `c2_uri` | `hxxps://196[.]251[.]102[.]78:443/api` | yes | static |
| `protocol` | `HTTPS (Go net/http)` | yes | static |
| `state_dir` | `/tmp` | yes | dynamic |
| `bot_id_file` | `/tmp/.botid` | yes | dynamic |
| `lock_file` | `/tmp/.botlock` | yes | dynamic |
| `pid_file` | `/tmp/.botpid` | yes | dynamic |
| `persistence` | `cron @reboot + every minute entry targeting current executable` | yes | dynamic |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxps://196[.]251[.]102[.]78:443/api` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: check for creation/writes of `/tmp/.botid`, `/tmp/.botlock`, `/tmp/.botpid` and their parent process chain, to confirm whether they are sample drop or persistence locations.
- **Persistence check**: inspect the scheduled tasks `cron: * * * * * <self> >/dev/null 2>&1`, `cron: @reboot <self> >/dev/null 2>&1` and compare against the host service/scheduled-task baseline.
- **Detection clue**: use the mutex `/tmp/.botlock` as a process/memory scanning signature.

> The above are draft handling recommendations based on this report's evidence; blocking/alerting rules need validation in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not claim the sample successfully connected to C2 or received attack tasks: the network was isolated within the analysis window, only connect attempts to 196[.]251[.]102[.]78:443 were observed, with no successful request/response or task delivery.
- Do not claim the scheduled tasks were successfully written to the system: /etc/crontabs/root does not exist and /var/spool/cron/crontabs/root has insufficient permissions, all related openat calls failed, and only the execution of the persistence commands can be confirmed.
- Do not claim the sample has ransomware, stealer or miner functionality: the unpacked code and strings show no such capability; its main business is C2 task polling and UDP/TCP/HTTP/DNS flooding.
- Do not claim the sample has advanced anti-debugging or anti-VM gating: it only reads /proc/<pid>/exe to find the parent is strace; no ptrace, TracerPid or virtualization-feature detection leading to self-exit was seen.
- Do not mark the C2 entry as dynamically verified: there were only connection attempts and no successful session, so the C2 configuration is recorded as a static finding pending dynamic review.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | yes (stage2 `19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff`) |

**Limitations and pending verification**

1. The isolated environment used a network-less namespace, so no C2 session was established and the complete request/response and task format of register/poll/submit could not be observed; the C2 entry is recorded per static configuration and marked pending_dynamic_verify.
2. In the container the /etc/crontabs directory does not exist and /var/spool/cron/crontabs/root has insufficient permissions, so all cron writes failed; for persistence only the intent to execute the commands can be confirmed.
3. The trace log shows the program reads /proc/341/exe and gets /usr/bin/strace, suggesting it checks the parent process under a tracer; this behavior may also be part of killOldInstances' process enumeration, and the main behavior was not seen to abort because of it.
4. UPX unpacking reported bad b_info at 0x21a134 and performed recovery; the unpacked file size differs from the unpacker's expectation by 1226 bytes; the Go build info and main symbols are complete, which does not affect the main conclusions.
5. The dynamic run was limited by a 15-second timeout and obtained no task from C2, so udpFlood/tcpFlood/httpFlood/dnsFlood are confirmed only by static symbols and code structure and were not actually triggered.
6. No family naming from vendor engines or public reports was obtained; family is only a candidate name based on code characteristics and the source path.

## Evidence index

<details>
<summary>Expand 11 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:773ccb2fd7` | ELF structure parsing | parses ELF64 x86-64 static executable, entry point RVA 0x2196B8, no section headers, only two PT_LOAD segments |
| `ref:3f5135c26c` | scan.entropy | overall entropy 7.888, suggesting packing or encryption |
| `ref:f1a3f0cdec` | script | parses UPX trailer: detects UPX 3.96 hint string, UPX! header and /proc/self/exe reference |
| `ref:bef293411c` | script | UPX static unpacking produces unpacked.elf, sha256=19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff |
| `ref:796eaa2fb9` | script | extracts Go build info (go1.22.5, /opt/bot/bot.go), main.* function names and dynamic post_collect.json from the unpacked file |
| `ref:3b1c8fc7aa` | script | extracts C2 URL hxxps://196[.]251[.]102[.]78:443/api, IPv4 and build info, and parses the dynamic trace summary |
| `ev-000006` | dyn.exec | real run in hardened isolated environment exit=0, creates /tmp/.botid, /tmp/.botlock, /tmp/.botpid and leaves a background daemon process |
| `ref:77a03b8c67` | dyn.trace | syscall tracing records 1630+ events, including setsid, re-execution, cron write attempts and multiple C2 connects |
| `ref:5126ab2f53` | script | parses the full trace log: cron write failure reasons, /proc/341/exe->strace, /tmp/.botid reads and 196[.]251[.]102[.]78:443 connect events |
| `ref:8c3669c5da` | disasm.function | disassembly near the entry; the original packed entry points to the packer stub area |
| `dynamic_plan:ffcb35e0` | PE structure parsing | pure-byte precheck type elf, suggested tier wsl_hardened, anti-debug grade none |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
