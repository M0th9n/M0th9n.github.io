---
title: "Malware Sample Analysis: Hachiru (ELF · elf · 8cf4a7f1)"
listTitle: "Hachiru · 8cf4a7f1"
published: 2026-12-07
draft: false
description: "Malicious (low confidence): Hachiru · botnet/downloader/dropper · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Hachiru", "botnet", "downloader", "dropper", "ELF"]
family: "Hachiru"
behaviors: ["botnet", "downloader", "dropper"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-Hachiru-8cf4a7f1"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Hachiru** (doubtful) · Confidence **Low**
> 
> Aliases: Sugus
> 
> Static analysis agrees with the real execution results: after startup the ELF x86_64 Go+cgo single binary copies itself to Update, writes a History startup script and calls crontab to register @reboot/@daily/per-minute tasks, while initiating TCP connections to ports 8080/8081 of the hard-coded address 77[.]239[.]124[.]183; the decompiled download function constructs an HTTP request, validates status code 200 and downloads follow-up payloads. The binary also has the masscan scanning engine, SSH client, telnet and other lateral-movement capability components compiled in.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Hachiru** · alias Sugus · _doubtful_ |
| Confidence | **Low** |
| Behavior class | botnet · downloader · dropper |
| Difficulty | hard |
| First seen | 2026-12-06 12:09:37 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8cf4a7f109384c53aa1f9bdf1a118cdbfd1d23b870acae40325fbe55d0ab3fcc/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-copies as Update and restarts</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Writes History, registers crontab</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Calls back to hard-coded C2 ports</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Built-in masscan scanning engine</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">SSH/Telnet brute-force components</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1110.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `8cf4a7f109384c53aa1f9bdf1a118cdbfd1d23b870acae40325fbe55d0ab3fcc` |
| MD5 | _not recorded_ |
| Size | 14,950,535 bytes (14.3 MB) |
| Type | ELF · `elf` |
| TLSH | `T195E66D43F8E20C94C4B9C2B1867A8226EA75785D0B3973DF56A0B7341F337E15A76B90` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **3** are statically obtainable and **6** were obtained through dynamic analysis.

### 1. Self-copies as Update and re-executes

`T1036.005` · Confidence **High** · Dynamic

After startup it copies itself, ./prog, to Update, sets it executable and re-launches it via execve, then deletes the original ./prog; Update and History both remain as long-term resident copies.

> **Evidence**: trace: copy_file_range(./prog -> Update); chmod; execve("Update"); unlinkat("./prog"); a 14950535-byte Update exists in the working directory
> 
> **Source**: `ev-000052` · `ev-000053`

### 2. Writes History and registers crontab

`T1053.003` · Confidence **High** · Dynamic

Generates a 214-byte History startup script (pgrep/pidof deduplication, chmod +x, ulimit -n 999999, launching Update in the background), and runs bash -c assembly and `crontab -` to write @reboot/@daily/per-minute/@monthly scheduled tasks.

> **Evidence**: trace: execve("/usr/bin/bash", ["bash","-c","echo '@daily ... @reboot ... * * * * * ...'"]) followed by execve("/usr/bin/crontab", ["crontab","-"]); History file content was read
> 
> **Source**: `ev-000053` · `ref:5265b9445a`

### 3. Calls back to hard-coded C2 ports

`T1071.001` · Confidence **High** · Dynamic

After startup it initiates connections to TCP ports 8080 and 8081 of 77[.]239[.]124[.]183; the isolated environment returned ENETUNREACH, so no session was established and no delivered command was observed this time.

> **Evidence**: trace: connect(..., {sin_port=htons(8080), sin_addr=inet_addr("77.239.124[.]183")}) = ENETUNREACH; another connect to 8081
> 
> **Source**: `ref:5265b9445a` · `ev-000052`

### 4. Built-in masscan scanning engine

`T1046` · Confidence **High** · Static

The binary has the masscan 1.0.3/1.1 C implementation and port-scanning/service-identification logic compiled in (Masscan, worker, banner, --banners, etc.), and can perform port scanning against target network ranges.

> **Evidence**: strings: Masscan (hxxps://github[.]com/robertdavidgraham/masscan), masscan --open --banners, Starting masscan 1.0.3; scan.strings found 27534 ASCII strings in the 15MB single binary
> 
> **Source**: `ref:76e1358a0f` · `ev-000007`

### 5. SSH/Telnet brute-force components

`T1110.001` · Confidence **Medium** · Static

Links against the golang[.]org/x/crypto/ssh client types (AuthMethod, HostKeyCallback, Session, etc.) and contains telnet/ssh/ftp/imap/smtp service names and USER/PASS/PORT credential fields, giving it SSH/Telnet password-guessing and lateral deployment capability.

> **Evidence**: strings/types: GZha4su7je7E.AuthMethod, sshConn, Session, telnet, USER, PASS, PORT; service names telnet/ssh/ftp/imap/smtp/pop3
> 
> **Source**: `ref:2a983baae5` · `ref:76e1358a0f`

### 6. Downloads follow-up payloads over HTTP

`T1105` · Confidence **High** · Static

Function 0xa066c0 constructs an HTTP request and checks whether the response code is 200, printing "Download failed with status" on failure (the string is restored on the stack through 48-byte subtraction obfuscation); it uses the 7-byte literal Hachiru in request construction, and the client timeout is 300 seconds.

> **Evidence**: decompiled 0xa066c0: FUN_008032c0(&DAT_00bbb888="Hachiru",7) -> http request -> cmp [resp+0x10],0xc8(200) -> timeout 300000000000ns; obfuscated string restored as "%s[%sERROR%s] Download failed with status: %d%s\n"
> 
> **Source**: `ev-000055` · `ref:41d9444ab9` · `ref:8ec5a6ffc7`

### 7. Masquerades process name and checks for duplicates

`T1057` · Confidence **High** · Dynamic

The string pool contains the kworker disguise name; at runtime it runs pgrep -x History and pidof Update to detect same-named processes, and attempts to reside under the process names History/Update, avoiding duplicate runs and blending into system processes.

> **Evidence**: trace: execve("/usr/bin/pgrep", ["pgrep","-x","History"]); execve("/tmp/.../History"); string pool "kworker", "History", "Update"
> 
> **Source**: `ref:5265b9445a` · `ref:1020ce46b4` · `ev-000053`

### 8. Collects host and hardware information

`T1082` · Confidence **High** · Dynamic

Executes commands such as whoami, swapon --show and lsblk, and contains literals such as CPU/GPU/AMD/NVIDIA/Radeon, hit_ip/hit_gpu and nproc, collecting host, architecture and graphics resource information.

> **Evidence**: trace: execve("/usr/bin/whoami"), execve("/usr/sbin/swapon", ["swapon","--show"]), lsblk output NAME/TYPE/SIZE; strings GPU/AMD/NVIDIA/Radeon/hit_gpu/hit_ip
> 
> **Source**: `ev-000052` · `ref:9898d604e4`

### 9. Cleans up working files

`T1070.004` · Confidence **High** · Dynamic

At runtime it deletes iplist, cache, bune.txt, ssh.log, fenta and the original ./prog from the working directory, reducing landing traces and rebuilding the scanning working set.

> **Evidence**: trace: unlinkat("/tmp/<rand>/iplist"), unlinkat(".../cache"), unlinkat(".../bune.txt"), unlinkat(".../ssh.log"), unlinkat(".../fenta"), unlinkat("./prog")
> 
> **Source**: `ref:5265b9445a` · `ev-000053`


## IOC (defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://77[.]239[.]124[.]183:8080/` | 8080 | c2 | Static | ⏳ Not observed |
| http | `hxxp://77[.]239[.]124[.]183:8081/` | 8081 | download | Static | ⏳ Not observed |

### Host

> Auto-grading: **High confidence** = sample-specific, directly usable for alerting/blocking; **Context** = affected paths/environment dependencies, for triage reference only.

**Landing paths**

- `/tmp/.ipd_worker.lock` (high confidence)
- `/tmp/.gogu_cid` (high confidence)
- `%TMPDIR%/Update` (high confidence)
- `%TMPDIR%/History` (high confidence)
- `%TMPDIR%/.c` (high confidence)
- `%TMPDIR%/.b` (high confidence)
- `%TMPDIR%/ssh.log` (high confidence)
- `%TMPDIR%/iplist` (high confidence)
- `%TMPDIR%/fenta` (high confidence)
- `%TMPDIR%/bune.txt` (high confidence)

**Scheduled tasks**

- `@reboot %TMPDIR%/<rand>/Update >/dev/null 2>&1 & disown` (high confidence)
- `@daily %TMPDIR%/<rand>/History >/dev/null 2>&1 & disown` (high confidence)
- `* * * * * %TMPDIR%/<rand>/History >/dev/null 2>&1 & disown` (high confidence)
- `@monthly %TMPDIR%/<rand>/Update >/dev/null 2>&1 & disown` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `77[.]239[.]124[.]183` | Yes | Static |
| `c2_port` | `8080,8081` | Yes | Static |
| `download_path_candidate` | `Hachiru` | No | Static |
| `campaign_id` | `ff17aa22` | No | Dynamic |
| `install_path` | `%TMPDIR%/Update` | Yes | Dynamic |
| `persistence` | `crontab(@reboot/@daily/* * * * * /@monthly)` | Yes | Dynamic |
| `singleton_lock` | `/tmp/.ipd_worker.lock` | No | Dynamic |
| `http_client_timeout` | `300s` | No | Static |
| `string_obfuscation` | `byte-wise add/subtract with static key` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxp://77[.]239[.]124[.]183:8080/` and `hxxp://77[.]239[.]124[.]183:8081/` (ports 8080, 8081); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: Check the creation/writes of `/tmp/.ipd_worker.lock`, `/tmp/.gogu_cid` and `%TMPDIR%/Update` and the parent process chain to determine whether they are sample landing or persistence locations.
- **Persistence triage**: Check the scheduled tasks `@reboot %TMPDIR%/<rand>/Update >/dev/null 2>&1 & disown` and `@daily %TMPDIR%/<rand>/History >/dev/null 2>&1 & disown`, and compare them against the host service/scheduled task baseline.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not call it ransomware or a wiper: no file encryption, ransom note or disk destruction behavior was observed.
- Do not claim a C2 session was successfully established or commands were received: under network isolation only connect attempts returning ENETUNREACH were observed.
- Do not assert that /tmp/cache was definitely dropped by this sample: during the sample's run only a stat on it was observed, no syscall writing to that path was captured, and there is only hash and file-type evidence.
- Do not claim SSH/Telnet brute-forcing was completed or other hosts were infected: the relevant components exist only statically, and no real outbound connections or successful logins were observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. Network namespace isolation (unshare -n): all 8080/8081 connections returned ENETUNREACH, with no successful session and no real delivered payload; the C2 and download addresses are marked static + pending_dynamic_verify as required.
2. It was run as non-root, so masscan raw-socket scanning was not executed; the crontab write to /var/spool/cron returned Permission denied, and persistence was observed only as commands and actual calls, with no system-level scheduled task landing on disk.
3. The Go binary is obfuscated garble-style: the pclntab magic was changed to 0x1cbc1062, function names were truncated, and the Go version and buildinfo were cleared to unknown, limiting static function location and symbol recovery.
4. /tmp/cache is a UPX 4.24 BOT ELF (sha256 42bb6e...), which the sample stats during execution; it could not be proven to have been written by this sample and was not treated as a confirmed stage2.
5. The family name Hachiru/Sugus comes only from string-pool candidates, without vendor naming or YARA cross-reference; family confidence is low and marked uncertain.

## Evidence Index

<details>
<summary>Expand 11 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000052` | Dynamic execution observation | Real execution inside a hardened Linux instance, exit=124 (timeout); the full strace shows self-copy/scheduled task/C2 connection/reconnaissance behaviors |
| `ev-000053` | Runtime file forensics | Read /tmp and the working directory, obtaining Update/History/.b/.c, /tmp/.gogu_cid content and the full History script |
| `ev-000054` | Runtime file forensics | Identified /tmp/cache as a UPX 4.24-packed x86-64 static ELF (containing BOT strings), sha256 42bb6e... |
| `ev-000055` | Decompilation | Decompiled the 0xa066c0 download function: constructs an HTTP request, validates 200, 300s timeout, failure message string |
| `ev-000007` | String scanning | Scanned 27534 ASCII / 118 UTF16LE strings, containing capability clues such as masscan/scanning/credentials |
| `ref:5265b9445a` | System call tracing | 2554 syscalls: copy_file_range/execve Update, crontab -, pgrep, whoami/swapon/lsblk, connect 77.239.124[.]183:8080/8081 |
| `ref:76e1358a0f` | String extraction | Extracted scanning engine strings such as masscan 1.0.3/1.1, --banners, worker, banner |
| `ref:2a983baae5` | String extraction | Extracted SSH client types, telnet/ssh/ftp/imap/smtp service names and USER/PASS/PORT credential fields |
| `ref:41d9444ab9` | Static decryption | Byte-wise subtraction restored the 48-byte obfuscated string to the Download failed with status message, confirming the downloader logic |
| `ref:8ec5a6ffc7` | Disassembly | 0x9f5be0 initialization function: sets constants such as 0xbb8/0x320, the stack obfuscated string and Hachiru literal references |
| `ref:1020ce46b4` | String extraction | String pool contains disguise and status literals such as kworker/History/crontab/is_root/hit_gpu |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
