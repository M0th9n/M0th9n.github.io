---
title: "Malware Sample Analysis: Hachiru (ELF · elf · 1b5e05ef)"
listTitle: "Hachiru · 1b5e05ef"
published: 2026-12-06
draft: false
description: "Malicious (medium confidence): Hachiru · botnet/backdoor/loader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Hachiru", "botnet", "backdoor", "loader", "ELF"]
family: "Hachiru"
behaviors: ["botnet", "backdoor", "loader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-Hachiru-1b5e05ef"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Hachiru** (doubtful) · Confidence **Medium**
> 
> Aliases: Hachiru botnet
> 
> The sample is a UPX-packed Go program. After unpacking it was run for real in an isolated environment, and three classes of malicious behavior were directly observed: copying itself to Update, setting 0755 and re-executing it; initiating C2 connection attempts to 77.239.124[.]183 on ports 8080/8081; and then making 14,340 automated connections to 22/TCP across 7,171 distinct IPv4 addresses, covering at least 31 /24 subnets, consistent with SSH scanning/brute-forcing. The static side also contains operational strings such as masscan, ssh/telnet/imap/pop3, socks5, crontab, /bin/sh, a download address and file-hash configuration fields, sufficient to judge it as a malicious botnet program.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Hachiru** · alias Hachiru botnet · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | botnet · backdoor · loader |
| Difficulty | hard |
| First seen | 2026-12-06 12:08:31 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1b5e05ef471b463631257e27a1771eca8d47c98167acf850fc6a499dd44bdcbd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drops as Update and restarts</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">C2 callback on two ports</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Brute-forces port 22</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046, T1110.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Built-in masscan scanning</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1595.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Downloads second-stage payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `1b5e05ef471b463631257e27a1771eca8d47c98167acf850fc6a499dd44bdcbd` |
| MD5 | _not recorded_ |
| Size | 5,844,712 bytes (5.6 MB) |
| Type | ELF · `elf` |
| TLSH | `T1884633E13DDECAC4F6CE2FF60D3777C59BE9204D1052386631B1725AA2E4A28B758C46` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **6** are statically obtainable and **3** were obtained through dynamic analysis.

### 1. Drops as Update and restarts

`T1036.005` · Confidence **High** · Dynamic

After startup the program creates Update in the current directory, copies itself there with copy_file_range, sets it to 0755 with fchmodat, then re-executes that file via execve and deletes the original ./prog, achieving landing replacement and single-instance operation.

> **Evidence**: Dynamic: openat("Update") → copy_file_range → fchmodat(0755) → unlink("./prog"); then EXECVE /tmp/det.8CSgc4/Update
> 
> **Source**: `ref:ece2a78d85` · `ref:0a87ca7f09` · `ev-000061`

### 2. C2 callback on two ports

`T1071.001` · Confidence **High** · Dynamic

After running it makes 8 connection attempts each to TCP ports 8080 and 8081 of 77[.]239[.]124[.]183; the isolated network returned ENETUNREACH and no session could be established.

> **Evidence**: Dynamic: connect(AF_INET, 77.239.124[.]183:8080/8081) 8 times each, return value ENETUNREACH
> 
> **Source**: `ref:ece2a78d85` · `ev-000061`

### 3. Brute-force scanning of port 22

`T1046, T1110.001` · Confidence **High** · Dynamic

Within the analysis window it made 14,340 connections to 22/TCP on 7,171 distinct IPv4 addresses, covering at least 31 /24 subnets (about 512 attempts per subnet), consistent with automated SSH scanning/password brute-forcing.

> **Evidence**: Dynamic: 14,340 connects to destination port 22; 7,171 unique IPs; 31 unique /24s (e.g. 188.235.173[.]0/24, 103.67.52[.]0/24)
> 
> **Source**: `ev-000061`

### 4. Built-in masscan scanning

`T1595.001` · Confidence **Medium** · Static

The unpacked file contains full masscan 1.0.3/1.1 strings, argument templates, and ssh/telnet/smtp/imap/pop3 protocol identification strings, giving it the capability to perform port and service scanning according to task parameters.

> **Evidence**: Static: 0xBBB82D/0xAFED18 "masscan", 0xF45734 "masscan/1.1", 0xBBB5DF "telnet", 0xBBB33F "imap2", 0xBBB34E "pop3s"
> 
> **Source**: `ev-000060` · `ev-000059` · `ref:04143a955d`

### 5. Downloads and executes a second-stage payload

`T1105` · Confidence **Medium** · Static

The configuration structure contains download_url, file_hash and batch_id, and together with os/exec's CombinedOutput and /bin/sh execution capability, it can download, verify and execute second-stage files on C2 command.

> **Evidence**: Static: 0xAFE4AF "download_url", 0xAFC104 "file_hash"; pclntab recovers ByPMwkuiW.(*WnBiabd).CombinedOutput
> 
> **Source**: `ev-000060` · `ev-000062`

### 6. Executes commands via /bin/sh

`T1059.004` · Confidence **Medium** · Static

The program contains the /bin/sh string and an os/exec command execution wrapper (CombinedOutput), with the backdoor capability to hand C2 commands to the shell and collect the output.

> **Evidence**: Static: 0xF65E86 "/bin/sh"; function ByPMwkuiW.(*WnBiabd).CombinedOutput (pclntab 0x9263C0)
> 
> **Source**: `ev-000060` · `ev-000062`

### 7. Encrypted C2 communication

`T1573` · Confidence **Medium** · Static

The sample contains SHA-256 round constants, the standard base64 alphabet and XORKeyStream/Encrypt/Decrypt wrappers, giving it the capability to encrypt/obfuscate C2 data or credentials and verify digests.

> **Evidence**: Static: SHA-256 K constants @0x875CB0, base64 alphabet @0xB44E44; functions idyVngoAU.(*aTDBabspY5).XORKeyStream and A6tobd9AfDd.Encrypt/Decrypt
> 
> **Source**: `ref:449b282cc1` · `ev-000062`

### 8. Collects host and privilege information

`T1082` · Confidence **Medium** · Static

Strings include is_root, whoami, nproc, mkswap and host-profiling keywords such as NVIDIA/Radeon/GPU, giving it the capability to collect privilege, CPU, memory and GPU information for reporting.

> **Evidence**: Static: 0xBBB865 "is_root", 0xBBB53D "whoami", 0xBBB561 "nproc", 0xBBB531 "mkswap"; NVIDIA/Radeon strings
> 
> **Source**: `ev-000060`

### 9. cron persistence capability

`T1053.003` · Confidence **Low** · Static

Strings include crontab and the /var/tmp, /var/profile paths, giving it the capability to maintain residency through cron jobs or startup scripts; no actual crontab write was captured in this dynamic window.

> **Evidence**: Static: 0xBBB842 "crontab", 0xF690DC "/var/tmp", 0xF690E5 "/var/profile"; no crontab file write observed dynamically
> 
> **Source**: `ev-000060`


## IOC (defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `77[.]239[.]124[.]183` | 8080 | c2 | Static | ⏳ Not observed |
| tcp | `77[.]239[.]124[.]183` | 8081 | c2 | Static | ⏳ Not observed |

### Host

> Auto-grading: **High confidence** = sample-specific, directly usable for alerting/blocking; **Context** = affected paths/environment dependencies, for triage reference only.

**Landing paths**

- `Update` (high confidence)
- `ssh.log` (high confidence)
- `/var/tmp` (high confidence)
- `/var/profile` (high confidence)
- `/etc/masscan/masscan.conf` (high confidence)

**Scheduled tasks**

- `crontab` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `77[.]239[.]124[.]183` | Yes | Static |
| `c2_port` | `8080,8081` | Yes | Static |
| `c2_transport` | `TCP; the program contains hxxp:// strings and a net/http client, suspected HTTP-style C2` | No | Static |
| `install_path` | `Update (relative to the current working directory)` | No | Dynamic |
| `persistence_method` | `crontab` | No | Static |
| `encryption_algo` | `SHA-256 digest + XORKeyStream/Encrypt/Decrypt + base64` | No | Static |
| `scan_capability` | `masscan 1.0.3/1.1 argument templates; ssh/telnet/smtp/imap/pop3 protocol identification` | No | Static |
| `task_schema` | `allow_masscan, ips, ports, rate, range_file, blacklist_file, batch_id, download_url, file_hash, command, role, version` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `77[.]239[.]124[.]183` (ports 8080, 8081); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: Check the creation/writes of `Update`, `ssh.log` and `/var/tmp` and the parent process chain to determine whether they are sample landing or persistence locations.
- **Persistence triage**: Check the scheduled task `crontab` and compare it against the host service/scheduled task baseline.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not classify it as ransomware or a mining trojan: no file encryption, ransom note, wallet address or mining-pool domain was found this time; the masscan/GPU strings only indicate scanning and host-profiling capabilities.
- Do not claim the C2 was established or configuration was delivered without a successful session: under network isolation there were only TCP connect attempts to 8080/8081 (ENETUNREACH), and all C2 configuration is marked static + pending_dynamic_verify.
- Do not call it the Mirai family outright: the sample is a Go implementation and contains its own toolchain strings such as masscan/SSH/socks5; the family name comes from the built-in "Hachiru" string and lacks vendor naming corroboration.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | Yes (stage2 `8cf4a7f109384c53aa1f9bdf1a118cdbfd1d23b870acae40325fbe55d0ab3fcc`) |

**Limitations and pending verification**

1. Dynamic execution took place in a network-less namespace; for 77[.]239[.]124[.]183:8080/8081 only connect attempts returning ENETUNREACH were observed, with no registration, heartbeat or command response obtained, so the C2/configuration recovery level is static + pending_dynamic_verify.
2. No actual crontab write was captured within the dynamic window; cron persistence is inferred from strings and execution capability, without execution-level verification.
3. The large number of 22/TCP target connections was blocked by the isolated network, so whether SSH password brute-forcing succeeded cannot be determined; only the automated scanning/connection behavior can be confirmed.
4. The sample's function names are randomized and the Go buildinfo version string is unknown, so the original package path or author information cannot be recovered from the binary; the family name Hachiru comes from a built-in string and lacks vendor cross-verification.
5. The masscan module was not separately validated by execution; its existence is supported jointly by strings, argument templates and the port 22 scanning behavior.

## Evidence Index

<details>
<summary>Expand 12 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000059` | evidence.record | UPX packing determination and static unpacking (packed 5,844,712 → unpacked 14,950,535 bytes, SHA-256 8cf4a7f1…) |
| `ev-000060` | evidence.record | Unpacked .rodata operational/configuration strings and VA list (Hachiru, masscan, crontab, /bin/sh, download_url, etc.) |
| `ev-000061` | evidence.record | Dynamic connect summary: C2 77[.]239[.]124[.]183:8080/8081 8 times each; 14,340 22/TCP connects covering 7,171 IPs; self-executes Update |
| `ev-000062` | evidence.record | Go build and symbol processing: buildinfo=unknown, pclntab magic 0x1cbc1062, 10,273 randomized function names, recovering CombinedOutput/SSH/encryption semantics |
| `ref:ece2a78d85` | dyn.trace | Syscall trace: creates Update, copy_file_range, fchmodat 0755, unlink ./prog, connect 77.239.124[.]183:8080, loads runtime libraries |
| `ref:0a87ca7f09` | dyn.gdb | Debugger captured EXECVE /tmp/det.DHzVVb/Update, confirming re-execution after self-copy |
| `ref:fe81d0ab45` | dyn.exec | Real execution in a hardened environment: timed out; the trace tail shows multi-threaded socket/futex activity |
| `ref:1dae4d843b` | ELF structure parsing | Unpacked ELF structure: x86-64, Go sections (.gopclntab/.go.buildinfo/.itablink), no dynamic dependencies |
| `ref:04143a955d` | String extraction | Unpacked file string extraction (20,638 ASCII / 88 UTF-16LE) |
| `ref:449b282cc1` | Cryptographic constant identification | Cryptographic constants: SHA-256 K, CRC32 polynomial, standard base64 alphabet |
| `ref:3be9256076` | Hashing and fingerprinting | Original sample MD5 ffb9de71… / SHA-256 1b5e05ef… |
| `ref:627703ab44` | Hashing and fingerprinting | Unpacked sample SHA-256 8cf4a7f1… |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
