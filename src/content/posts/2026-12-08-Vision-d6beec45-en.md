---
title: "Malware Sample Analysis: Vision (ELF · elf · d6beec45)"
listTitle: "Vision · d6beec45"
published: 2026-12-08
draft: false
description: "Malicious (medium confidence): Vision · botnet/backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Vision", "botnet", "backdoor", "ELF"]
family: "Vision"
behaviors: ["botnet", "backdoor"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-Vision-d6beec45"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Vision** (doubtful) · Confidence **medium**
> 
> Aliases: Vision bot, Vision/bot, vc2 bot, anonymousSudan-protocol Go bot
> 
> This file is a 32-bit ARM Linux static ELF compiled with Go 1.24 (module path Vision/bot), with a complete DDoS botnet client and remote control capability: built-in C2 103[.]47[.]145[.]224:443 with TLS/DoH resolution fallback, anonymous challenge authentication, remote shell/file upload/download/reinstall commands, 16 attack modules named after APT groups, multi-layer boot persistence, and anti-analysis logic. Actual execution in the isolated environment observed it copying itself to /var/tmp/.vc/prog and chmod 0755, attempting to create /run/.vc, /usr/local/bin/.vc, /root/.cache/.vc, traversing /proc/*/cmdline to identify debuggers, then sleeping for 190 seconds—behavior consistent with the static conclusions.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Vision** · aliases Vision bot, Vision/bot, vc2 bot, anonymousSudan-protocol Go bot · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | botnet · backdoor |
| Difficulty | medium |
| First seen | 2026-12-07 13:20:42 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d6beec45cd222c71c11cdcd9b6ebfe841f9b40b5a1d985cbcbf5e2b713102195/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Resolve and connect to C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Self-copy to hidden directories</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Install multi-layer persistence</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Sleep after anti-debug checks</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Remote command execution</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `d6beec45cd222c71c11cdcd9b6ebfe841f9b40b5a1d985cbcbf5e2b713102195` |
| MD5 | _Not recorded_ |
| Size | 6,029,496 bytes (5.8 MB) |
| Type | ELF · `elf` |
| TLSH | `T116560797B8D24942C4E43677BCBE81C432631EBA9B8656666D05FE3C3EBE1D90E35304` |

## Behavioral Analysis

**9** behaviors in total, each backed by evidence; **7** are statically available and **2** were obtained through dynamic analysis.

### 1. Resolve and connect to C2

`T1095` · Confidence **high** · Static

In main.dialga it resolves the configured domain/IP and port, falling back to the hardcoded 103[.]47[.]145[.]224:443 on failure, after which main.gamaredon establishes a TLS connection and enters the command loop.

> **Evidence**: main.dialga @0x276748 references the string 103.47.145[.]224:443 (file offset 0x367760); main.gamaredon @0x276fb8 prints 'Attempting TLS connection'; main.rayquaza @0x2761d4 provides the DoH resolution fallback.
> 
> **Source**: `ev-000019` · `ev-000021` · `ev-000016`

### 2. Self-copy to hidden directories

`T1036.005` · Confidence **high** · Dynamic

After startup it copies the current executable to /var/tmp/.vc/prog (and attempts /usr/local/bin/.vc, /run/.vc, /root/.cache/.vc), sets 0755 permissions, and re-executes itself.

> **Evidence**: Syscall trace: openat('/var/tmp/.vc/prog', O_WRONLY|O_CREAT|O_TRUNC, 0755), fchmodat 0755, execve('/var/tmp/.vc/prog'); mkdir '/run/.vc', '/usr/local/bin/.vc', '/root/.cache/.vc' return EACCES.
> 
> **Source**: `ev-000020` · `ev-000018` · `ev-000019` · `ev-000015`

### 3. Install multi-layer persistence

`T1543.002` · Confidence **high** · Static

main.installPersistence sequentially attempts to write /etc/cron.d/vc2, append an @reboot entry to crontab, modify /etc/init.d/S99vc2, write a startup line into /etc/rc.local, and install a systemd unit masquerading as iptables.service.

> **Evidence**: main.installPersistence @0x27fc4c directly references /etc/cron.d/vc2, /etc/init.d/S99vc2, /etc/rc.local, /usr/local/bin/.vc; main.fVxMqKp @0x27e644 references 'systemctl enable failed'.
> 
> **Source**: `ev-000015` · `ev-000019` · `ev-000021`

### 4. Sleep after anti-debug checks

`T1497.001` · Confidence **high** · Dynamic

main.winnti traverses /proc/*/cmdline matching debugger and sandbox tool names; on a hit it prints a warning and pauses for 190 seconds before continuing, evading automated analysis.

> **Evidence**: Runtime output '[DEBUG] winnti: Parent process (PID 88) is debugger 'strace'' and '[DEBUG] main: Sandbox/analysis environment confirmed ... pausing 3m10s'; the trace shows traversal of /proc/1..88/cmdline.
> 
> **Source**: `ev-000018` · `ev-000020` · `ev-000017`

### 5. Remote command execution

`T1059.004` · Confidence **high** · Static

The command loop handled by main.blackEnergy processes directives such as !shell, !chmod, !mv, !rm, !detach, executing arbitrary shell commands on the controlled host through os/exec and returning the results.

> **Evidence**: main.blackEnergy @0x277590 references 'usage: !shell <command>', 'usage: !chmod <octal-mode> <path>', '!mv', '!rm', '!detach'; string 'anonymousSudan: Executing command via blackEnergy...'.
> 
> **Source**: `ev-000019` · `ev-000021`

### 6. Upload/download and remote reinstall

`T1105` · Confidence **medium** · Static

Supports !download, !upload, !stream, !reinstall directives, able to drop files to the controlled host, return files, stream data, and reinstall itself from a specified URL.

> **Evidence**: main.blackEnergy @0x277590 references 'usage: !download <path>', '!upload', '!stream', 'usage: !reinstall <url>'; main.rawHTTPGet @0x2813e0 and the string 'reinstall initiated: used fallback url' support the download logic.
> 
> **Source**: `ev-000019` · `ev-000021`

### 7. Multi-vector DDoS attacks

`T1498.001` · Confidence **high** · Static

Built in are 16 attack modules named after APT groups (blackEnergy, charmingKitten, oceanLotus, machete, sidewinder, deoxys, stuxnet, winnti, etc.) and the !rapidreset directive, capable of multi-protocol volumetric and application-layer attacks; revilUplink first performs CPU/disk benchmarks and link speed tests before reporting.

> **Evidence**: main.blackEnergy @0x277590 references '!rapidreset'; attack function entries hafnium@0x274170, charmingKitten@0x274308, sidewinder@0x27a620, oceanLotus@0x27a9e4, machete@0x27ac50, stuxnet@0x27de40; speed-test string 'revilUplinkCached: Using cached speed: %.2f Mbps'.
> 
> **Source**: `ev-000021` · `ev-000019`

### 8. Clear competitors and block ports

`T1489` · Confidence **medium** · Static

main.killRivals terminates other botnet/mining processes, and main.blockPorts writes iptables rules and installs iptables.service, blocking specific ports to monopolize the compromised host.

> **Evidence**: main.killRivals @0x279a88, main.blockPorts @0x27a278 reference the strings 'iptables' and 'iptables.service'; the persistence function also installs this systemd unit.
> 
> **Source**: `ev-000021` · `ev-000019` · `ev-000015`

### 9. Clean traces and self-destruct

`T1070.004` · Confidence **medium** · Static

On receiving a removal directive it deletes each persistence item and dropped file and exits; main.cleanDir performs recursive directory cleanup.

> **Evidence**: main.rZbQfGv @0x27f0c4 references the string 'removing all persistence and self-destructing'; main.cleanDir @0x27f91c is called by installPersistence for directory cleanup.
> 
> **Source**: `ev-000019` · `ev-000015`


## IOC (defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above were obtained from static analysis; under the isolated analysis network no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `103[.]47[.]145[.]224:443` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `/var/tmp/.vc/prog` (high confidence)
- `/usr/local/bin/.vc` (high confidence)
- `/run/.vc` (high confidence)
- `/root/.cache/.vc` (high confidence)
- `/etc/.vc` (high confidence)
- `/tmp/.vc.lock` (high confidence)
- `/etc/cron.d/vc2` (high confidence)
- `/etc/init.d/S99vc2` (high confidence)
- `/etc/rc.local` (high confidence)

**Services**

- `iptables.service (masqueraded systemd unit)` (high confidence)

**Scheduled tasks**

- `/etc/cron.d/vc2` (high confidence)
- `@reboot sh /etc/cron.d/vc2` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `103[.]47[.]145[.]224` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `protocol_version` | `v2.2` | Yes | Static |
| `transport` | `TLS + custom challenge/response handshake (anonymousSudan)` | Yes | Static |
| `encryption_algo` | `TLS; ChaCha20-Poly1305 / AES-GCM (Go crypto constants)` | No | Static |
| `persistence_methods` | `cron, rc.local, SysV init, systemd unit + self-copy` | Yes | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `103[.]47[.]145[.]224:443` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `/var/tmp/.vc/prog`, `/usr/local/bin/.vc`, `/run/.vc` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence check**: inspect the service `iptables.service (masqueraded systemd unit)` and the scheduled tasks `/etc/cron.d/vc2`, `@reboot sh /etc/cron.d/vc2`, and compare against the host's service/scheduled-task baseline.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not judge it as ransomware or a credential-stealing trojan: no file encryption, wallet/browser credential reading, or similar code paths were found; its main capability is DDoS and remote control.
- Do not attribute the family to those APT groups merely because names such as winnti, gamaredon, oceanLotus, and stuxnet appear internally: they are only naming labels for attack modules.
- Do not mark 103[.]47[.]145[.]224:443 as an established dynamic C2 session: the address comes from a static hardcoded fallback, and the isolated run did not obtain a connection or authentication session.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The C2 address comes only from a static hardcoded fallback; the runtime environment was network-isolated and the sample slept 190 seconds after detecting the debugger, so no socket/connect or authentication session was observed; C2 is marked static and left pending dynamic verification.
2. Among the persistence paths, /run/.vc, /usr/local/bin/.vc, and /root/.cache/.vc failed to be created in the runtime environment due to insufficient permissions, and only /var/tmp/.vc landed successfully; persistence writes under real root privileges were not directly observed.
3. The family name lacks cross-validation from external engines or public reports; Vision is based on the Go build module path, is provisional, and is marked uncertain.
4. The binary is a stripped Go static file; function semantics are inferred from pclntab names and string cross-references, and the specific protocols (TCP/UDP/HTTP) of individual attack modules were not dynamically verified one by one.

## Evidence Index

<details>
<summary>Expand 18 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000004` | String extraction | Extracted 14110 ASCII / 56 UTF-16LE strings and flag hits |
| `ev-000005` | Cryptographic constant identification | AES S-box constants @0x59c160 |
| `ev-000006` | Cryptographic constant identification | AES inverse S-box @0x59c260 |
| `ev-000007` | Cryptographic constant identification | SHA-256 initial constants @0x274edc |
| `ev-000008` | Cryptographic constant identification | SHA-256 round constants @0x59c560 |
| `ev-000009` | Cryptographic constant identification | SHA-1 initial constants @0x194c94 |
| `ev-000010` | Cryptographic constant identification | MD5 initial constants @0x158a6c |
| `ev-000011` | Cryptographic constant identification | MD5 T table @0x3e2420 |
| `ev-000012` | Cryptographic constant identification | CRC32 reflected polynomial @0x1fd928 |
| `ev-000013` | Cryptographic constant identification | Standard base64 alphabet @0x3790c6 |
| `ev-000014` | Cryptographic constant identification | URL-safe base64 alphabet @0x379106 |
| `ev-000015` | decompile.ghidra | Decompiled main.installPersistence @0x27fc4c, showing multiple .vc paths and the /var/tmp copy logic |
| `ev-000016` | decompile.ghidra | Decompiled main.initRuntimeConfig @0x2716e4, showing extensive environment variable/config field initialization |
| `ev-000017` | decompile.ghidra | Decompiled main.winnti @0x27caf8, showing /proc enumeration and the anti-analysis branch |
| `ev-000018` | emu.qemu | Isolated run output: Bot starting up, Protocol version v2.2, pausing 3m10s after the debugger is identified |
| `ev-000019` | evidence.record | Self-written script parsed pclntab and LDR literal pools to attribute C2/persistence/command strings to specific main.* functions |
| `ev-000020` | evidence.record | Self-written script parsed the runtime syscall trace, recording self-copy, directory creation, /proc enumeration, and the 190-second sleep |
| `ev-000021` | evidence.record | Self-written script read the Go buildinfo and attack module function table, confirming Vision/bot and the 16 attack function entries |

</details>

---

_This report's sample is not public; IOCs are defanged and are for security research only._
