---
title: "Malware Sample Analysis: Vision (ELF · elf · 7dbdc44e)"
listTitle: "Vision · 7dbdc44e"
published: 2026-12-07
draft: false
description: "Malicious (high confidence): Vision · botnet/backdoor/downloader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Vision", "botnet", "backdoor", "downloader", "ELF"]
family: "Vision"
behaviors: ["botnet", "backdoor", "downloader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-Vision-7dbdc44e"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Vision** · Confidence **high**
> 
> Aliases: VC2, Vision bot, Vision v2.2
> 
> The sample is a statically compiled 32-bit ARM Linux Go program with a build path self-identifying as Vision/bot and a protocol self-reporting v2.2. Runtime observations show it detects debug/tracing parent processes and sleeps for a long time, writes multi-layer persistence, resolves a domain-based C2 and connects via TLS to 103.47.145[.]224:443, and also has remote command handling, file download/upload, and TCP/UDP flood commands. These capabilities are consistent with a botnet (DDoS bot) role, and the malicious intent is clear.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Vision** · aliases VC2, Vision bot, Vision v2.2 |
| Confidence | **High** |
| Behavior class | botnet · backdoor · downloader |
| Difficulty | hard |
| First seen | 2026-12-07 13:22:21 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/7dbdc44e011058a1becbbc3c73d9d1f7c2080e84efc802ff13021be212f79257/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Detect debugger and sleep</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Install multi-layer persistence</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Resolve domain-based C2</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">TLS long connection to C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1573.002</text>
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
| SHA-256 | `7dbdc44e011058a1becbbc3c73d9d1f7c2080e84efc802ff13021be212f79257` |
| MD5 | _Not recorded_ |
| Size | 6,029,496 bytes (5.8 MB) |
| Type | ELF · `elf` |
| TLSH | `T13056F797B9D24942C4E43637BCBE81C432631EBA9B8A56675D05FA3C3EBE1D90E34314` |

## Behavioral Analysis

**9** behaviors in total, each backed by evidence; **3** are statically available and **6** were obtained through dynamic analysis.

### 1. Detect debugger and sleep

`T1622` · Confidence **high** · Dynamic

After startup it checks its parent process command line; when it identifies debugging/tracing tools or sandbox signs it prints a warning and sleeps for about 2 minutes (VC2_NOSLEEP can bypass this), to evade automated analysis.

> **Evidence**: Dynamic output: winnti: Parent process ... is debugger 'strace'; then 'Sandbox/analysis environment confirmed ... pausing 2m11s', after which it printed 'No sandbox detected (or VC2_NOSLEEP set), continuing'.
> 
> **Source**: `ev-000019` · `ev-000018`

### 2. Install multi-layer persistence

`T1543.002` · Confidence **high** · Dynamic

Creates hidden directories and copies itself to locations such as /usr/local/bin/.vc, writes /etc/cron.d/vc2, /etc/init.d/S99vc2, and a systemd unit, forming three layers of autostart: cron, init, and systemd.

> **Evidence**: Dynamic output 'main: Installing persistence (multi-layer)...' and 'main: persistence installed'; static strings include /etc/cron.d/vc2, /etc/init.d/S99vc2, a systemd unit template, and /usr/local/bin/.vc.
> 
> **Source**: `ev-000019` · `ev-000020`

### 3. Resolve domain-based C2

`T1071.004` · Confidence **high** · Dynamic

The dialga component decodes the built-in config to get lolololololpopop[.]com:443; after system resolution fails it switches to DoH queries via cloudflare-dns[.]com and dns[.]google, and when all fail it falls back to the hardcoded IP 103.47.145[.]224:443.

> **Evidence**: Dynamic output "dialga: Decoded config: 'lolololololpopop[.]com:443'", the DoH request URLs, and 'dialga: All resolution methods failed, using fallback: 103.47.145[.]224:443'.
> 
> **Source**: `ev-000019` · `ev-000017`

### 4. TLS long connection to C2

`T1573.002` · Confidence **high** · Dynamic

The gamaredon component establishes a TLS connection to 103.47.145[.]224:443 and enters a reconnect loop, retrying with increasing delays of 6s/8s/11s after failures, and switching to the command handling loop once connected.

> **Evidence**: Dynamic output 'gamaredon: Attempting TLS connection to 103.47.145[.]224:443', 'TCP dial failed: ... network is unreachable', and 'retrying in ...'; static constants include AES/ChaCha20 and TLS suite implementations.
> 
> **Source**: `ev-000019` · `ev-000005`

### 5. Remote command execution

`T1059.004` · Confidence **high** · Static

Implements text-protocol-based remote command handling: !download, !upload, !reinstall, !rm, !mv, !chmod, !persist, !detach, !stream, etc., and invokes /bin/sh through the blackEnergy component to execute arbitrary commands.

> **Evidence**: Static strings 'usage: !download <path>', 'usage: !upload <path> <base64data>', 'anonymousSudan: Executing command via blackEnergy...', '!stream/!detach/!persist'; the single-instance lock and command loop logs appear in the dynamic output.
> 
> **Source**: `ev-000020` · `ev-000019`

### 6. Launch TCP/UDP floods

`T1498` · Confidence **medium** · Static

Built-in DDoS commands such as !tcpflood, !udpflood, !rapidreset, with multiple traffic attack methods implemented in functions named hafnium, charmingKitten, blackEnergy, machete, oceanLotus, stuxnet, etc.

> **Evidence**: Static strings include '!tcpflood', '!udpflood', '!rapidreset'; pclntab contains attack method functions main.hafnium/main.charmingKitten/main.blackEnergy/main.machete/main.oceanLotus/main.stuxnet etc.
> 
> **Source**: `ev-000020`

### 7. Clean up competing malicious processes

`T1562.001` · Confidence **medium** · Static

Scans /proc and terminates competing mining/bot programs (process names matching sshd, ntpd, xmrig, sysrv, etc.), and closes related ports via blockPorts, reducing the chance of being taken over by other groups.

> **Evidence**: Static strings './sshd ./ntpd ./xmrig ./sysrv', '/proc/self/exe', 'proc/%d/exe', and functions main.killRivals, main.blockPorts/main.blockPortsOnce.
> 
> **Source**: `ev-000020`

### 8. Collect fingerprint and bandwidth

`T1082` · Confidence **high** · Dynamic

Collects CPU core count, memory, CPU performance, disk write speed, and uplink bandwidth, generates a host fingerprint containing ID/architecture/RAM/CPU/process name/Uplink, and pre-caches it before connecting.

> **Evidence**: Dynamic output 'main: Pre-cached metadata — ID:16996826 Arch:Linux-ARM32 RAM:1830MB CPU:4 Proc:prog Uplink:0.00Mbps'; static format string 'cpu_cores=%d ... uplink_mbps=%.2f ips=%s'.
> 
> **Source**: `ev-000019`

### 9. Hidden directory masquerading

`T1036.005` · Confidence **high** · Dynamic

Uses dot-prefixed hidden directories and vc2-named services/tasks (/etc/.vc, /root/.cache/.vc, S99vc2, vc2) to masquerade as system components, and ensures single-instance operation via /tmp/.vc.lock.

> **Evidence**: Static strings '/etc/.vc', '/root/.cache/.vc', '/tmp/.vc.lock', '/etc/init.d/S99vc2'; dynamic output 'revilSingleInstance: Lock acquired (PID 177)'.
> 
> **Source**: `ev-000020` · `ev-000019`


## IOC (Defanged)

### Network

> Rating basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic Observation" column indicates whether verification has been performed in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained from static analysis; under the isolated analysis network no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `103.47.145[.]224:443` | 443 | c2 | Static | ⏳ Not observed |
| dns | `lolololololpopop[.]com` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Mutexes**

- `/tmp/.vc.lock` (high confidence)

**Dropped paths**

- `/usr/local/bin/.vc` (high confidence)
- `/etc/.vc` (high confidence)
- `/run/.vc` (high confidence)
- `/root/.vc` (high confidence)
- `/home/.vc` (high confidence)
- `/root/.cache/.vc` (high confidence)
- `/tmp/.vc.cache` (high confidence)
- `/var/tmp/.vc` (high confidence)
- `/tmp/.ct` (high confidence)
- `/etc/cron.d/vc2` (high confidence)
- `/etc/init.d/S99vc2` (high confidence)
- `/etc/systemd/system/%s.service` (high confidence)

**Services**

- `systemd unit: Description=%s, ExecStart=%s, Restart=always, RestartSec=30, Environment=VC2_NOSLEEP=1` (high confidence)
- `SysV init script /etc/init.d/S99vc2` (high confidence)

**Scheduled tasks**

- `cron file /etc/cron.d/vc2 containing '@reboot root sh /etc/cron.d/vc2'` (high confidence)
- `cron entry '* * * * * root sh /etc/init.d/S99vc2'` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `lolololololpopop[.]com / 103.47.145[.]224` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `protocol_version` | `VC2 v2.2` | No | Static |
| `encryption_algo` | `TLS (Go crypto/tls, with ChaCha20-Poly1305/AES-GCM suites)` | No | Static |
| `doh_resolvers` | `hxxps://cloudflare-dns[.]com/dns-query, hxxps://dns[.]google/dns-query` | No | Static |
| `install_path` | `/usr/local/bin/.vc` | Yes | Static |
| `mutex_path` | `/tmp/.vc.lock` | No | Static |
| `persistence` | `cron /etc/cron.d/vc2 + init.d /etc/init.d/S99vc2 + systemd unit` | Yes | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `103.47.145[.]224:443`, `lolololololpopop[.]com` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writes and parent process chains of `/usr/local/bin/.vc`, `/etc/.vc`, `/run/.vc`, to determine whether they are sample drop or persistence locations.
- **Persistence investigation**: Check the service `systemd unit: Description=%s, ExecStart=%s, Restart=always, RestartSec=30, Environment=VC2_NOSLEEP=1`, `SysV init script /etc/init.d/S99vc2`; the scheduled tasks `cron file /etc/cron.d/vc2 containing '@reboot root sh /etc/cron.d/vc2'`, `cron entry '* * * * * root sh /etc/init.d/S99vc2'`, and compare against the host service/scheduled task baseline.
- **Detection clue**: Use the mutex `/tmp/.vc.lock` as a process/memory scan signature.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware or a data encryptor solely because of built-in AES/ChaCha20/SHA constants; these constants come from the Go crypto/tls and config decoding implementations.
- Do not claim that a real C2 session, network monitoring request/response, or successful callback was obtained; the runtime network was isolated and only failed TLS connection attempts were observed.
- Do not treat cloudflare-dns[.]com and dns[.]google as C2 infrastructure; they are used only as DoH resolution services.
- Do not claim that a DDoS attack was actually tested successfully; only the flood commands and attack method implementations were statically identified.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and To Be Verified**

1. The sample is an ARM32 ELF while the host environment is x86_64, so it could only be executed via user-mode emulation, and instruction-level timing differs from real hardware.
2. The runtime environment started it under system call tracing, based on which the sample determined it was in an analysis environment and slept for about 2 minutes; behavior in a real environment may differ (VC2_NOSLEEP disables this sleep).
3. The network was isolated and neither DNS nor TLS succeeded; although the C2 domain and IP were resolved/printed at runtime, there was no complete session or request/response, so C2 remains marked static and pending dynamic confirmation.
4. Go symbols were stripped and function boundaries were recovered via pclntab; some decompilation results are affected by Go runtime calling conventions, and the actual traffic characteristics of the attack methods were not verified by packet capture.
5. Did not obtain the config file decryption key or the full server-delivered command set; the command handling logic is inferred from static strings and function structure.

## Evidence Index

<details>
<summary>Expand 8 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:1888b4466d` | ELF structure parsing | ELF 32-bit ARM, EXEC, statically linked, stripped; entry 0x9AEEC, .text/.rodata/.gopclntab layout |
| `ev-000004` | String extraction | Extracted 15,106 ASCII / 80 UTF-16LE strings, including Go runtime and application strings |
| `ev-000005` | Cryptographic constant identification | AES S-box/inverse S-box, SHA-1/256, MD5, CRC32, base64 constants hit, corresponding to Go TLS and encoding implementations |
| `ev-000015` | decompile.function | main.main (0x27fed0) control flow: initialization, single instance, persistence, daemon and connection loop |
| `ev-000017` | decompile.function | main.dialga (0x27b36c) config decoding/domain resolution/fallback logic, referencing '103.47.145[.]224:443' and install path strings |
| `ev-000018` | emu.qemu | First emulation: startup printed v2.2, identified parent process tracing tool, then slept 1m57s |
| `ev-000019` | emu.qemu | Extended emulation: persistence installation, single-instance lock, host fingerprint, config decode lolololololpopop[.]com:443, DoH fallback, TLS connection to 103.47.145[.]224:443 failing with retries |
| `ev-000020` | evidence.record | Read-only script parsed buildinfo and rodata: Vision/bot, go1.24.0/arm/GOARM=5, C2/persistence/command strings and offsets |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
