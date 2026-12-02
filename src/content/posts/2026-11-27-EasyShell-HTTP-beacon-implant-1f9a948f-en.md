---
title: "Malware Sample Analysis: EasyShell HTTP Beacon Implant (ELF · elf · 1f9a948f)"
published: 2026-11-27
draft: false
description: "Malicious (medium confidence): EasyShell HTTP beacon implant · backdoor/rat/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["EasyShell","backdoor","rat","implant","ELF"]
family: "EasyShell"
behaviors: ["backdoor","rat","implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-EasyShell-HTTP-beacon-implant-1f9a948f"
---

> [!WARNING]
> **Verdict: malicious** · Family **EasyShell HTTP beacon implant** (uncertain) · Confidence **medium**
> 
> Aliases: ES beacon, easyshell-http-beacon-implant
> 
> Static evidence matches runtime observations: the sample is a statically linked, symbol-stripped 32-bit ARM Linux ELF embedding a complete HTTP remote-control beacon implementation (crates/easyshell-http-beacon-implant/src/http_runtime.rs and modules such as download_xfer/upload_worker/execute_gate/plugin_exec/socks_tunnel/delete_self under impl-core), with a plaintext C2 address hxxps://192[.]3[.]31[.]148:8443 and beacon path /api/v2/sync; at runtime its thread name was disguised as [kworker/2:0], it read /etc/passwd, and it issued a TCP connect to 192[.]3[.]31[.]148:8443 (blocked by network isolation with ENETUNREACH). With interactive shell, file transfer, SOCKS5 tunnelling and self-deletion capabilities, it is judged a malicious remote-control implant.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **EasyShell HTTP beacon implant** · Aliases ES beacon, easyshell-http-beacon-implant · _Uncertain_ |
| Confidence | **Medium** |
| Behavior class | backdoor · rat · implant |
| Difficulty | medium |
| First seen | 2026-11-25 11:35:15 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1f9a948f9b45c78885b8a3c8b968ced66c10d8852c48dd115094d5a4ffae8d16/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Beacon to built-in HTTPS C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as kernel thread</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.004</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">JSON beacon polling check-in</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Open interactive shell</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Upload, download, self-delete</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `1f9a948f9b45c78885b8a3c8b968ced66c10d8852c48dd115094d5a4ffae8d16` |
| MD5 | _Not recorded_ |
| Size | 3,351,856 bytes (3.2 MB) |
| Type | ELF · `elf` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **6** are statically available and **4** were obtained through dynamic analysis.

### 1. Beacon to the built-in HTTPS C2

`T1071.001` · Confidence **high** · Dynamic

After startup it resolves the embedded URL hxxps://192[.]3[.]31[.]148:8443 and connects directly to 8443/TCP; this run was blocked by the isolated network, returning ENETUNREACH, and no session formed.

> **Evidence**: the C2 literal is at file offset 0x25A5F1; syscall trace connect(fd, {AF_INET, htons(8443), 192.3.31[.]148}) = -1 ENETUNREACH
> 
> **Source**: `ref:bf8282145d` · `ref:97c9c86beb`

### 2. Masquerade as a kernel worker thread

`T1036.004` · Confidence **high** · Dynamic

The process calls prctl(PR_SET_NAME, "[kworker/2:0]") to rename its thread to a kernel workqueue style; the binary also preloads candidate names from [kworker/0:0] to [kworker/u9:0], plus [migration/0], [rcu_sched], [watchdog/0], to evade process inspection.

> **Evidence**: syscall trace prctl(PR_SET_NAME, "[kworker/2:0]") = 0; the name table is at file offset 0x2834E8
> 
> **Source**: `ref:97c9c86beb` · `ref:8c48886788`

### 3. JSON beacon polling check-in

`T1071.001` · Confidence **high** · Static

It sends a JSON envelope via /api/v2/sync (requestHeaders/responseHeaders plus actionKey, payloadKey, clientIdKey, timestampKey, codeKey, messageKey, dataKey, itemsKey), interprets results by codeOk/messageOk, and includes first-packet timeout, uplink worker stop, and fast/slow polling switching with a 200ms base plus jitter.

> **Evidence**: JSON template and bodyKey/jsonWrap fields at 0x24CB40; beacon first POST timeout / beacon uplink worker stopped at 0x258A30; fast polling and jitter notes at 0x24FA57; /api/v2/sync at 0x259C20
> 
> **Source**: `ref:cd0249f58b` · `ref:aeb304cbaa`

### 4. Open an interactive shell

`T1059.004` · Confidence **high** · Static

It embeds interactive shell and PTY management: invokes /bin/bash and /bin/sh, reads ~/.bashrc, exports LANG/LC_CTYPE, sets bracketed-paste and ignores grep/egrep/fgrep aliases; it supports interactive-N session ID reuse and window resizing, and also contains a Windows ConPTY branch hint.

> **Evidence**: /bin/bash, /bin/sh, interactive-1..4, interactive session not found from 0x2827DD; pty reader/writer, dup stdin/stdout at 0x24F132-0x24F1A5; environment variable ES_SHELL_BATCH_MS at 0x2832A0
> 
> **Source**: `ref:cd0249f58b` · `ref:8c48886788`

### 5. Upload, download and self-delete

`T1105` · Confidence **high** · Static

It includes a download transferer (resume offset, seek, registration and failure messages), an upload worker with chunk reassembly, and a scheduled self-delete flow (self-delete schedule, success (self)), and supports the remote delete-self action.

> **Evidence**: 0x24F4E9 download_xfer.rs, 0x24F596 upload_worker.rs, 0x24F955 self-delete schedule, 0x24F0C5 delete_self.rs, 0x28254A delete-self-1
> 
> **Source**: `ref:8c48886788` · `ref:cd0249f58b`

### 6. Set up a SOCKS5 tunnel

`T1090` · Confidence **high** · Static

It implements SOCKS5 forward/reverse tunnels with multiplexing: CONNECT, BIND, UDP ASSOCIATE, 0.0.0[.]0 listening, hop-relay frame parsing and a concurrent-session cap, naming sessions with the es-socks- prefix.

> **Evidence**: 0x24F2D9 socks_tunnel/mod.rs, 0x24F302 backward_listen.rs; CONNECT/BIND/FORWARD and too many concurrent tunnel sessions at 0x282C16; hop-relay frame fields at 0x282E14
> 
> **Source**: `ref:8c48886788` · `ref:cd0249f58b`

### 7. Detect the virtualization environment

`T1497.001` · Confidence **high** · Dynamic

It reads /sys/class/dmi/id/product_name, sys_vendor, board_vendor, /proc/xen and SYSTEMD_VIRTUALIZATION, matching strings such as vmware/virtualbox/kvm/xen/virtualbochs/parallels/hyper-v/bhyve/proxmox to identify analysis environments; at runtime it also read /etc/passwd.

> **Evidence**: DMI paths and virtualization vendor list at 0x282430; syscall trace openat("/etc/passwd") followed by reads of 1024+507 bytes
> 
> **Source**: `ref:8c48886788` · `ref:97c9c86beb`

### 8. XOR-obfuscated strings

`T1027` · Confidence **high** · Static

Some runtime strings are stored single-byte XORed with 0x5A and carry a !ES/7/SBOX/ section marker; for example "?75,?z<;36?>" decodes to "emove failed" (remove failed) and "<56>?(z 3*z" decodes to "failed ...", hiding failure paths and prompt text.

> **Evidence**: the !ES/7/SBOX/ section near 0x25A7A0; 0x5A-XORed strings at 0x28254A and 0x28332C (?75,?z<;36?> yields emove failed)
> 
> **Source**: `ref:68d9fb9765` · `ref:bf8282145d`

### 9. Spoof a Chrome browser UA

`T1036` · Confidence **high** · Static

The HTTP beacon uses a forged Windows Chrome/131 User-Agent along with a zh-CN language preference and browser Accept headers such as text/html, application/xhtml+xml, so requests blend into normal web traffic.

> **Evidence**: Chrome/131 UA at 0x2834E8 (!ES/9/UAGT/ section); zh-CN,zh;q=0.9 and the Accept header table at 0x259BB0
> 
> **Source**: `ref:aeb304cbaa` · `ref:8c48886788`

### 10. Read passwd to enumerate users

`T1087.001` · Confidence **high** · Dynamic

At runtime it reads /etc/passwd to parse local account information and, together with /proc/meminfo, /proc/uptime, sysinfo and host architecture information, collects host fingerprints.

> **Evidence**: syscall trace openat("/etc/passwd", O_RDONLY) followed by consecutive reads of 1024 and 507 bytes; /etc/passwd at 0x2DFC4C and /proc collection items at 0x2D5EB5 inside the sample
> 
> **Source**: `ref:97c9c86beb` · `ref:3f22c0e668`


## IOC (Defanged)

### Network

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, so the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://192[.]3[.]31[.]148:8443` | 8443 | c2 | Static | ⏳ Not observed |

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `192[.]3[.]31[.]148` | Yes | Static |
| `c2_port` | `8443` | Yes | Static |
| `c2_uri` | `/api/v2/sync` | Yes | Static |
| `beacon_channel` | `es-beacon-drain (upload thread es-beacon-uplink)` | No | Static |
| `client_token` | `LY6nDGIwrDlZZrvHtRseg+IWBrJuvbT6LFHEUM7I3lo=` | No | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0[.]0 Safari/537.36` | No | Static |
| `json_envelope` | `actionKey/payloadKey/clientIdKey/timestampKey/codeKey/messageKey/dataKey/itemsKey` | No | Static |
| `encryption_algo` | `HTTPS(rustls) + built-in AES implementation + base64 wrapping` | No | Static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; note them when citing this report.

- Must not be judged ransomware or a miner: no file encryption, ransom text, pool addresses or wallet addresses were found; its core is HTTP remote-control beacon and tunnelling capability.
- Must not claim a C2 session was established or outbound access succeeded: this run had only a connect attempt returning ENETUNREACH, no request/response session, so the C2 recoverability can only be marked static.
- Must not claim worm-like scanning or weak-password brute force: no scanner or password dictionary logic appears in the binary, and the only network behavior is a single 8443/TCP connection attempt.
- Must not claim it wrote persistence (cron, systemd service, rc scripts): the related strings come only from environment variables and shell initialization, and no persistence drop was observed in this analysis.
- The family name is only a candidate based on built-in crate paths and naming traits, lacking cross-confirmation from vendor engines and public reports, and should not be asserted externally as a definite attribution.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is an ARM32 static ELF, run through user-mode instruction-level emulation in an isolated instance; the network namespace had no egress, the C2 saw only connect→ENETUNREACH, and no C2 session or command stream was obtained, so the c2 recoverability is marked static and pending_dynamic_verify=true.
2. Syscall tracing was truncated at the 20-second timeout (about 900 calls) and did not cover a full beacon cycle; the anti-VM DMI reads were not directly hit on the dynamic side and are confirmed only by static strings and paths.
3. Function boundaries and cross-references are affected by the symbol-stripped statically linked Rust binary (.text about 2.4MB); no full decompilation was done, and behavior judgments rest on embedded module paths, strings, config slots and runtime syscall observations.
4. No vendor engine naming, public sandbox report or same-source sample was obtained; the family attribution is a medium-confidence candidate name and must be recalibrated if an official name appears.
5. The specific purpose of the C2 token (32-byte base64) and channel name (authentication, encryption or session identification) was not verified at runtime.

## Evidence Index

<details>
<summary>Expand 4 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | ELF structure parsing | ELF32 ARM EXEC, no interp, no dynamic dependencies, no symbols, entry rva 0xE24D |
| `ev-000006` | String extraction | Extracted 2143 ASCII strings, including Rust crate paths and HTTP beacon wording |
| `ev-000007` | emu.qemu | Isolated user-mode emulation ran to a 15-second timeout with no output (resident beacon loop) |
| `ev-000008` | dyn.trace.strace | Syscall tracing: prctl renames to [kworker/2:0], reads /etc/passwd, connect 192.3.31[.]148:8443 returns ENETUNREACH |

</details>

---

_The sample in this report is not public, IOCs are defanged, for security research only._
