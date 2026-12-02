---
title: "Malware Sample Analysis: systemd-worker miner backdoor (ELF · elf · 111ba3f3)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: medium): systemd-worker miner backdoor · miner/backdoor/downloader · difficulty medium · static analysis only"
tags: ["systemd-worker","miner","backdoor","downloader","ELF"]
family: "systemd-worker"
behaviors: ["miner","backdoor","downloader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Static analysis only"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-systemd-worker-miner-backdoor-111ba3f3"
---

> [!WARNING]
> **Verdict: malicious** · Family **systemd-worker miner backdoor** (unconfirmed) · Confidence **medium**
> 
> Aliases: shareupdateinfo bot, Go XMRig/NBMiner SSH backdoor
> 
> The sample is a Go-written x86-64 Linux ELF that internally contains systemd persistent service installation logic (/lib/systemd/system/systemd-worker.service, ExecStart=/bin/systemd-worker), xmrig/nbminer mining pool and algorithm configuration fields, a downloadURL remote payload download field, an embedded base64-encoded ELF payload, a hardcoded Discord webhook and multiple public-IP lookup services; it also authenticates system accounts through libpam for its built-in SSH/SFTP service. These capabilities point directly to resource hijacking (mining) and remote control (backdoor/downloader), so it is judged malicious. Because the sample file is truncated and there was no dynamic channel this time, the conclusion rests on static structure and string evidence.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **systemd-worker miner backdoor** · Aliases shareupdateinfo bot, Go XMRig/NBMiner SSH backdoor · _unconfirmed_ |
| Confidence | **medium** |
| Behavior class | miner · backdoor · downloader |
| Difficulty | medium |
| First seen | 2026-11-27 10:41:41 |
| Analysis method | Static analysis only |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/111ba3f3d02d476fb5b64fe1c0cb67fdfeb1d6981d28f87a804edd915c32b02b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Installs a systemd service</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Drops an embedded miner payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Configures pools and algorithms</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Reports back to Discord</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1567</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Authenticates SSH logins via PAM</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1078</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `111ba3f3d02d476fb5b64fe1c0cb67fdfeb1d6981d28f87a804edd915c32b02b` |
| MD5 | _Not recorded_ |
| Size | 7,798,784 bytes (7.4 MB) |
| Type | ELF · `elf` |

## Behavior Analysis

There are **10** behaviors in total, each backed by evidence, and all are statically available.

### 1. Installs a systemd service

`T1543.002` · Confidence **high** · Static

Writes a unit to /lib/systemd/system/systemd-worker.service ([Unit]/[Service]/[Install] template, LimitNOFILE=1006500, LimitNPROC=1006500, Environment="HOME=/", WantedBy=multi-user.target), with ExecStart pointing to /bin/systemd-worker, and sets it to start on boot via "service systemd-worker enable || systemctl enable systemd-worker.service".

> **Evidence**: off 0x35a19b unit template; off 0x3521a6 [Install] WantedBy=multi-user.target; off 0x34e25f ExecStart=/bin/systemd-worker; off 0x35959f enable command; off 0x35411e unit path
> 
> **Source**: `ev-000007` · `ev-000001`

### 2. Drops an embedded miner payload

`T1027.009` · Confidence **medium** · Static

Carries an x86-64 ELF payload embedded as base64 in the data area (starting at off 0x375aa1, decoding to 3,128,327 bytes, sha256 dbb6c46b256a04e97ab28ad7d9e66759541ec7a4e8de328c7362798879916994), which structurally coexists with the mining configuration keys in the same binary and is used to drop the mining program.

> **Evidence**: base64 from off 0x375aa1 (after decoding 7f 45 4c 46, e_machine=62); decoded file sha256 dbb6c46b...; because the sample is truncated at 0x770000, the payload is likewise incomplete
> 
> **Source**: `ev-000007`

### 3. Configures mining pools and algorithms

`T1496` · Confidence **high** · Static

The program defines two configuration structures, xmrig and nbminer: enabled, nicehash, algo, poolAddr, poolUser, poolPass (JSON tags xmrig_* and nbminer_* respectively), used to start/manage CPU/GPU mining processes according to remote configuration and to specify the pool, account and algorithm.

> **Evidence**: type-name area off 0x2d3ebb json:"xmrig_algo", 0x2d582e json:"xmrig_poolAddr", 0x2d5854 json:"xmrig_poolPass", 0x2d60a2 json:"nbminer_poolAddr", 0x2d60f6 json:"nbminer_poolUser" etc.; current_preset_xmrig_* / current_preset_nbminer_* fields off 0x2d2d8c-0x2d4c3e
> 
> **Source**: `ev-000007`

### 4. Reports back to Discord

`T1567` · Confidence **high** · Static

A hardcoded Discord webhook serves as the exfiltration/reporting channel, and it references public-IP lookup services such as ipgrab[.]io, ident[.]me, ipinfo[.]io/ip, ip[.]seeip[.]org, inet-ip[.]info/ip, api[.]ipify[.]org, checkip[.]amazonaws[.]com to obtain the victim host's external address and report it along with telemetry content.

> **Evidence**: off 0x35a713 hardcoded Discord webhook; off 0x348a4a-0x34ed7b shows in order ipgrab[.]io/ident[.]me/ipinfo[.]io/ip/ip[.]seeip[.]org/inet-ip[.]info/ip/api[.]ipify[.]org/checkip[.]amazonaws[.]com
> 
> **Source**: `ev-000007`

### 5. Authenticates SSH logins with PAM

`T1078` · Confidence **high** · Static

Binds libpam through cgo (pam_start, pam_authenticate, pam_acct_mgmt, pam_open_session, pam_chauthtok, pam_setcred and other symbols), delegating login verification of the built-in SSH service to system PAM, so that system account passwords can be used to log in remotely.

> **Evidence**: off 0x15e6-0x1ce3 a set of _cgo_*_Cfunc_pam_* symbols (pam_authenticate @0x1ce3); off 0x16a6 _cgoexp_eba3282b571c_cbPAMConv; off 0x1b1c cb_pam_conv
> 
> **Source**: `ev-000001` · `ev-000007`

### 6. Built-in SSH and SFTP

`T1021.004` · Confidence **high** · Static

Imports golang[.]org/x/crypto/ssh and github[.]com/pkg/sftp to implement an SSH server/client and file transfer, and references /etc/ssh/ssh_host_rsa_key, ssh_host_ecdsa_key, ssh_host_ed25519_key as host key paths, constituting remote shell and file delivery capability.

> **Evidence**: type names off 0x2d187e golang[.]org/x/crypto/ssh, 0x2ceb26 github[.]com/pkg/sftp; off 0x34c21e /etc/ssh/ssh_host_rsa_key, 0x34d0fa ssh_host_ecdsa_key, 0x34e22e ssh_host_ed25519_key
> 
> **Source**: `ev-000001` · `ev-000007`

### 7. Collects host resource information

`T1082` · Confidence **high** · Static

Uses the cpu/net/process modules of github[.]com/shirou/gopsutil to collect CPU times (user/system/idle/iowait/steal/guest etc.), network and process lists (json tags cpu/rss/vms/pid etc.), providing data for host profiling and mining scheduling.

> **Evidence**: off 0x2d43fb gopsutil/cpu, 0x2d441b gopsutil/net, 0x2d510f gopsutil/process; off 0x2ca936 json:"cpu", 0x2caad6 json:"pid", 0x2caae6 json:"rss", 0x2cabc6 json:"vms"
> 
> **Source**: `ev-000001` · `ev-000007`

### 8. Parses update commands

`T1071` · Confidence **medium** · Static

Uses the regex ^(shareupdateinfo)(\s)([A-Za-z0-9+=\/]+)$ to parse control messages of the form "shareupdateinfo <base64>", as the entry format for receiving update/task parameters.

> **Evidence**: off 0x353c14 regex string; off 0x34868a shareupdateinfo literal
> 
> **Source**: `ev-000007`

### 9. Downloads payloads by URL

`T1105` · Confidence **medium** · Static

The configuration structure includes DownloadURL (json:"downloadURL") plus PendingProcess/PendingThread tracking fields, indicating that the program downloads follow-up payloads from a remote URL and manages their process/thread state.

> **Evidence**: off 0x2d4749 json:"downloadURL"; off 0x2d561a json:"pending_thread", 0x2d5ac2 json:"pending_process"; off 0x2d271b json:"checksum", 0x2d00f8 json:"update"
> 
> **Source**: `ev-000007`

### 10. Masquerades as a system component

`T1036.005` · Confidence **high** · Static

Uses systemd-worker as the service name and executable name, leaves Description empty in the unit, sets Environment="HOME=/" and extremely high file/process handle limits, and copies itself to /bin (referencing /proc/self/exe), imitating a system daemon to reduce the chance of discovery.

> **Evidence**: off 0x35411e /lib/systemd/system/systemd-worker.service; off 0x349473 /bin/systemd-worker; off 0x35a19b unit template (Description empty, HOME=/, LimitNOFILE/NPROC=1006500); off 0x34762a /proc/self/exe
> 
> **Source**: `ev-000007`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above were obtained by static analysis; no successful connection or session was observed under the isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bTr` | 443 | exfil | Static | ⏳ Not observed |

### Host

**Drop paths**

- `/bin/systemd-worker`
- `/lib/systemd/system/systemd-worker.service`
- `/etc/ssh/ssh_host_rsa_key`
- `/etc/ssh/ssh_host_ecdsa_key`
- `/etc/ssh/ssh_host_ed25519_key`
- `/proc/self/exe`

**Service**

- `systemd-worker`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_webhook` | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bTr` | Yes | Static |
| `service_name` | `systemd-worker` | Yes | Static |
| `install_path` | `/bin/systemd-worker` | Yes | Static |
| `service_unit_path` | `/lib/systemd/system/systemd-worker.service` | Yes | Static |
| `service_enable_command` | `service systemd-worker enable \|\| systemctl enable systemd-worker.service` | Yes | Static |
| `config_download_url` | `delivered at runtime through the downloadURL field (specific URL not statically recovered)` | Yes | Static |
| `xmrig_pool_addr` | `delivered at runtime (xmrig_poolAddr)` | No | Static |
| `nbminer_pool_addr` | `delivered at runtime (nbminer_poolAddr)` | No | Static |
| `miner_algo` | `xmrig_algo / nbminer_algo preset values (delivered at runtime)` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not classify it as ransomware or a wiper: no file encryption, shadow copy deletion or disk destruction related strings or logic were found.
- Do not assert credential theft/keylogging: the PAM binding is used for login authentication of the built-in SSH, and no evidence of reading /etc/shadow, sending back SSH private keys or keylogging was found.
- Do not assert that it actually connected to Discord or a mining pool: this is a purely static analysis, the sample file is truncated, and no runtime network session was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static analysis only |
| Unpacking | No |

**Limitations and pending verification**

1. The sample file is truncated: the section header table, dynamic segment and Go symbol table (.gopclntab) lie beyond the end of the file, so a complete decompiled view and import table cannot be recovered; function-level conclusions rely mainly on strings and library symbols.
2. This is a static-only pass with no runtime behavior obtained; C2 outreach, mining process launch and the like were not dynamically verified.
3. The specific mining pool addresses, wallets/accounts and downloadURL were not statically recovered: these values are delivered by remote configuration, and only field definitions exist in the sample.
4. The family name lacks vendor-engine/YARA cross-confirmation; it is given as a descriptive candidate and marked uncertain.
5. The truncation of the sample makes the embedded ELF payload incomplete, so its specific miner version and parameters cannot be confirmed.

## Evidence Index

<details>
<summary>Expand 7 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | ASCII string extraction; hits dependency names such as libpam/libpthread/ld-linux and two fake flag fragments |
| `ev-000002` | String extraction | Second fake flag hit (Go runtime field name concatenation) |
| `ev-000003` | String extraction | String statistics: ascii 6698, utf16le 0 |
| `ev-000004` | Cryptographic constant identification | CRC32 constants (Go standard library) |
| `ev-000005` | Cryptographic constant identification | Standard base64 alphabet |
| `ev-000006` | Cryptographic constant identification | URL-safe base64 alphabet |
| `ev-000007` | evidence.record | Static byte extraction: Discord webhook, systemd unit template/paths, xmrig+nbminer configuration keys, downloadURL, shareupdateinfo regex, embedded base64 ELF decoding and hash, file truncation fact |

</details>

---

_The sample in this report is not public, IOCs have been defanged, and this is for security research only._
