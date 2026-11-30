---
title: "Malicious Sample Analysis: SystemdMiner (ELF · elf · 595bae8d)"
published: 2026-11-20
draft: true
description: "Malicious (medium confidence): SystemdMiner · backdoor/miner/dropper · difficulty hard · pure static analysis"
tags: ["Systemd", "backdoor", "miner", "dropper", "ELF"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-SystemdMiner-595bae8d"
---

> [!WARNING]
> **Verdict: malicious** · family **SystemdMiner** (unconfirmed) · confidence **medium**
>
> Aliases: Systemd Miner, systemd-worker miner, Go-based SSH miner botnet
>
> Static structure and disassembly forensics show that this x86-64 ELF is a Linux mining/remote-control program written in Go. It provides PAM-validated SSH access, systemd service persistence, and Discord Webhook reporting, receives mining configuration delivered over SSH commands, and carries an XMRig miner plus a second encrypted payload as embedded base64 ELF. Its capabilities point to unauthorized remote control and abuse of computing resources.

## At a glance

| Item | Content |
|:--|:--|
| Family | **SystemdMiner** · aliases Systemd Miner, systemd-worker miner, Go-based SSH miner botnet · _unconfirmed_ |
| Confidence | **medium** |
| Behavior class | backdoor · miner · dropper |
| Difficulty | hard |
| First seen | 2026-11-19 18:01:38 |
| Analysis method | pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/595bae8df38a54d1ed9c253a6537d3901e96fd5c99e2324e7e74f1b456d41fca/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Installs systemd service</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Drops embedded XMRig</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496, T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as sshd</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005, T1021.004</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">PAM-validated login</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1078, T1021.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Pushes mining config</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1021.004, T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `595bae8df38a54d1ed9c253a6537d3901e96fd5c99e2324e7e74f1b456d41fca` |
| MD5 | _not recorded_ |
| Size | 19,759,104 bytes (18.8 MB) |
| Type | ELF · `elf` |

## Behavior analysis

**10** behaviors in total, each backed by evidence, and all obtainable statically.

### 1. Installs a systemd service

`T1543.002` · confidence **high** · static

Copies itself to /bin/systemd-worker and creates /lib/systemd/system/systemd-worker.service (LimitNOFILE/LimitNPROC=1006500, Environment="HOME=/", ExecStart=/bin/systemd-worker, WantedBy=multi-user.target), then runs "service systemd-worker enable || systemctl enable systemd-worker.service" to secure autostart at boot.

> **Evidence**: strings 0x75a19b/0x74e25f/0x759588; code 0x6b44f6-0x6b45a3 references these literals
>
> **Sources**: `ref:49f19f12d1` · `ref:b0360ca1a0` · `ref:a3f97786c9`

### 2. Drops the embedded XMRig

`T1496, T1027` · confidence **high** · static

Embeds an ELF payload as an extremely long base64 string; the first segment decodes to a 7,051,456-byte static-pie XMRig (containing strings such as xmrig[.]com, stratum, and pool) used to mine Monero on the target host.

> **Evidence**: base64 @0x375aa1 (9,401,944 chars) → 7,051,456-byte ELF, sha256 6f44…; strings include hxxps://xmrig[.]com, stratum+ssl://randomx[.]xmrig[.]com:443
>
> **Sources**: `ev-000011` · `ev-000004` · `ref:b01ff6e918` · `ref:bcba334080`

### 3. Masquerades as resident sshd

`T1036.005, T1021.004` · confidence **medium** · static

Builds commands around "chmod +x ./…" and "/sshd", drops a copy of itself at /sshd and runs it under the sshd name, using the system SSH service name as cover for remote access.

> **Evidence**: literals 0x7467ec (chmod +x ./) and 0x744bf0 (/sshd); code references 0x6bdafd, 0x6bdb7b, 0x6bd7c4
>
> **Sources**: `ev-000012` · `ref:58db784673` · `ref:a3f97786c9`

### 4. PAM-validated login

`T1078, T1021.004` · confidence **high** · static

Binds libpam.so.0 through cgo and calls interfaces such as pam_start/pam_authenticate/pam_acct_mgmt/pam_open_session/pam_setcred, validating remote login passwords against the target's PAM stack so the attacker can get in with system accounts.

> **Evidence**: libpam.so.0, LIBPAM_1.0, _cgo_eba3282b571c_Cfunc_pam_authenticate @0x1d0c, among 20 pam_* symbols
>
> **Sources**: `ref:a3f97786c9` · `ev-000003` · `ev-000012`

### 5. Pushes mining configuration

`T1021.004, T1105` · confidence **high** · static

Matches the ^(sharerigconfig) and ^(shareupdateinfo) commands within SSH sessions, decodes their base64 arguments, and updates XMRig/NBMiner configuration such as pool address, username, password, and algorithm.

> **Evidence**: regex literals 0x75357d/0x753c12; code references 0x6b8529/0x6b8542; config fields xmrig_poolAddr/nbminer_poolAddr
>
> **Sources**: `ev-000012` · `ref:a3f97786c9` · `ref:6473e77655`

### 6. Exfiltrates data via Discord

`T1567.002, T1071.001` · confidence **medium** · static

Carries a built-in Discord Webhook URL (webhook id 960954050583613549) and sends collected host/network information to Discord over HTTPS, used for check-in notification and data exfiltration.

> **Evidence**: URL literal 0x75a713; referenced by code at 0x6b41ce/0x6b9989/0x6bdfca/0x6be13d/0x6be44d/0x6be5bd
>
> **Sources**: `ev-000012` · `ref:a3f97786c9` · `ref:6473e77655` · `ref:58db784673`

### 7. Probes the public egress IP

`T1016` · confidence **high** · static

Embeds multiple public-IP lookup endpoints such as inet-ip[.]info/ip, api[.]ipify[.]org, ipgrab[.]io, ipinfo[.]io/ip, checkip[.]amazonaws[.]com, and ip[.]seeip[.]org, used to obtain the host's egress address.

> **Evidence**: URL strings sit around 0x34adc0 (hxxp://inet-ip[.]info/ip, hxxps://api[.]ipify[.]org/, etc.)
>
> **Sources**: `ev-000003` · `ref:a3f97786c9`

### 8. SSH password brute-force queue

`T1110.001` · confidence **medium** · static

Defines main.credential and attackqueue (*[]main.credential) and embeds weak password words such as admin/root/passwd/qwerty, used to queue login attempts against SSH targets.

> **Evidence**: type name *[]main.credential @0x2d7482, attackqueue @0x2c7ad6; weak password words in the string area 0x344a1c-0x344e30
>
> **Sources**: `ev-000012` · `ref:a3f97786c9`

### 9. Updates payload by checksum

`T1105` · confidence **medium** · static

The configuration structure contains downloadURL, checksum, pending_process, and pending_thread fields, supporting download of a miner or update file from a remote host and on-disk replacement verified by checksum.

> **Evidence**: json tags json:"downloadURL"/"checksum"/"pending_process"/"pending_thread" @0x2d2712-0x2d5ac8
>
> **Sources**: `ref:a3f97786c9` · `ev-000012`

### 10. Detects containers and virtual machines

`T1497.001` · confidence **low** · static

Reads /usr/bin/lxc-version, /proc/self/..., and cpuinfo, and embeds environment-detection strings such as openvz/docker/qemu/vmware, used to decide whether it is inside a container or an analysis environment.

> **Evidence**: /usr/bin/lxc-version @0x349c99; name strings such as cpuinfo/openvz/docker/qemu at 0x344a1c-0x34825a
>
> **Sources**: `ref:a3f97786c9` · `ev-000012`


## IOCs (de-weaponized)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; with the analysis environment network-isolated, no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bT` | 443 | exfil | static | ⏳ not observed |

### Host

**Dropped paths**

- `/bin/systemd-worker`
- `/lib/systemd/system/systemd-worker.service`
- `/tmp/.jpecggmkwmcssjj`
- `/sshd`

**Services**

- `systemd-worker`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `discord[.]com (Webhook)` | yes | static |
| `c2_uri` | `/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bT` | yes | static |
| `install_path` | `/bin/systemd-worker` | yes | static |
| `persistence_service` | `systemd-worker -> /lib/systemd/system/systemd-worker.service` | yes | static |
| `state_file` | `/tmp/.jpecggmkwmcssjj` | no | static |
| `miner_config_keys` | `xmrig_enabled/xmrig_algo/xmrig_nicehash/xmrig_poolAddr/xmrig_poolUser/xmrig_poolPass; nbminer_enabled/nbminer_algo/nbminer_poolAddr/nbminer_poolUser/nbminer_poolPass` | yes | static |
| `update_config_keys` | `downloadURL/checksum/pending_process/pending_thread` | no | static |
| `payload_encoding` | `base64 (embedded ELF payload); Discord exfil over TLS` | no | static |
| `embedded_miner_sha256` | `6f445252494a0908ab51d526e09134cebc33a199384771acd58c4a87f1ffc063` | yes | static |

## Do not misjudge

:::important
The conclusions below are **easily misjudged**; take care when citing this report.

- Do not classify it as ransomware: no file encryption, key negotiation, or ransom note was found; the AES/ChaCha20 constants and the base64 alphabet come from Go standard library TLS and payload encoding.
- Do not assert the Discord Webhook has successfully exfiltrated data: only a static URL and HTTP-calling code exist; no real request or response was observed.
- Do not treat "shusvz{}|0|1}" and "uint64unuseduptimevmwarewaitid{hash}" as flags; they are fragments produced by Go string-table concatenation.
- Do not assert the systemd service has been written or enabled: this was static analysis, and the sample was never actually run.
- Do not conclude from the embedded XMRig alone that this file itself mines: mining is performed by the dropped XMRig child process.
:::

## Analysis methods and limitations

| Item | Content |
|:--|:--|
| Analysis method | pure static analysis |
| Unpacking | yes (stage2 `6f445252494a0908ab51d526e09134cebc33a199384771acd58c4a87f1ffc063`) |

**Limitations and pending verification**

1. The file is truncated: ELF e_shoff=0x1ce6018, the end of the R-- LOAD segment, and the RW/DYNAMIC segments all exceed the end of the file; dynamic loading would fail, so no runtime behavior could be obtained.
2. This pass involved only static analysis and restricted emulation; the SSH/PAM backdoor, systemd writes, and Discord exfiltration gained no real execution evidence, so the related conclusions are marked static and need dynamic re-verification.
3. The second embedded ELF (a 5,047,107-byte fragment) has body entropy 7.936 and is truncated; its specific family and function could not be identified.
4. The "114514" literal sits adjacent to the /sshd string; whether it is a backdoor port or a password cannot be confirmed statically, so it was not reported as an IOC.
5. The family naming lacks vendor signatures, multi-engine scanning, or comparison with public samples; it is given as the closest public name by features and remains uncertain.
6. No fixed pool address or wallet was recovered: the miner configuration is delivered remotely, and the static sample holds only placeholder or example values.

## Evidence index

<details>
<summary>Expand 9 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000003` | String scan | Extracted 6,699 ASCII strings, hitting libpam.so.0, pam_* cgo symbols, systemd-worker, xmrig/nbminer config fields, Discord/IP-lookup URLs, etc. |
| `ev-000004` | String scan (embedded payload) | Extracted 17,698 strings from the embedded payload, including miner markers such as xmrig[.]com, stratum, pool/donate |
| `ev-000011` | Script: base64 decode and hash | Decoded the two embedded base64 ELF segments, reporting size, sha256, type, and truncation status |
| `ev-000012` | Script: string location and cross-references | Located addresses of key strings such as systemd/Discord/SSH commands/state file and the code addresses that reference them |
| `ref:b0360ca1a0` | Disassembly | Code near the systemd service install path: builds the unit template, ExecStart, and the enable command |
| `ref:58db784673` | Disassembly | Builds commands such as chmod +x .//sshd and code related to the Discord request |
| `ref:6473e77655` | Disassembly | Discord Webhook references and HTTP request object construction |
| `ref:0379160dbc` | Hashing | Sample sha256 and size |
| `ref:e16de97cad` | ELF structure parsing | x86-64 EXEC, entry 0x403470, section headers/load segments out of bounds, file truncated |

</details>

---

_The sample in this report is not public; the IOCs are de-weaponized and intended for security research only._
