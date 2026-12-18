---
title: "Malware Sample Analysis: Prometei (ELF · elf · fd82e25c)"
listTitle: "Prometei · fd82e25c"
published: 2026-12-17
draft: false
description: "Malicious (high confidence): Prometei · botnet/backdoor/miner · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Prometei", "botnet", "backdoor", "miner", "ELF"]
family: "Prometei"
behaviors: ["botnet", "backdoor", "miner"]
formats: ["ELF"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-Prometei-fd82e25c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Prometei** · Confidence **High**
> 
> Aliases: Prometei botnet, Prometei cryptomining botnet, Linux/Prometei
> 
> The sample is a packed Linux x86-64 executable; after unpacking, its data segment contains the Prometei-specific C2 path /cgi-bin/prometei.cgi, four hardcoded C2 channels, the version string v4.45V_Unix64, an RC4 communication key and the full HTTP backdoor command set. Dynamic execution in an isolated environment actually observed self-copying to $HOME/crashed.dump, creation of CommId, crontab persistence attempts, a daemon spawned via setsid, C2 connection attempts to hardcoded IPs, a loop listening on TCP/89 and collection of host/virtualization information, so the malicious intent and capability are clear (confidence: high).

## At a glance

| Item | Content |
|:--|:--|
| Family | **Prometei** · Aliases Prometei botnet, Prometei cryptomining botnet, Linux/Prometei |
| Confidence | **High** |
| Behavior classes | botnet · backdoor · miner |
| Difficulty | medium |
| First seen | 2026-12-14 21:57:46 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fd82e25ce1596053606ee95e865e91dd8de138fcaca7d2c968f4c1f427498389/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-copies as crash dump</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Spawns C2 daemon</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Installs crontab task</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Connects to C2 and DNS</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Listens on TCP/89 backdoor</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `fd82e25ce1596053606ee95e865e91dd8de138fcaca7d2c968f4c1f427498389` |
| MD5 | _Not recorded_ |
| Size | 449,300 bytes (438.8 KB) |
| Type | ELF · `elf` |
| TLSH | `T162A4237EBAE3213FF8259970770F75CAD010A0E89A6F0A7B931C6A138B3D4525D75872` |

## Behavior analysis

**12** behaviors in total, each backed by evidence; **5** are statically available and **7** were obtained through dynamic analysis.

### 1. Self-copies as crash dump

`T1036.005` · Confidence **High** · Dynamic

It copies itself as %HOME%/crashed.dump (449300 bytes, same SHA-256 as the original sample), runs chmod +x via /bin/sh, then deletes the original executable (/tmp/.../prog), running under a name disguised as a crash dump.

> **Evidence**: dynamic execution observations: created /home/analyst/crashed.dump (449300B, same SHA-256) and /home/analyst/CommId (16B); PID441 executed sh -c "chmod +x /home/analyst/crashed.dump"; PID440 unlink "/tmp/det.D9juvf/prog"; static masked string crashed.dump @0x536298
> 
> **Source**: `ev-000003` · `ev-000050`

### 2. Spawns C2 daemon

`T1059.004` · Confidence **High** · Dynamic

After generating a 16-byte CommId identity, it starts /bin/sh -c "/home/analyst/crashed.dump -Dcomsvc" via setsid, spawning a resident daemon that performs network callback and backdoor listening logic.

> **Evidence**: dynamic events: PID455 setsid; PID456/457 command line /home/analyst/crashed.dump -Dcomsvc; static strings CommId: %s @0x5030eb (xref 0x427709/0x4277f9), Dcomsvc argument immediate
> 
> **Source**: `ev-000003` · `ev-000050`

### 3. Installs crontab task

`T1053.003` · Confidence **High** · Dynamic

It invokes /bin/sh -c "crontab -l" to check existing tasks, writes the temporary task.cron, then executes /bin/sh -c "crontab task.cron" to establish persistence and deletes task.cron afterwards; in the non-root isolated environment it failed due to insufficient permissions on /var/spool/cron.

> **Evidence**: dynamic calls: PID445/453 crontab -l, PID449/450 crontab task.cron, PID440 unlink task.cron, stderr "crontabs/analyst: Permission denied"; static xrefs 0x4238d2/0x423ae6 reference crontab -l and no crontab
> 
> **Source**: `ev-000050` · `ref:87cbead7c6`

### 4. Connects to C2 and DNS

`T1071.001` · Confidence **High** · Dynamic

The daemon sends DNS queries via UDP/53 to 8.8.8[.]8 and 1.1.1[.]1 and initiates a TCP connection to 177[.]221[.]180[.]26:80, preparing to communicate with the C2 through the HTTP CGI interface /cgi-bin/p.cgi; in this isolated network all returned ENETUNREACH.

> **Evidence**: dynamic events: PID457 sendto DNS 8.8.8[.]8/1.1.1[.]1; connect 177[.]221[.]180[.]26:80 = ENETUNREACH; static C2 URL @0x536140 and protocol template @0x502aa0
> 
> **Source**: `ev-000050` · `ev-000049`

### 5. Listens on TCP/89 backdoor

`T1571` · Confidence **High** · Dynamic

The daemon repeatedly creates a TCP socket and attempts to bind 0.0.0[.]0:89 then listen(4096), retrying about once per second (32 times within this 40-second window); binding a low port as non-root returned EACCES. Matching static strings show this port carries the HTTP backdoor/command interface.

> **Evidence**: dynamic events: 32 times socket(AF_INET,SOCK_STREAM) + bind 0.0.0[.]0:89 = EACCES + listen(4096) + close; static strings tbind@0x5030e1, tcp_bind@0x5031ad, chkport@0x502e5b, HTTP response template @0x502b58
> 
> **Source**: `ev-000050` · `ev-000049`

### 6. Collects host firmware fingerprint

`T1082` · Confidence **High** · Dynamic

It executes hostnamectl, dmidecode --type baseboard, dmidecode, uptime and uname -a, and reads /etc/os-release, /etc/redhat-release, /etc/debian_version, /proc/cpuinfo and /proc/meminfo to collect hardware model, virtualization and OS version information.

> **Evidence**: dynamic execve: PID461 hostnamectl, PID465-490 dmidecode series, PID493 uptime, PID497 uname -a; static strings /etc/os-release@0x502931, dmidecode --type baseboard@0x5029e7, dmidecode@0x502a11, uptime@0x502a2a, uname -a@0x502a36
> 
> **Source**: `ev-000050` · `ev-000049`

### 7. Appends to and tampers with hosts file

`T1565.001` · Confidence **High** · Dynamic

It opens /etc/hosts in append mode (fopen("/etc/hosts","a")) to write domain resolution entries; in this non-root isolated environment it returned EACCES and nothing was actually written.

> **Evidence**: dynamic events: openat("/etc/hosts", O_WRONLY|O_CREAT|O_APPEND) = EACCES; static xref 0x422ee2 points to 0x502f82 "/etc/hosts", mode "a" is at 0x5026bc
> 
> **Source**: `ev-000050` · `ref:81f3b5ddac`

### 8. Built-in four-channel C2 list

`T1071.001` · Confidence **High** · Static

The data segment hardcodes four C2 channels: the plaintext IP 177[.]221[.]180[.]26, the dummy[.]zero test domain, a Tor .onion address and an I2P .b32.i2p address, all using the /cgi-bin/ path together with the version string v4.45V_Unix64.

> **Evidence**: static strings @0x536140 hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi; @0x536180 dummy[.]zero; @0x5361c0 .onion; @0x536200 .b32.i2p; version string v4.45V_Unix64 @0x502f38 (xref 0x420ba0); CGI template @0x502aa0 (xref 0x41ab03)
> 
> **Source**: `ev-000049` · `ev-000045`

### 9. RC4-encrypted C2 communication

`T1573.001` · Confidence **High** · Static

It uses the hardcoded 16-byte RC4 key Qwdrosd3grdsfFsz (0x5028ee) to implement a 256-byte S-box key schedule and stream encryption at 0x409c2a, and combines the standard Base64 alphabet (0x536320) and SHA-256 constants (0x502580/0x5025a0) to process C2 parameters and checks such as enckey and sha256chk.

> **Evidence**: static: 0x409c2a initializes S[i]=i and permutes with key[i&0xf] (RC4 KSA), key @0x5028ee is referenced by 0x416c6d/0x417afa; base64 alphabet @0x536320; SHA-256 init/round constants file off 0x102580/0x1025a0
> 
> **Source**: `ev-000049` · `ev-000046` · `ev-000047` · `ev-000048` · `ref:81f3b5ddac`

### 10. Implements HTTP backdoor command set

`T1105` · Confidence **Medium** · Static

It embeds HTTP/1.0 server responses and CGI command processing logic, supporting remote commands and file transfer such as exec, fput, fget, fgetnormal, fgetcrypt, fdel, fcopy, fdir, chkport, tcp_bind, tcp_stop, start_mining, stop_mining, updatev4 and getinfo.

> **Evidence**: static strings: exec@0x502be9, fput@0x502c67, fgetnormal@0x502ccf, fgetcrypt@0x502d5c, fdel@0x502dc9, getinfo@0x502df6, start_mining@0x502f5b, tcp_bind@0x5031ad; HTTP 200/403/404 response templates @0x502b58/0x502b80/0x502bb0
> 
> **Source**: `ev-000049` · `ev-000045` · `ref:2a459ae035`

### 11. Installs systemd service

`T1543.002` · Confidence **Medium** · Static

It builds a systemd unit on the stack from immediates ([Unit]/Description=UPluginPlay/After=multi-user.target, [Service]/Type=forking, [Install]/WantedBy=multi-user.target) and prepares to call systemctl daemon-reload/enable/start uplugplay.service, associated with /lib/systemd/system/uplugplay.service, /usr/sbin/uplugplay and /etc/uplugplay; this non-root run did not trigger the system installation branch.

> **Evidence**: static immediates recover strings 0x424100-0x424380 ([Unit]/[Service]/[Install], systemctl daemon-reload/enable/start uplugplay.service); string uplugplay @0x502fe7 (xref 0x424092); paths /usr/sbin/uplugplay@0x536260, /etc/uplugplay@0x536278, msdtc/msdtc2/msdtc3@0x5362b9-0x5362c6
> 
> **Source**: `ev-000049` · `ref:6c669e1352`

### 12. Receives mining and update commands

`T1496` · Confidence **Medium** · Static

The command set includes start_mining/stop_mining, HashPowerProject, updatev4, wget/xwget/chkxwget/sha256chk and extip, giving it controlled mining and module/payload update capability; this dynamic run observed no pool connection or standalone miner process.

> **Evidence**: static strings HashPowerProject@0x5026ab (xref 0x410a86), /tmp/debug.txt@0x5026be, start_mining@0x502f5b, stop_mining@0x5031a1, updatev4@0x503198, xwget@0x503150, chkxwget@0x503156, sha256chk@0x50315f
> 
> **Source**: `ev-000049` · `ev-000045` · `ref:9928e24933`


## IOCs (defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been validated in the controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; under the isolated network of the analysis environment no successful connection or session was observed, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi` | 80 | c2 | Static | ⏳ Not observed |
| http | `hxxp://dummy[.]zero/cgi-bin/prometei.cgi` | 80 | c2 | Static | ⏳ Not observed |
| http | `hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei.cgi` | 443 | c2 | Static | ⏳ Not observed |
| http | `hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei.cgi` | 80 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for triage reference only.

**Drop paths**

- `%HOME%/crashed.dump` (high confidence)
- `%HOME%/CommId` (high confidence)
- `/etc/CommId` (high confidence)
- `/etc/hosts` (high confidence)
- `/usr/sbin/uplugplay` (high confidence)
- `/etc/uplugplay` (high confidence)
- `/etc/pcc0` (high confidence)
- `/etc/pcc1` (high confidence)
- `%HOME%/.ssh/pcc0` (high confidence)
- `/lib/systemd/system/uplugplay.service` (high confidence)
- `/tmp/uplugplay` (high confidence)
- `/tmp/debug.txt` (high confidence)

**Services**

- `uplugplay.service (systemd unit; Description=UPluginPlay, Type=forking, WantedBy=multi-user.target)` (high confidence)
- `uplugplay / upnpsetup (service name strings)` (high confidence)

**Scheduled tasks**

- `User crontab: check with sh -c "crontab -l", write task.cron then run crontab task.cron, and delete task.cron (fails with insufficient permission in the non-root isolated run)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `177[.]221[.]180[.]26; dummy[.]zero; gb7ni5rgeexdcncj[.]onion; mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p` | Yes | Static |
| `c2_port` | `80 (HTTP/plaintext IP and I2P), 443 (HTTPS/Tor); local backdoor listener 89/TCP` | Yes | Static |
| `c2_uri` | `/cgi-bin/p.cgi; /cgi-bin/p.cgi?r=0&auth=hash&i=%s&enckey=%s; /cgi-bin/prometei.cgi` | Yes | Static |
| `encryption_algo` | `RC4 (KSA/PRGA at 0x409c2a, 16-byte key, key[i&0xf]); SHA-256 + Base64 helpers` | Yes | Static |
| `encryption_key` | `Qwdrosd3grdsfFsz` | Yes | Static |
| `version` | `v4.45V_Unix64` | Yes | Static |
| `install_path` | `%HOME%/crashed.dump; root-level install path /usr/sbin/uplugplay` | Yes | Dynamic |
| `comm_id_path` | `%HOME%/CommId (16-byte creation observed); fallback path /etc/CommId` | Yes | Dynamic |
| `daemon_arg` | `-Dcomsvc (daemon mode argument started via setsid)` | Yes | Dynamic |
| `backdoor_port` | `89/tcp (0.0.0[.]0 listen attempt; non-root bind failed EACCES)` | No | Dynamic |
| `persistence` | `User crontab task.cron; root-level systemd service uplugplay.service (systemctl daemon-reload/enable/start)` | Yes | Static |
| `protocol_commands` | `exec, fput, fget, fgetnormal, fgetcrypt, fdel, fcopy, fdir, chkport, tcp_bind, tcp_stop, udp_stop, getinfo, start_mining, stop_mining, updatev4, extip, wget/xwget, sha256chk, set_cc0, set_cc1` | No | Static |
| `miner_tag` | `HashPowerProject` | No | Static |
| `dns_fallback` | `8.8.8[.]8, 1.1.1[.]1, 114.114.114[.]114; /etc/resolv.conf nameserver rewrite support` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxp://177[.]221[.]180[.]26/cgi-bin/p.cgi`, `hxxp://dummy[.]zero/cgi-bin/prometei.cgi`, `hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei.cgi`, `hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei.cgi` (ports 80, 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `%HOME%/crashed.dump`, `%HOME%/CommId`, `/etc/CommId` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence triage**: check service `uplugplay.service (systemd unit; Description=UPluginPlay, Type=forking, WantedBy=multi-user.target)`, `uplugplay / upnpsetup (service name strings)`; scheduled task `User crontab: check with sh -c "crontab -l", write task.cron then run crontab task.cron, and delete task.cron (fails with insufficient permission in the non-root isolated run)`, and compare against the host service/scheduled task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not mark the C2 as dynamic: this run only observed DNS packets and TCP connect attempts (ENETUNREACH), no complete request/response session was obtained, and all C2 endpoints were statically extracted and marked pending_dynamic_verify.
- Do not claim that /etc/hosts was successfully written, or that the crontab task or systemd service was successfully installed: in the non-root run /etc/hosts and crontab returned permission denied, and the systemd installation branch was not triggered.
- Do not assert from the start_mining/HashPowerProject strings alone that this run actually started a mining process or connected to a pool: no miner child process or pool traffic was observed in the dynamic window.
- Do not treat the scanned abcdefghijklmnopqrstuvwxyz{|} as a flag: this string is located in standard character-table/Base64-related data and does not constitute the challenge answer.
- Do not simply judge it as a harmless UPX self-extracting program because the packed entry contains a UPX! marker: after unpacking the body is the Prometei module, and persistence and backdoor behavior have been observed dynamically.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | Yes (stage2 `32790486b4fa8f5a1a0d4ad3feddfd64c556ba0b29ec5dc7f5e789fd4b951ed6`) |

**Limitations and pending verification**

1. The dynamic run executed as a non-root user (uid 1000) in a network-less namespace: TCP/89 bind returned EACCES, /etc/hosts and crontab writes had insufficient permission, and C2 connections and DNS sends returned ENETUNREACH, so no C2 session or successful outbound evidence was obtained; therefore all C2 endpoints are recorded as static evidence with pending_dynamic_verify=true.
2. The root-privilege-related system-level installation logic (systemd uplugplay.service, /usr/sbin/uplugplay, /etc/uplugplay, msdtc/msdtc2/msdtc3 paths) did not execute in this run and is recovered only from the unpacked code and embedded strings, with medium confidence.
3. The Tor .onion and I2P .b32.i2p channels depend on external proxies, which the analysis environment did not provide; the related endpoints are inferred from static configuration.
4. No actual mining process, pool connection or independent stage-2 payload drop was observed in this run; mining and module update capabilities are inferred from command-set strings and still require follow-up dynamic verification with root/external network access.
5. The static precheck found no high-confidence anti-debug signals, and the dynamic log shows no evidence of the sample actively checking TracerPid/ptrace; monitoring differences were not attributed to anti-debugging.
6. The reconstructed unpacked.elf was rebuilt from the memory image according to program headers (no section headers); its SHA-256 identifies only this reconstructed artifact; the sample body has also been saved as unpacked_image.bin.
7. No third-party platform credentials/API keys were found in the sample; the RC4 key is an internal communication key of the malware and is recorded as a technical IOC.

## Evidence index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000049` | Custom script (ELF load emulation unpacking + static extraction) | Emulated the self-decrypting stub and exported the unpacked memory/rebuilt ELF; extracted C2 quadruples, version, RC4 key and persistence path addresses |
| `ev-000050` | Custom script (dynamic call sequence and artifact parsing) | Summarized self-copy, CommId, crontab, daemon, C2/DNS connection attempts, TCP/89 binding and system information collection events from the dynamic run |
| `ev-000003` | Dynamic execution observation | Run without tracer: stdout Starting.../Usermode install...OK, exit=0, created CommId (16B) and crashed.dump (449300B) |
| `ev-000045` | String scan (unpacked ELF) | Extracted 3449 ASCII strings from the unpacked ELF; confirmed custom string and glibc string regions |
| `ev-000046` | Cryptographic constant scan | Hit SHA-256 initial hash value (file off 0x102580) |
| `ev-000047` | Cryptographic constant scan | Hit SHA-256 round constants (file off 0x1025a0) |
| `ev-000048` | Cryptographic constant scan | Hit standard Base64 alphabet (file off 0x136320, VA 0x536320) |
| `ref:64281010b2` | Dynamic execution observation | First run without tracer returns process/file snapshot (CommId, crashed.dump, daemon) |
| `ref:d3b2ce9e77` | System call tracing | Full call sequence: execve/file/network/process events, including C2 connect and TCP/89 bind attempts |
| `ref:510ae69be5` | Dynamic artifact archiving | Extracted run output, stderr, post-run file/process snapshots and call logs |
| `ref:87cbead7c6` | System call log parsing | Organized execve commands, socket/connect/bind/listen events and crontab permission failure |
| `ref:2a459ae035` | Static cross-reference analysis | Located code references and function addresses of C2/protocol/persistence strings |
| `ref:81f3b5ddac` | Disassembly analysis | Confirmed 0x409c2a is RC4 KSA, 0x422ee2 calls fopen(/etc/hosts,"a"), persistence logic near 0x423cc0 |
| `ref:6c669e1352` | Byte/immediate recovery | Recovered the systemd unit text and systemctl commands concatenated on the stack at 0x424100-0x424380 |
| `ref:59b6132e95` | ELF structure parsing (unpacked) | Unpacked ELF structure: x86-64 EXEC, 10 program headers, entry 0x401ef0 |
| `ref:da36e063b1` | Unpacked artifact reconstruction | Rebuilt unpacked.elf by program headers (1280112 bytes, SHA-256 32790486...) |
| `ref:9928e24933` | Custom string extraction | Exported custom strings from unpacked .rodata/.data (C2, version, commands, paths) |
| `dynamic_plan:fd82e25c` | PE structure parsing | Byte-only precheck type elf, recommended tier wsl_hardened, anti-debug grading none |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
