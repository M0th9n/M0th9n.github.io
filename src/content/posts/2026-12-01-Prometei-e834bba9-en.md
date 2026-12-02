---
title: "Malware Sample Analysis: Prometei (ELF · elf · e834bba9)"
published: 2026-12-01
draft: false
description: "Malicious (high confidence): Prometei · botnet/backdoor/miner · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Prometei","botnet","backdoor","miner","ELF"]
family: "Prometei"
behaviors: ["botnet","backdoor","miner"]
formats: ["ELF"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-Prometei-e834bba9"
---

> [!WARNING]
> **Verdict: malicious** · Family **Prometei** · Confidence **high**
> 
> Aliases: Prometei botnet
> 
> An x86-64 statically linked ELF; on execution it is confirmed to perform a user-mode self-copy install (prints Usermode install...OK, spawns /usr/bin/dash to run /usr/bin/chmod to grant permissions), attempts to rewrite the current user's crontab with an @reboot entry, and repeatedly binds/listens on 0.0.0[.]0:89 to keep a backdoor listener; the file embeds Prometei-signature configuration (config/id/enckey/ParentId), the cgi-bin/p.cgi protocol string and Tor/I2P backup C2, providing a full backdoor command set including remote command execution, file upload/download, mining toggles and self-update. Dynamic execution and static strings/disassembly corroborate each other, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Prometei** · alias Prometei botnet |
| Confidence | **high** |
| Behavior class | botnet · backdoor · miner |
| Difficulty | hard |
| First seen | 2026-11-29 03:09:40 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-copy and privileged install</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Write boot cron entry</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Register systemd service</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Backdoor listener on port 89</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Callback to Tor/I2P C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7` |
| MD5 | _not recorded_ |
| Size | 1,288,875 bytes (1.2 MB) |
| Type | ELF · `elf` |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **7** are statically obtainable and **4** were obtained through dynamic analysis.

### 1. Self-copy and privileged install

`T1543.002` · Confidence **High** · Dynamic

At runtime it reads its own path and copies the body to /usr/sbin/uplugplay and /etc/uplugplay, spawning /bin/sh to run chmod +x to grant execute permission; with sufficient privileges it prints Usermode install...OK, otherwise Usermode install...Fail.

> **Evidence**: during dynamic execution the process spawns /usr/bin/dash and /usr/bin/chmod (observed under the debugger); stdout 'Usermode install...OK/Fail'; strings /usr/sbin/uplugplay, /etc/uplugplay, chmod +x (near file offsets 0x136260, 0x136278, 0x1028a1)
> 
> **Source**: `ev-000047` · `ev-000048` · `ev-000046` · `ev-000049`

### 2. Write boot cron entry

`T1053.003` · Confidence **High** · Dynamic

Runs crontab to read and rewrite the current user's crontab, writing a boot autostart entry of the form '@reboot <install path> -cron' (internal file name task.cron); on failure it prints permission errors for crontabs/<user> and /var/spool/cron to stderr.

> **Evidence**: dynamic stderr: 'crontabs/analyst/: fopen: Permission denied', '/var/spool/cron/: mkstemp: Permission denied'; disassembly around rva 0x2370x assembles 'task.cron'/'@reboot '/' -cron' and calls crontab-related functions
> 
> **Source**: `ev-000046` · `ref:984488741e` · `ev-000049`

### 3. Register systemd service

`T1543.002` · Confidence **Medium** · Static

Drops uplugplay.service under /lib/systemd/system (disguised as a plug-and-play service, containing Type=.../ExecStart=...), starts it via systemctl daemon-reload / enable / start, and uses the upnpsetup name for a second service.

> **Evidence**: strings /lib/systemd/system/uplugplay.service, systemctl daemon-reload/enable/start, upnpsetup (file offset 0x13A? tail data area and inline string near .text 0x24088)
> 
> **Source**: `ev-000049` · `ev-000002`

### 4. Backdoor listener on port 89

`T1571` · Confidence **High** · Dynamic

Creates a TCP socket, binds 0.0.0[.]0:89 and calls listen, then keeps it in a 1-second periodic loop; on bind failure it keeps retrying, forming a command channel that can be connected to directly from outside.

> **Evidence**: dynamic syscalls: socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)=22 -> bind(...,{sin_port=htons(89), sin_addr=0.0.0[.]0}) -> listen(22,4096) -> clock_nanosleep 1s loop
> 
> **Source**: `ev-000046`

### 5. Callback to Tor/I2P C2

`T1071.001` · Confidence **High** · Static

Tries the HTTP C2s in the built-in list in order: /cgi-bin/p.cgi on 177.221.180[.]26, dummy[.]zero, and /cgi-bin/prometei.cgi on a Tor .onion and an I2P .b32.i2p; requests carry i=<botid>&enckey=<config ciphertext>, and responses are parsed by hand using GET / HTTP/1.0 and Content-Length.

> **Evidence**: strings hxxp://%s/cgi-bin/p.cgi?r=0&auth=hash&i=%s&enckey=%s, GET %s HTTP/1.0, Host: %s, .onion/.i2p/.zero suffixes; 4 complete URLs in the data block starting at file offset 0x136140
> 
> **Source**: `ev-000049` · `ev-000002`

### 6. Collect host fingerprint

`T1082` · Confidence **High** · Static

Reads /etc/os-release, /etc/redhat-release, /etc/debian_version, /proc/cpuinfo, /proc/meminfo, calls hostnamectl, dmidecode, uname -a, uptime, and resolves the external IP via nslookup against 8.8.8[.]8/1.1.1[.]1/114.114.114[.]114 and the root name servers before reporting.

> **Evidence**: strings /etc/os-release, /proc/cpuinfo, model name, /proc/meminfo, hostnamectl, dmidecode --type baseboard, uname -a, uptime, nslookup, 8.8.8[.]8, Non-authoritative answer (file offsets 0x102931-0x102b36)
> 
> **Source**: `ev-000049` · `ev-000002`

### 7. Execute remote control commands

`T1059.004` · Confidence **High** · Static

Parses and executes commands issued by the C2: exec runs a shell, fget/fput/fgetnormal/fgetcrypt upload and download files, fdir lists directories, fdel deletes, fcopy copies, fsha256 verifies, chkport/tcp_bind/tcp_stop perform port operations, set_cc0/set_cc1 update the control configuration, getinfo/sysinfo report information, and quit2 exits.

> **Evidence**: command dispatch table strings fdir/fput/fsha256/fget/fdel/fcopy/exec/chkport/tcp_bind/tcp_stop/set_cc0/set_cc1/getinfo/sysinfo/quit2 (file offsets 0x102be9-0x102f75)
> 
> **Source**: `ev-000049` · `ev-000002`

### 8. Issue mining commands

`T1496` · Confidence **Medium** · Static

Embeds start_mining / stop_mining commands and /proc/stat load-sampling logic, so the C2 can start or stop the mining load, and carries HashPowerProject-related markers.

> **Evidence**: strings start_mining, stop_mining, /proc/stat, %*s %Lf %Lf %Lf %Lf, HashPowerProject (file offsets 0x102f5b, 0x1026ab-0x1026dd)
> 
> **Source**: `ev-000049` · `ev-000002`

### 9. Self-update old versions

`T1105` · Confidence **Medium** · Static

Downloads a new binary through the updatev4, updatecheckerd, chkxwget, dbg_wget logic, verifies its SHA-256 and replaces itself, cleaning up old-version files; at startup it first runs pkill updatecheckerd to terminate any existing process of that name.

> **Evidence**: strings updatev4, update old versions, updatecheckerd, pkill updatecheckerd, chkxwget, sha256chk, dbg_wget (file offsets 0x102f8d, 0x1030b0, 0x103198)
> 
> **Source**: `ev-000049` · `ev-000002` · `ev-000003`

### 10. Disguise as system component names

`T1036.005` · Confidence **High** · Dynamic

Drops and resides under names close to system services: uplugplay (imitating plug-and-play), upnpsetup, pdefenderd.sh, msdtc/msdtc2/msdtc3, nvsync/netsync, walker/netwalker, and at runtime probes for existing copies such as /usr/sbin/msdtc.

> **Evidence**: dynamic execution reads /usr/sbin/msdtc, /usr/sbin/msdtc2, /usr/sbin/msdtc3 (ENOENT); strings uplugplay, upnpsetup, pdefenderd.sh, msdtc, nvsync, netsync, walker, netwalker (file offsets 0x1362b9-0x136300)
> 
> **Source**: `ev-000046` · `ref:8721d35307` · `ev-000049`

### 11. Clean up processes and traces

`T1070.004` · Confidence **Medium** · Static

At startup it runs pkill updatecheckerd to terminate the old process, appends to /etc/hosts, deletes/overwrites old-version files, and records debug information in paths such as /tmp/debug.txt and crashed.dump.

> **Evidence**: strings pkill updatecheckerd, /etc/hosts, update old versions, /tmp/debug.txt, crashed.dump; during dynamic execution the O_WRONLY|O_CREAT|O_APPEND open of /etc/hosts was denied with EACCES
> 
> **Source**: `ev-000049` · `ev-000002` · `ev-000046`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://177.221.180[.]26/cgi-bin/p[.]cgi` | 80 | c2 | Static | ⏳ Not observed |
| http | `hxxp://dummy[.]zero/cgi-bin/prometei[.]cgi` | 80 | c2 | Static | ⏳ Not observed |
| http | `hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei[.]cgi` | 443 | c2 | Static | ⏳ Not observed |
| http | `hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei[.]cgi` | 80 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `/usr/sbin/uplugplay`
- `/etc/uplugplay`
- `/etc/CommId`
- `/etc/pcc0`
- `/etc/pcc1`
- `$HOME/.ssh/pcc0`
- `/etc/hosts`
- `/tmp/debug.txt`
- `/usr/sbin/msdtc`
- `/usr/sbin/msdtc2`
- `/usr/sbin/msdtc3`

**Services**

- `uplugplay.service`
- `upnpsetup.service`

**Scheduled tasks**

- `crontab @reboot <install path> -cron (task.cron)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxp://177.221.180[.]26/cgi-bin/p.cgi;hxxp://dummy[.]zero/cgi-bin/prometei.cgi;hxxps://gb7ni5rgeexdcncj[.]onion/cgi-bin/prometei.cgi;hxxp://mkhkjxgchtfgu7uhofxzgoawntfzrkdccymveektqgpxrpjb72oq[.]b32[.]i2p/cgi-bin/prometei.cgi` | Yes | Static |
| `bot_id` | `69DYKBm58kzqvwX5` | Yes | Static |
| `parent_id` | `2063V033FUUI49KLH` | No | Static |
| `enckey` | `sZ0g9h9D+5/TVgs35Q1jMi7ZwM4+hEuZp4u5XY8qT3tbxDjSmgdCP+0aIgCciFCBqHZ53yi29yY9f3lad21vlbFcpF/kB2ME6SwT+IgV9UBIsCkLhChpW6r8zMAN6YYYpMNdmNPO9N+zL476kiEZMuXsTq6bW/815s84MsF6mJ0= (128-byte base64 ciphertext, plaintext algorithm undetermined)` | Yes | Static |
| `install_path` | `/usr/sbin/uplugplay and /etc/uplugplay` | No | Static |
| `service_name` | `uplugplay.service / upnpsetup.service` | No | Static |
| `cron_entry` | `@reboot <install_path> -cron` | No | Static |
| `listen_port` | `89` | No | Dynamic |
| `version` | `v4.44L_Unix64` | No | Static |
| `dns_probe_servers` | `8.8.8[.]8; 1.1.1[.]1; 114.114.114[.]114; a/c[.]root-servers[.]net` | No | Static |

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- It cannot be judged as Windows malware or as using PE injection: the sample is an x86-64 statically linked ELF (no interp, no dynamic dependencies, no PE import table).
- This run observed no connect or HTTP session to any C2, so it cannot be asserted that the C2 is online, usable or was successfully reached; all C2 entries were recovered statically only.
- No file encryption, volume destruction or ransom note was found, so it should not be classified as ransomware or a wiper.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The runtime environment had network isolation enabled and no C2 connection or HTTP session was obtained; the C2 and configuration items are all marked static and pending_dynamic_verify=true.
2. It ran as non-root (uid 1000), so writes to /etc, /lib/systemd and /var/spool/cron were denied; the systemd service registration is confirmed only by static strings and code paths, and its actual creation was not observed.
3. The embedded enckey is 128 bytes of base64 ciphertext; the plaintext encryption algorithm was not determined and the full configuration could not be decrypted; only id/ParentId are plaintext.
4. The sample is statically linked and stripped, function boundaries were recovered by heuristic disassembly, and the attribution confidence of a few behaviors is marked medium.
5. The dynamic observation window was limited by a timeout, so long-running mining, update and Tor/I2P callback flows were not exercised.

## Evidence Index

<details>
<summary>Expand 10 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000049` | evidence.record | full string/constant extraction: embedded config JSON, 4 C2 URLs, command set, persistence and host-probe strings |
| `ev-000002` | String extraction | 2881 ASCII strings; flag hits are charset concatenations, not real flags |
| `ev-000003` | Cryptographic constant identification | SHA-256 initial constants located in the read-only data area |
| `ev-000004` | Cryptographic constant identification | SHA-256 round constants |
| `ev-000005` | Cryptographic constant identification | standard base64 alphabet |
| `ev-000046` | dyn.exec | real execution: Usermode install output, cron permission errors, bind 0.0.0[.]0:89 and listen loop |
| `ev-000047` | dyn.gdb | ran to Usermode install...OK and exited normally |
| `ev-000048` | dyn.gdb | process spawns /usr/bin/dash and /usr/bin/chmod (install permission grant) |
| `ref:8721d35307` | dyn.trace | syscall tracing: reads itself, probes /usr/sbin/msdtc*, attempts to append /etc/hosts |
| `ref:984488741e` | disasm.function | disassembly from rva 0x23700: assembles task.cron/@reboot/-cron and calls crontab-related functions |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
