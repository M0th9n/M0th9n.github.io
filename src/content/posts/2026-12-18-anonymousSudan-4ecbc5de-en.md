---
title: "Malware Sample Analysis: anonymousSudan (ELF · elf · 4ecbc5de)"
listTitle: "anonymousSudan · 4ecbc5de"
published: 2026-12-18
draft: false
description: "Malicious (confidence: medium): anonymousSudan · botnet/backdoor/loader · difficulty hard · static decompilation (dynamic execution did not yield runtime behavior)"
tags: ["anonymousSudan", "botnet", "backdoor", "loader", "ELF"]
family: "anonymousSudan"
behaviors: ["botnet", "backdoor", "loader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Static decompilation (dynamic execution did not yield runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-18-anonymousSudan-4ecbc5de"
---

> [!WARNING]
> **Verdict: Malicious** · Family **anonymousSudan** · Confidence **medium**
> 
> Aliases: Vision bot, VC2 bot
> 
> The sample is a Linux-targeted PPC64LE Go botnet backdoor: static decompilation and string evidence show built-in ENS/Ethereum RPC C2 configuration resolution, multi-relay and Tor/.onion callback, multi-layer persistence, analysis environment and debugger detection, SSH weak-password scanning and deployment, remote shell/file transfer commands, and dispatch of 14 types of DDoS attacks. Although runtime behavior was not obtained, the code paths, configuration constants, and protocol strings are complete and corroborate each other, and the malicious intent is clear.

## Overview

| Item | Content |
|:--|:--|
| Family | **anonymousSudan** · Aliases Vision bot, VC2 bot |
| Confidence | **medium** |
| Behavior | botnet · backdoor · loader |
| Difficulty | hard |
| First seen | 2026-12-16 23:15:25 |
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/4ecbc5de0aa59348463f6d2a720276a237be6ae3b6b65995e1e027cec4331f2d/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Resolve C2 via ENS</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Connect to C2 via onion relays</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Multi-layer persistence</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003, T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Self-protection and cleanup</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004, T1489</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Detect analysis environment</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001, T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `4ecbc5de0aa59348463f6d2a720276a237be6ae3b6b65995e1e027cec4331f2d` |
| MD5 | _Not recorded_ |
| Size | 6,750,392 bytes (6.4 MB) |
| Type | ELF · `elf` |
| TLSH | `T1E8664B43FA052FE6C920893385B34EA127766D546B219753AB44F27FACF23460F56F88` |

## Behavior Analysis

In total **10** behaviors, each tied to evidence, and all statically derivable.

### 1. Resolve C2 via ENS

`T1102.001` · Confidence **high** · Static

main.dialga(0x2b8d10) constructs an eth_call to the ENS Registry (0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e) and resolves the TXT configuration of xvxvxvxvz[.]eth through 5 public Ethereum RPCs; on failure it falls back to an A record and uses the built-in configuration; related logs include dialga: Starting C2 resolution, dialga: Decoded config, and dialga: falling back to A record.

> **Evidence**: main.dialga @0x2b8d10; strings 0x3c66da/0x3c5273/0x3d08cf; eth_call JSON-RPC @off 3957656; ENS Registry 0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e @0x3bd352
> 
> **Source**: `ref:bacd8c68bb` · `ref:8395c05763` · `ref:fb5fce082c` · `ref:962e7dc0a7` · `ref:f3595bc994`

### 2. Connect to C2 via onion relays

`T1090.003` · Confidence **high** · Static

main.dialRelay/main.dialOnion(0x2ba0e0/0x2b9370) prioritizes connecting to the hardcoded relay 103[.]47[.]145[.]226:9001; on failure it tries 3 .onion relays (ports 443/9001) and the local Tor SOCKS 127.0.0[.]1:9050, then establishes a C2 channel using TLS/uTLS and HTTP/2.

> **Evidence**: strings 103.47.145[.]226:9001 @0x3b0621; 3 .onion relays @0x3c4185/0x3c4353/0x3c4396; 127.0.0[.]1:9050 @0x3ae3a8; main.dialOnion @0x2b9370
> 
> **Source**: `ref:f68e2dc858` · `ref:531ad82e79` · `ref:f3595bc994` · `ref:643c75d96c`

### 3. Multi-layer persistence

`T1053.003, T1543.002` · Confidence **high** · Static

main.installPersistence(0x2c91d0) writes and enables multi-layer persistence: /etc/cron.d/vc2 (chmod 644), @reboot root sh /etc/cron.d/vc2, crontab, /etc/init.d/S99vc2 (/etc/rc.common, START=99/STOP=10), /etc/rc.local, and /etc/systemd/system/*.service (ExecStart, Restart=always, RestartSec=30, WantedBy=multi-user.target), and runs systemctl enable; it also contains a self-destruct branch that removes all persistence.

> **Evidence**: strings /etc/cron.d/vc2 @0x3aea48/0x3af098/0x3befff; /etc/init.d/S99vc2 @0x3aff6d; /etc/rc.local @0x3add70; systemd template @0x3c7b4d; main.installPersistence @0x2c91d0
> 
> **Source**: `ref:932e2a39a5` · `ref:531ad82e79` · `ref:f3595bc994`

### 4. Self-protection and cleanup

`T1562.004, T1489` · Confidence **high** · Static

main.protectSelf(0x2c2730) sets its own oom_score_adj to -1000 and nice to -10; main.revilSingleInstance uses the /tmp/.vc.lock single-instance lock; main.killRivals/killStaleSameArch(0x2c1960) clean up old same-architecture processes and rivals; main.blockPorts/blockPortsOnce(0x2c2270/0x2c24b0) block ports via iptables.

> **Evidence**: protectSelf: oom_score_adj=-1000 nice=-10 @0x3bcb9a; /tmp/.vc.lock; killRivals/blockPorts symbols @ref:81c3f66d81; main.protectSelf @0x2c2730
> 
> **Source**: `ref:932e2a39a5` · `ref:81c3f66d81` · `ref:962e7dc0a7`

### 5. Detect analysis environment

`T1497.001, T1622` · Confidence **high** · Static

main.analyzerRunning(0x2c6de0) checks for analysis environment processes such as tcpdump, tshark, wireshark, strace, ltrace, gdb, python, cowrie, dionaea, glastopf, honeypot, and dumb-init; main.winnti(0x2c55a0) reads TracerPid from /proc/self/status, the parent process command line for debuggers, and VM/sandbox indicators; on a hit it outputs Sandbox/analysis environment confirmed... pausing and pauses the main behavior.

> **Evidence**: winnti: TracerPid @0x3be23a; winnti: Parent process ... debugger @0x3c34dc; winnti: VM/sandbox indicator @0x3c3840; winnti: Analysis tool @0x3bfe89; main: Sandbox/analysis environment confirmed ... pausing @0x3c580a; main.analyzerRunning @0x2c6de0; main.winnti @0x2c55a0
> 
> **Source**: `ref:bc7770f405` · `ref:f36023127c` · `ref:81c3f66d81` · `ref:f3595bc994`

### 6. SSH brute-force lateral propagation

`T1110.001, T1021.004` · Confidence **high** · Static

main.scanHost/scanLogin/scanDeploy/rescanOnce(0x2ccb80/0x2cd980/0x2ce0d0/0x2ce8b0) try about 40 built-in weak passwords and device default credentials against LAN/adjacent-subnet hosts; after a successful login they deploy this module's binary and periodically rescan; related credentials include admin12345, vizxv, zlxx, guest, cisco, arris, dahua, dlink, tenda, Zte521, hi3518, huawei, tplink, telecomadmin, admintelecom, 888888, xc3511, 123456, alpine, etc.

> **Evidence**: weak passwords and device names @0x3aae20/0x3ab268/0x3abbd7; main.scanDeploy @0x2ce0d0; main.rescanOnce @0x2ce8b0; rule ^/[A-Za-z0-9/._-]+$
> 
> **Source**: `ref:f36023127c` · `ref:81c3f66d81` · `ref:f3595bc994` · `ref:962e7dc0a7`

### 7. Remote shell and file operations

`T1059.004, T1105` · Confidence **high** · Static

The C2 command-handling chain supports commands such as !shell <command>, !download <path>, !upload <path> <base64data>, !rm <path>, !mv <src> <dst>, !reinstall <url>, !stream, and !detach, and maintains the session and reports host capabilities using Registering - BotID, Authentication successful, and PING/PONG.

> **Evidence**: usage: !shell/!download/!upload/!rm/!mv/!reinstall/!stream/!detach strings @0x3af72f/0x3b1de2/0x3b2716; anonymousSudan protocol functions @0x2b5ac0; main.reportAlive @0x2b54a0
> 
> **Source**: `ref:f36023127c` · `ref:bc7770f405` · `ref:81c3f66d81`

### 8. Launch multiple types of DDoS attacks

`T1498.001, T1498.002` · Confidence **high** · Static

The build tag withattacks enables main.dispatchAttack(0x2a6e70) and its 14 goroutines, which on C2 command invoke attack implementations named after Pokémon and APT groups (pikachu, gyarados, alakazam, machamp, gengar, snorlax, dragonite, charizard, blackEnergy, gamaredon, hafnium, sidewinder, oceanLotus, mustangPanda, charmingKitten, scarcruft, machete, persian, turla, winnti, anonymousSudan, etc.).

> **Evidence**: build tags withattacks,withscan @0x4405a0; 261 main.* symbols @ref:531ad82e79; main.dispatchAttack @0x2a6e70; 14 gowrap symbols
> 
> **Source**: `ref:531ad82e79` · `ref:4486e24437` · `ref:962e7dc0a7`

### 9. Encrypted communication and masquerading

`T1573.002, T1071.001` · Confidence **high** · Static

The sample embeds forward/inverse AES S-boxes, SHA-256, CRC32, and TLS 1.3 and HTTP/2/hpack implementations, depends on uTLS, and embeds multiple Chrome/Firefox/Safari/mobile User-Agent fingerprints to masquerade as browser traffic when connecting to C2; the configuration is decoded via ENS and then used for encrypted sessions.

> **Evidence**: AES S-box @off 6548672; SHA-256 init @off 6364736; Mozilla UA strings @scan_strings; main.rawRPC/ethCall @0x2c1000/0x2be170; uTLS dependency @buildinfo
> 
> **Source**: `ref:5b66a283f3` · `ref:bacd8c68bb` · `ref:643c75d96c` · `ref:962e7dc0a7`

### 10. Hidden directories and trace cleanup

`T1564.001, T1070.004` · Confidence **high** · Static

main.relocate(0x2cc540), main.cleanDir, and main.sanitizePaths place the sample into hidden directories such as /run/.vc, /tmp/.vc, /etc/.vc, /dev/shm/.vc, /home/.vc, /root/.vc, and /var/tmp/.vc, use names such as /tmp/.b.*, /root/.vc/.b.*, and /var/lib/.httpd_cache/.b.*, and write /root/revil.log; it also contains logic to delete old files, remove persistence, and self-destruct.

> **Evidence**: hidden directory strings @0x3abcc8/0x3ae411/0x3ac211; /root/revil.log; main.relocate @0x2cc540; main.cleanDir @0x2c8f50; main.sanitizePaths @0x2b2000
> 
> **Source**: `ref:932e2a39a5` · `ref:bc7770f405` · `ref:81c3f66d81` · `ref:962e7dc0a7`


## IOC (Defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: The above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `103[.]47[.]145[.]226:9001` | 9001 | c2 | Static | ⏳ Not observed |
| other | `ot6ekx4d2mlxitidlusne6fhpj2byovmoa47aekfehcw5ms2ovprabad[.]onion` | 9001 | c2 | Static | ⏳ Not observed |
| other | `dkzktu6tbyh7ax5ecpzjcyhetybepkeebh7wg6vux2f745mgz4tdomid[.]onion` | 9001 | c2 | Static | ⏳ Not observed |
| other | `3it7326emuu7y7tzz2vqnvyadbwrb2fihrlaxp6a2bk74z7ni5kmyaid[.]onion` | 443 | c2 | Static | ⏳ Not observed |
| other | `ENS xvxvxvxvz[.]eth (TXT config resolution)` | 443 | c2 | Static | ⏳ Not observed |
| http | `hxxp://103[.]47[.]145[.]182/m/sbx-socks` | 80 | download | Static | ⏳ Not observed |

### Host

> Auto-grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Mutexes**

- `/tmp/.vc.lock` (high confidence)

**Dropped paths**

- `/etc/cron.d/vc2` (high confidence)
- `/etc/init.d/S99vc2` (high confidence)
- `/etc/rc.local` (high confidence)
- `/etc/systemd/system/` (high confidence)
- `/run/.vc` (high confidence)
- `/tmp/.vc` (high confidence)
- `/etc/.vc` (high confidence)
- `/dev/shm/.vc` (high confidence)
- `/root/.vc` (high confidence)
- `/home/.vc` (high confidence)
- `/var/tmp/.vc` (high confidence)
- `/root/revil.log` (high confidence)
- `/tmp/.b.*` (high confidence)
- `/root/.vc/.b.*` (high confidence)
- `/var/lib/.httpd_cache/.b.*` (high confidence)

**Services**

- `/etc/systemd/system/<name>.service (Restart=always, RestartSec=30, WantedBy=multi-user.target)` (high confidence)
- `/etc/init.d/S99vc2 (START=99, STOP=10)` (high confidence)

**Scheduled tasks**

- `cron: @reboot root sh /etc/cron.d/vc2` (high confidence)
- `crontab: @reboot ...` (high confidence)
- `cron: * * * * * root sh /etc/init.d/S99vc2` (high confidence)
- `cron: * * * * * sh /etc/rc.local` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `103[.]47[.]145[.]226:9001; 3 .onion relays; ENS xvxvxvxvz[.]eth` | Yes | Static |
| `c2_port` | `9001, 443` | Yes | Static |
| `ens_domain` | `xvxvxvxvz[.]eth` | Yes | Static |
| `eth_rpc` | `hxxps://eth[.]drpc[.]org; hxxps://rpc[.]ankr[.]com/eth; hxxps://eth[.]llamarpc[.]com; hxxps://cloudflare-eth[.]com; hxxps://ethereum-rpc[.]publicnode[.]com` | No | Static |
| `c2_uri` | `hxxp://103[.]47[.]145[.]182/m/sbx-socks ; ENS TXT/eth_call config` | No | Static |
| `install_path` | `/etc/cron.d/vc2; /etc/init.d/S99vc2; /etc/rc.local; /etc/systemd/system/<name>.service; /run/.vc; /tmp/.vc; /var/tmp/.vc` | Yes | Static |
| `lock_path` | `/tmp/.vc.lock` | No | Static |
| `encryption_algo` | `TLS 1.3/uTLS + AES + SHA-256` | No | Static |
| `ssh_credential_list` | `about 40 built-in weak/default passwords (admin12345, vizxv, zlxx, guest, cisco, arris, dahua, dlink, tenda, Zte521, hi3518, huawei, tplink, telecomadmin, admintelecom, 888888, xc3511, 123456, alpine, etc.)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `103[.]47[.]145[.]226:9001`, `ot6ekx4d2mlxitidlusne6fhpj2byovmoa47aekfehcw5ms2ovprabad[.]onion`, `dkzktu6tbyh7ax5ecpzjcyhetybepkeebh7wg6vux2f745mgz4tdomid[.]onion`, `3it7326emuu7y7tzz2vqnvyadbwrb2fihrlaxp6a2bk74z7ni5kmyaid[.]onion` (ports 9001, 443, 80); use DNS/proxy logs to trace historical resolution and connections to the same targets.
- **Host side**: Investigate the creation/writes of `/etc/cron.d/vc2`, `/etc/init.d/S99vc2`, and `/etc/rc.local` and their parent process chains to confirm whether they are sample drop or persistence locations.
- **Persistence check**: Check the services `/etc/systemd/system/<name>.service (Restart=always, RestartSec=30, WantedBy=multi-user.target)`, `/etc/init.d/S99vc2 (START=99, STOP=10)`; scheduled tasks `cron: @reboot root sh /etc/cron.d/vc2`, `crontab: @reboot ...`, and compare against the host service/scheduled-task baseline.
- **Detection clue**: Use the mutex `/tmp/.vc.lock` as a process/memory scanning indicator.

> The above are draft remediation recommendations based on this report's evidence; blocking/alerting rules should be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge the sample as ransomware or an infostealer based solely on built-in AES/SHA-256 constants; these constants are used for C2 communication encryption, fingerprint masquerading, and configuration verification, with no ransomware encryption or browser credential theft logic seen.
- Do not claim that real C2 callbacks, network sessions, or runtime file drops were dynamically observed; this analysis did not obtain runtime behavior, and all C2 and configurations were statically recovered and marked pending_dynamic_verify=true.
- Do not directly judge the sample as a miner because of mining-related terms such as xmrig, pwnrig, and stratum appearing in the sample; these words are in scanning/killing or rival-identification string pools, with no mining pool address, wallet, or Stratum protocol implementation seen.
- Do not treat blackEnergy, gamaredon, winnti, hafnium, sidewinder, oceanLotus, mustangPanda, etc. in function names as indicating attribution to these APT groups; they are names of internal attack modules/commands.
- Do not claim that hxxp://103[.]47[.]145[.]182/m/sbx-socks has been accessed or that a proxy list has been downloaded; only static strings were seen, and no network request was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution did not yield runtime behavior) |
| Unpacked | No |

**Reason not reproduced**: Architecture or runtime mismatch.

**Limitations and items to verify**

1. The hardened dynamic sandbox rejected the ELF's machine type (e_machine=21, PPC64) before startup and did not enter the sample body; cross-architecture user-mode emulation exited after reporting failed to reserve page summary memory during Go 1.24 runtime initialization, so no runtime behavior, memory snapshot, or network session evidence was obtained.
2. All C2, ENS domain, persistence paths, and command capabilities come from static decompilation, symbol recovery, and string analysis; recoverability is static for all and pending_dynamic_verify=true; no real network connection or session was established.
3. The TXT configuration content and final resolved address of the ENS domain xvxvxvxvz[.]eth require network access to confirm; this analysis only confirmed the resolution/fallback code path and the 5 public Ethereum RPC configurations.
4. The sample contains multiple names such as anonymousSudan, blackEnergy, gamaredon, winnti, hafnium, sidewinder, oceanLotus, mustangPanda, and charmingKitten; these are internal attack module/command identifiers and do not support attribution to the corresponding APT groups.
5. Go constant-pool strings are stored contiguously, and some string lengths are inferred from code references; a few strings could not be split precisely, but the key C2, persistence, and command string boundaries were confirmed by decompilation references.
6. No actual command execution, file drop, or successful lateral propagation event was observed; the SSH credential table and DDoS attack capabilities are static code evidence.

## Evidence Index

<details>
<summary>Expand 16 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:357eba4c25` | ELF structure parsing | ELF64 LSB, PowerPC64, EXEC, entry 0x923a0, 6 segments, no interp/needed/symbols/imports, .gopclntab and .go.buildinfo present |
| `ref:bacd8c68bb` | String scanning | Extracted 24308 ASCII and 69 UTF-16LE strings; hit eth_call JSON-RPC, flag candidates, and many Go protocol strings |
| `ref:5b66a283f3` | Crypto constant scanning | Identified forward/inverse AES S-boxes, SHA-256 initial values and round constants, CRC32 polynomial, standard and URL-safe base64 alphabets |
| `ref:e0921f3b43` | ELF header/build info reading | Confirmed PowerPC64 ABIV2 ELF, Go build ID and build module info |
| `ref:4486e24437` | Build metadata and string search | Confirmed Go 1.24.0, module Vision/bot, GOARCH=ppc64le, CGO_ENABLED=0, tags withattacks,withscan, utls/circl dependencies |
| `ref:4b7a5abc78` | Symbol table recovery script | Parsed .gopclntab to recover 6945 functions, of which 261 main.* functions contain attack, scanning, persistence, and C2 resolution logic |
| `ref:81c3f66d81` | Function address mapping script | Gave VAs of key functions such as main.main, main.installPersistence, main.scanDeploy, main.dispatchAttack, main.protectSelf |
| `ref:8395c05763` | Decompilation | main.dialga(0x2b8d10) reads config, calls ENS/eth_call, falls back to A record on decode failure, and returns the C2 address |
| `ref:643c75d96c` | Decompilation | main.main(0x2c38f0) contains startup self-checks, config initialization, Turbo/anti-analysis detection, and network component scheduling |
| `ref:452b457033` | Decompilation | main.initRuntimeConfig(0x2b2430) initializes global strings and configuration tables from embedded data |
| `ref:932e2a39a5` | Persistence and anti-analysis string extraction | Extracted /etc/cron.d/vc2, S99vc2, rc.local, systemd template, oom_score_adj/nice, TracerPid, and tool detection list |
| `ref:f68e2dc858` | IOC regex extraction | Extracted 3 .onion relays, 103.47.145[.]226:9001, xvxvxvxvz[.]eth, and 5 Ethereum RPCs/related URLs |
| `ref:5d6cc4dcb9` | Cross-architecture user-mode emulation | PPC64LE emulation started the Go runtime then exited with a fatal error in mallocinit/pageAlloc due to address space limits (exit=2) |
| `ref:962e7dc0a7` | Self-built script evidence registration | Recorded Go pclntab function recovery, build info, and key function VA mapping results |
| `ref:f3595bc994` | Self-built script evidence registration | Recorded static extraction results for C2, ENS, RPC, persistence paths, hidden directories, self-protection, and anti-analysis strings |
| `dynamic_plan:4ecbc5de` | PE structure parsing | Pure-byte pre-check type elf, recommended tier wsl_hardened, anti-debug grading high_confidence_evasion |

</details>

---

_This report's sample is not public; IOCs have been defanged and are for security research only._
