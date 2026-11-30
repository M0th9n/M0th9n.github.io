---
title: "Malware Sample Analysis: Masscan (ELF · elf · add19f0a)"
published: 2026-11-20
draft: true
description: "Gray/PUA (high confidence): Masscan · benign · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["Masscan", "ELF"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-Masscan-add19f0a"
---

> [!CAUTION]
> **Verdict: gray/PUA** · Family **Masscan** · Confidence **high**
>
> Aliases: masscan, MASSCAN, masscan port scanner
>
> The sample is an ELF build of the open-source fast port scanner masscan: its built-in help text explicitly reads “Masscan (hxxps://github[.]com/robertdavidgraham/masscan)”, “masscan/1.1”, “Masscan 1.3.9-integration”; its import surface is libc/libpthread/libm/libdl, and the code implements SYN/ICMP scanning, service banner grabbing, network-interface and route enumeration, and multi-format result export. No C2, persistence, injection, credential theft, or second-stage loading call surface was found, so it is not malware in the traditional sense; however, its capabilities make it a reconnaissance/scanning tool within an attack chain, with clear dual-use and abuse risk, so it is classified as risk software (PUA/HackTool).

## At a glance

| Item | Content |
|:--|:--|
| Family | **Masscan** · aliases masscan, MASSCAN, masscan port scanner |
| Confidence | **high** |
| Behavior class | benign |
| Difficulty | medium |
| First seen | 2026-11-20 08:28:09 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/add19f0aea004956074253a17dd25b8368268a285356c12af657c44292d49363/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Actively scan target ports</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Grab service banner fingerprints</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Enumerate local NICs and routes</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1016</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Send packets via raw sockets</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Load capture library at runtime</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `add19f0aea004956074253a17dd25b8368268a285356c12af657c44292d49363` |
| MD5 | _not recorded_ |
| Size | 1,245,184 bytes (1.2 MB) |
| Type | ELF · `elf` |

## Behavior analysis

**9** behaviors in total, each backed by evidence, and all statically derivable.

### 1. Actively scan target ports

`T1046` · Confidence **high** · static

Parses target IP/CIDR and port ranges, then launches SYN/ICMP scans, pacing packet rate per --max-rate, and writes open-port results to the output.

> **Evidence**: strings 0x5ce57 “Initiating SYN Stealth Scan”, 0x5cc30 “Scanning %u hosts”, 0x59950 “masscan -p80,8000-8100 10.0.0[.]0/8 --rate=10000”; raw-socket socket/ioctl call sites 0x3efbf/0x3efec
>
> **Source**: `ref:13fc81bf85` · `ref:f0c6587a24` · `ref:7c5cae8e8a`

### 2. Grab service banner fingerprints

`T1046` · Confidence **high** · static

Opens TCP connections to ports judged open and reads service banners, fingerprint-matching them against templates for SSH/HTTP/RDP/Redis/MongoDB and more.

> **Evidence**: connect call site 0x26186 (AF_INET/SOCK_STREAM, target fields [rbp+0x2d8]/[rbp+0x2f0]); strings 0x641f4 “SSH-1./SSH-2./HTTP/1.”, 0x6410a “banner-redis-server”, 0x6411e “banner-docker”
>
> **Source**: `ref:f0c6587a24` · `ref:13fc81bf85`

### 3. Enumerate local network interfaces and routes

`T1016` · Confidence **high** · static

Enumerates local interfaces, MACs, and routes via getifaddrs/ioctl to auto-select the transmit adapter; on failure it prompts to manually configure adapter-ip/adapter-mac/router-mac.

> **Evidence**: getifaddrs call site 0x3f08e, ioctl call sites 0x3efec/0x3f1ee; strings 0x5bd90 “try --router-mac 66-55-44-33-22-11 instead to bypass ARP”, 0x5b13b “--adapter-ip 192.168.10[.]123”
>
> **Source**: `ref:f0c6587a24` · `ref:13fc81bf85`

### 4. Send packets via raw sockets

`T1046` · Confidence **high** · static

Builds and sends its own scan packets via raw sockets/Ethernet frames, with settable source address, source port, TTL, and forged MAC for scan evasion.

> **Evidence**: strings 0x5a39d “SCAN TECHNIQUES:”, 0x5b7f8 “WARNING: doing SYN scan (-sS) anyway”, “--spoof-mac …” near 0x5a32d8; socket call sites 0x3eae4/0x3efbf/0x3f1c0/0x3f33b
>
> **Source**: `ref:f0c6587a24` · `ref:13fc81bf85`

### 5. Load capture library at runtime

`T1129` · Confidence **high** · static

After startup, dynamically loads libpcap via dlopen/dlsym and resolves the required symbols, used for packet reception and interface access.

> **Evidence**: dlopen call sites 0x4bc99/0x4cda8/0x4d94c, dlsym at 84 sites; string 0x731f0 “libpcap not load”
>
> **Source**: `ref:f0c6587a24` · `ref:13fc81bf85`

### 6. Symbolize crash backtrace calls

`T1059.004` · Confidence **high** · static

On catching a crash signal it prints a backtrace and runs addr2line through a shell to map backtrace addresses to source locations, warning that addr2line is missing on failure.

> **Evidence**: system call site 0x27bd1; command format string 0x63eb3 “addr2line -p -i -f -e %s %.*s”, with strings 0x63e38 “Segmentation fault: please post this backtrace to:”, 0x63ed1 “(addr2line missing)”
>
> **Source**: `ref:f0c6587a24`

### 7. Export scan results

`T1074` · Confidence **high** · static

Writes scan results per --output-format as binary/list/json/ndjson/grepable/xml/unicornscan and other formats, and supports --readscan to read historical binary results and convert them.

> **Evidence**: strings 0x5a6fb “--output-format <format>: Sets output to binary/list/unicornscan/json/ndjson/grepable/xml”, 0x59910 help text; fopen64 call sites 0x3fd7b/0x40108/0x40255, fwrite at 141 sites
>
> **Source**: `ref:13fc81bf85` · `ref:f0c6587a24`

### 8. Read local scan configuration

`T1005` · Confidence **medium** · static

Reads scan parameters from the command line or a config file; the built-in default path is /etc/masscan/masscan.conf, and --echo prints the current configuration.

> **Evidence**: strings 0x5cd8c “/etc/masscan/masscan.conf”, 0x5b36e “masscan -c <filename>”; fopen/fopen64 at 14 call sites total (e.g. 0xe372/0x12c5a/0x3fd7b)
>
> **Source**: `ref:13fc81bf85` · `ref:f0c6587a24`

### 9. Resolve its own executable path

`T1083` · Confidence **high** · static

Reads /proc/self/exe to obtain its own path, used by the crash backtrace and symbolization.

> **Evidence**: readlink call site 0x27c3c; string 0x63ee5 “/proc/self/exe”
>
> **Source**: `ref:f0c6587a24`


## IOCs (defanged)

### Network

:::note
**No C2 / network IOCs recovered** (see “Analysis method and limitations” at the end of this report).
:::

### Host

**Drop paths**

- `/etc/masscan/masscan.conf`
- `/proc/self/exe`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `-` | No | Static |
| `builtin_config_path` | `/etc/masscan/masscan.conf` | No | Static |
| `default_output_format` | `xml` | No | Static |
| `embedded_version` | `masscan 1.3.9-integration / wire protocol masscan/1.1` | No | Static |
| `pcap_loading` | `dlopen/dlsym runtime load of libpcap` | No | Static |

## Avoid these misjudgments

:::important
The conclusions below are **easily misjudged**; take care when citing this report.

- Do not classify it as a backdoor, RAT, or C2 implant: no C2 address, heartbeat/command parsing, persistence, or lateral-movement logic was found.
- Do not describe the ~0.66 MB of appended data at the file tail as an executable second-stage payload: that region is not mapped by any PT_LOAD, and the program has no execve/mmap-style loading capability.
- Do not claim ransom, cryptomining, or data-theft behavior: no file encryption, wallet/mining-pool addresses, or credential-collection code or strings were found.
- Do not claim this sample was actually detonated and observed scanning: the dynamic execution environment returned no usable runtime events; every behavioral conclusion comes from static code and string evidence.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic execution channel returned no usable events in this analysis (instance initialization failed), so scanning, banner grabbing, and local file reads/writes were never observed at runtime; those conclusions are static inferences.
2. The ELF section header table offset e_shoff=0x292848 exceeds the file length, so build tooling could not parse the section table and decompilation returned 0 functions; function boundaries were inferred from disassembly and import call sites, and individual call attributions may be wrong.
3. The 693,352 trailing bytes are appended data not mapped by any PT_LOAD, entropy ~5.33, ~20% printable characters, containing masscan help text duplicated from the main body plus a symbol-table-like structure; its origin and purpose cannot be determined statically, but no execution path exists.
4. No C2 was found, so the c2 fields are empty; if this tool is used in an attack, the actual scan targets are specified at runtime by the command line or /etc/masscan/masscan.conf and cannot be recovered from the file itself.

## Evidence index

<details>
<summary>Expand 11 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:852158bfae` | Hash and fingerprint | md5 cb983decf18a51a8b182c5e71207e31b, sha256 matches the header, size 1,245,184 bytes |
| `ref:308071a72c` | ELF structure parse | ELF64 x86-64 DYN, entry 0x9dc0, depends on libm/libdl/libpthread/libc, section headers out of bounds (shdr_oob @0x292848) |
| `ref:6c6941d8fc` | elf.sections | Section table empty; PT_LOAD file content ends at 0x86b98, RW segment memsz 0x10c460 |
| `ref:7c5cae8e8a` | elf.imports | Dynamic dependencies and import surface; no process or injection symbols such as execve/fork/ptrace |
| `ref:efb7e34630` | scan.entropy | Whole-file entropy 6.011, below the packing threshold; only anomaly is the missing section table |
| `ref:55600cbe5c` | String extraction | 3104 ASCII strings, including masscan version/help text, no flags/C2 |
| `ref:13fc81bf85` | String extraction | Long-string evidence: masscan help, masscan/1.1, banner templates and config-option text |
| `ref:e15684552f` | disasm.function | Entry 0x9dc0 is _start, passes main(0x8ce0) to __libc_start_main |
| `ref:942a47d1a5` | decompile.function | Because the section table is corrupted, decompilation returned 0 functions; disassembly must be treated as authoritative |
| `ref:2e27a34bea` | evidence.record | Script analysis: trailing 693,352 bytes unmapped, no second ELF/archive/script payload |
| `ref:f0c6587a24` | evidence.record | Script analysis: 99 PLT stubs resolved, system used only for addr2line, connect is for banner grabbing, no exec-family imports |

</details>

---

_The sample in this report is not public; IOCs are defanged; for security research only._
