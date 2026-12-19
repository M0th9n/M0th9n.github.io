---
title: "Malware Sample Analysis: ARM32 connect-back stager (ELF · elf · 6c6f0904)"
listTitle: "ARM32 connect-back stager · 6c6f0904"
published: 2026-12-18
draft: false
description: "Malicious (confidence: low): ARM32 connect-back stager · backdoor · difficulty easy · dynamic sandbox + static decompilation"
tags: ["ARM32 connect-back stager", "backdoor", "ELF"]
family: "ARM32 connect-back stager"
behaviors: ["backdoor"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-18-ARM32-connect-back-stager-6c6f0904"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ARM32 connect-back stager** (uncertain) · Confidence **low**
> 
> The sample is a 480-byte ARM32 ELF whose entry 0x10054 contains only network logic: it creates an AF_INET/SOCK_STREAM socket via socketcall, initiates a TCP connection to the hardcoded 183.105.117[.]16:40029, then loops receiving remote data and outputs it to stdout via write(1, buf, n). Both disassembly and runtime syscall tracing confirm its outbound connection attempt, and the code contains no legitimate functionality for business, installation, or user interaction, so it is judged a malicious backdoor-type connect component.

## Overview

| Item | Content |
|:--|:--|
| Family | **ARM32 connect-back stager** · _uncertain_ |
| Confidence | **low** |
| Behavior | backdoor |
| Difficulty | easy |
| First seen | 2026-12-17 06:12:32 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6c6f0904e48acb059fb3f22ef9aca61e9d48ebdaf7dda4e1dc8f3c41d6b926a0/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Create raw TCP socket</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Load hardcoded C2 address</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Connect to hardcoded C2 node</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Receive C2 data into stack buffer</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write received data to stdout</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `6c6f0904e48acb059fb3f22ef9aca61e9d48ebdaf7dda4e1dc8f3c41d6b926a0` |
| MD5 | _Not recorded_ |
| Size | 480 bytes |
| Type | ELF · `elf` |
| TLSH | `T182F020F85BD45E57D9F831BDD46D43712B02C755D55BF797D01440180C03064AF5E690` |

## Behavior Analysis

In total **5** behaviors, each tied to evidence; **2** are statically derivable and **3** were obtained through dynamic analysis.

### 1. Create raw TCP socket

`T1095` · Confidence **high** · Dynamic

At entry 0x10054 it creates a TCP socket via the legacy socketcall (SYS_SOCKET=1) with AF_INET, SOCK_STREAM, and IPPROTO_TCP, and stores the descriptor in r6.

> **Evidence**: 0x10054-0x1006c mov r0,#1 / mov r1,sp / svc #0x900066; dynamic trace socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)=3
> 
> **Source**: `ref:6e1e349d7b` · `ev-000011`

### 2. Load hardcoded C2 address

`T1095` · Confidence **high** · Static

0x10078 loads the sockaddr_in structure at 0x100f0 (AF_INET, port 40029, address 183.105.117[.]16) via PC-relative addressing, and uses 16 bytes as the length argument for connect.

> **Evidence**: 0x10078 add r1, pc, #0x70; 0x100f0 bytes 02 00 9c 5d b7 69 75 10 (htons(40029), 183.105.117[.]16)
> 
> **Source**: `ref:6e1e349d7b` · `ref:750ade7fcd`

### 3. Connect to hardcoded C2 node

`T1095` · Confidence **high** · Dynamic

0x10084-0x10098 initiates a TCP connection to 183.105.117[.]16:40029 via socketcall (SYS_CONNECT=3); during this run it returned ENETUNREACH due to network isolation and no session was completed.

> **Evidence**: 0x10098 svc #0x900066; dynamic trace connect(3, {AF_INET, htons(40029), 183.105.117[.]16}, 16) = -1 ENETUNREACH
> 
> **Source**: `ref:6e1e349d7b` · `ev-000012` · `ref:cdab2911bc`

### 4. Receive C2 data into stack buffer

`T1071` · Confidence **high** · Dynamic

0x100a0-0x100bc loops calling socketcall (SYS_RECV=10), reading up to 300 bytes with the MSG_WAITALL flag into a 0x13c-byte stack buffer, and accumulates the total received length in r5.

> **Evidence**: 0x100a0-0x100b0 push {r0-r3}; mov r0,#0xa; svc #0x900066; dynamic trace recvfrom(3, buf, 300, MSG_WAITALL) = -1 ENOTCONN
> 
> **Source**: `ref:6e1e349d7b` · `ref:cdab2911bc`

### 5. Write received data to stdout

`T1105` · Confidence **medium** · Static

0x100c0-0x100d8, when the received length is greater than 0, calls write(1, buf, n) to write the received data as-is to stdout and then jumps back to the receive loop, forming a one-way data pipe from C2 to stdout; when the received length is ≤0, it restores the stack at 0x100e0-0x100ec and exits.

> **Evidence**: 0x100cc 040090ef svc #0x900004 (write); 0x100d8 eaffffea b 0x1009c; 0x100ec 000000ef svc #0 (exit)
> 
> **Source**: `ref:6e1e349d7b`


## IOC (Defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: The above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `183.105.117[.]16` | 40029 | c2 | Static | ⏳ Not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `183.105.117[.]16` | Yes | Static |
| `c2_port` | `40029` | Yes | Static |
| `c2_protocol` | `tcp` | Yes | Static |
| `c2_uri` | `tcp://183.105.117[.]16:40029` | Yes | Static |
| `recv_buffer_size` | `300` | No | Static |
| `recv_flags` | `MSG_WAITALL (0x100)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `183.105.117[.]16` (port 40029); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above are draft remediation recommendations based on this report's evidence; blocking/alerting rules should be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not claim that a C2 session was successfully established or that remote payloads were received or executed: during the run window connect returned ENETUNREACH and recv returned ENOTCONN.
- Do not claim that the sample has file drop, persistence, privilege escalation, or self-propagation capabilities: the code contains no corresponding system calls such as open/exec/fork/ptrace.
- Do not assert that it belongs to a specific malware family: the sample has no strings, symbols, or known family markers.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacked | No |

**Limitations and items to verify**

1. The runtime environment is network-isolated; connect returned ENETUNREACH, so C2 session content, delivered data, or subsequent payload behavior could not be observed.
2. Although the C2 address was visible in the runtime syscall trace, no complete request/response session was formed, so it is marked static per the criteria with pending_dynamic_verify=true.
3. The sample has no symbols or readable strings and is extremely small, so it cannot be reliably attributed to a specific malware family, and the ATT&CK technique mapping granularity is limited.
4. Dynamic execution was performed via ARM user-mode emulation; system calls appear in the legacy socketcall ABI, and equivalence with native ARM kernel behavior was not verified item by item.

## Evidence Index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:a5b9596bde` | ELF structure parsing | ELF32 little-endian ARM EXEC, 480 bytes, entry 0x10054, single R-X LOAD, no imports, no symbols. |
| `ref:6e1e349d7b` | disasm.function | Disassembly from entry 0x10054: socketcall creates socket, loads 0x100f0 sockaddr_in, connect, loop recv/write, exit. |
| `ref:750ade7fcd` | disasm.bytes | Raw disassembly re-check of the 164-byte .text confirms socket/connect/recv/write syscall sequence and immediates. |
| `ref:be29dcf972` | String extraction | Only 5 ASCII strings (aeabi, Cortex-A5, section names), no flags, no URL/hint strings. |
| `ref:765844283f` | Hashing and fingerprinting | md5=621eaac9d3ef3a4e82d80033e92069e0, sha1=4e6000024c0f2c34d7de52763d80dc3865431305, sha256 matches the task statement. |
| `ref:28ab9f0c1c` | scan.entropy | Overall entropy 3.945, .text entropy 4.805, no packing/encryption found. |
| `ref:3f33d5474c` | elf.sections | LOAD segment R-X; .text 164 bytes, plus .ARM.attributes and .shstrtab. |
| `ref:6f48e2d790` | unpack.detect | Sample is ELF; PE unpacking detection not applicable, no packer characteristics. |
| `ev-000002` | dyn.exec | Isolated environment execution without tracer, exit=0, no stdout/stderr, no file changes or leftover processes. |
| `ev-000003` | emu.qemu | ARM user-mode emulation execution exit=0, no output. |
| `ev-000011` | dyn.trace.strace | Dynamic syscall trace observed socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)=3. |
| `ev-000012` | dyn.trace.strace | Dynamic syscall trace observed connect(3, {AF_INET, htons(40029), 183.105.117[.]16}, 16)=-1 ENETUNREACH. |
| `ref:cdab2911bc` | dyn.trace.strace | Full call sequence confirms socket→connect(ENETUNREACH)→recvfrom(MSG_WAITALL, ENOTCONN)→exit_group(0). |
| `dynamic_plan:6c6f0904` | PE structure parsing | Pure-byte pre-check type elf, recommended tier wsl_hardened, anti-debug grading none |

</details>

---

_This report's sample is not public; IOCs have been defanged and are for security research only._
