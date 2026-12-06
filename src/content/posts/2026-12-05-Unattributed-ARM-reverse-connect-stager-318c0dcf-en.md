---
title: "Malware Sample Analysis: Unattributed ARM reverse-connect stager (ELF · elf · 318c0dcf)"
listTitle: "backdoor/implant · 318c0dcf"
published: 2026-12-05
draft: false
description: "Malicious (low confidence): Unattributed ARM reverse-connect stager · backdoor/implant · difficulty easy · dynamic sandbox + static decompilation"
tags: ["backdoor", "implant", "ELF"]
behaviors: ["backdoor", "implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-05-Unattributed-ARM-reverse-connect-stager-318c0dcf"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed ARM reverse-connect stager** (doubtful) · Confidence **low**
> 
> Aliases: ARM socketcall reverse-shell shellcode, ARM OABI reverse-connect stager
> 
> The sample is a mere 480-byte ARM 32-bit ELF; its entry point immediately executes socket/connect to call back to the hardcoded public address 58.227.227[.]64:27900, then enters a recv loop and writes received data to standard output. During dynamic execution, the socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), connect(58.227.227[.]64:27900) and recvfrom(300, MSG_WAITALL) system calls were directly observed; because the analysis network was isolated, connect returned ENETUNREACH and recvfrom returned ENOTCONN. The actively calling-back code path and system call sequence already constitute clear malicious backdoor/implant behavior, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed ARM reverse-connect stager** · aliases ARM socketcall reverse-shell shellcode, ARM OABI reverse-connect stager · _doubtful_ |
| Confidence | **low** |
| Behavior class | backdoor · implant |
| Difficulty | easy |
| First seen | 2026-12-03 10:52:38 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/318c0dcfd997f9a5149df6fdcb75f24dd4a6dd9247b4befb44be55d989306dd9/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Establish TCP callback</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Loop-receive remote data</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Hardcoded C2 endpoint</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Direct kernel syscalls</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write data to stdout</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `318c0dcfd997f9a5149df6fdcb75f24dd4a6dd9247b4befb44be55d989306dd9` |
| MD5 | _not recorded_ |
| Size | 480 bytes |
| Type | ELF · `elf` |
| TLSH | `T1B1F020F85BC45E67E9F421BDD46D43712702CB55D55BF797D01444180C03064AF5E690` |

## Behavior Analysis

There are **6** behaviors in total, each backed by evidence; **4** are available statically and **2** were obtained through dynamic analysis.

### 1. Establish TCP callback

`T1095` · Confidence **high** · Dynamic

The entry point creates an AF_INET/SOCK_STREAM/IPPROTO_TCP socket and immediately connects to the hardcoded address 58.227.227[.]64:27900. Dynamic execution observed socket returning fd=3 and connect pointing to that address; because of network isolation, connect returned ENETUNREACH.

> **Evidence**: 0x10054 socketcall(1) creates the socket; 0x10084 socketcall(3) connects the sockaddr_in at 0x100F0; dynamic events socket/connect point to 58.227.227[.]64:27900
> 
> **Source**: `ev-000011` · `ev-000012` · `ref:aeb5de04ba`

### 2. Loop-receive remote data

`T1105` · Confidence **high** · Dynamic

After connecting, it reads up to 300 bytes in a recv loop (flags=0x100, MSG_WAITALL), adding the accumulated length to r5 each time, and jumps to the exit branch on EOF or error. Dynamic execution observed recvfrom(fd=3, buf, 300, MSG_WAITALL), which returned ENOTCONN because no connection was established.

> **Evidence**: 0x1009c-0x100dc recv loop (push 4 arguments, socketcall(0xa), add r5,r5,r0, cmp r0,#0, ble exit); dynamic event recvfrom(3, ..., 300, MSG_WAITALL) = ENOTCONN
> 
> **Source**: `ref:8071a24311` · `ref:a72a906f51`

### 3. Hardcoded C2 endpoint

`T1095` · Confidence **high** · Static

At file offset 0xF0 (RVA 0xF0, VA 0x100F0) a sockaddr_in is embedded: sin_family=AF_INET(0x0002), sin_port=0x6CFC(27900), sin_addr=58.227.227[.]64; add r1, pc, #0x70 at 0x10078 points exactly to this structure.

> **Evidence**: offset 0xF0 bytes 02 00 6c fc 3a e3 e3 40; 0x10078 add r1,pc,#0x70; the dynamic connect target matches the static parse
> 
> **Source**: `ref:a0620cc219` · `ref:e3c452db56`

### 4. Direct kernel syscalls

`T1106` · Confidence **high** · Static

Without relying on libc or dynamic imports, everything is done through ARM trap instructions: svc #0x900066 (low 24 bits 0x66=102, old-ABI socketcall), svc #0x900004 (write, syscall 4), mov r7,#1 + svc #0 (exit).

> **Evidence**: 0x1006C/0x1008C/0x100B8 are ef900066; 0x100D8 is ef900004; 0x100E8-0x100EC are mov r7,#1; svc #0
> 
> **Source**: `ref:a72a906f51` · `ref:aeb5de04ba`

### 5. Write data to stdout

`T1105` · Confidence **high** · Static

It writes the remote data in the recv buffer to standard output (fd=1) with write(1, buf, n), without writing it to disk or executing it; this branch only triggers after data is successfully received.

> **Evidence**: 0x100CC-0x100DC mov r2,r0; mov r0,#1; mov r1,r4; svc #0x900004; b 0x1009c (returns to the receive loop after writing stdout)
> 
> **Source**: `ref:a72a906f51`

### 6. Minimal ELF with no imports

`T1027` · Confidence **high** · Static

The file is 480 bytes with a single R-X LOAD segment (filesz/memsz=248), no PT_INTERP, no DT_NEEDED, no symbol table and no dynamic imports; it contains only .text (164 bytes) and .ARM.attributes/.shstrtab, making it a bare shellcode carrier that can be dropped directly as a payload.

> **Evidence**: ELF32 ARM EXEC, entry=0x10054, 1 LOAD, import_count=0, symbol_count=0; strings only aeabi/Cortex-A5/.shstrtab/.text/.ARM.attributes
> 
> **Source**: `ref:e3c452db56` · `ref:28a42942fb` · `ref:cb3fff4eca` · `ev-000001`


## IOC (defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "dynamic observation" column indicates whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses come from static analysis, and no successful connection or session was observed under the analysis environment's network isolation; the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `58[.]227[.]227[.]64:27900` | 27900 | c2 | static | ⏳ not observed |

### Host

- **No host IOC was recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `58[.]227[.]227[.]64` | Yes | Static |
| `c2_port` | `27900` | Yes | Static |
| `protocol` | `raw TCP (ARM OABI socketcall)` | Yes | Static |
| `recv_buffer_size` | `300` | No | Static |
| `output` | `stdout` | No | Static |
| `encryption_algo` | `none` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `58[.]227[.]227[.]64:27900` (port 27900); use DNS/proxy logs to trace historical resolutions and connections to the same target.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not treat it as a downloader/dropper: the code does not write received content to disk or execute a second stage, only writing to standard output; it is a callback implant/delivery channel rather than a complete download-and-execute tool.
- Do not report it as a stealer/ransomware: the sample has no file-system, credential or encryption-related calls, only socket/connect/recv/write/exit.
- Do not assert that the C2 has successfully communicated: under the isolated network, connect returned ENETUNREACH and recvfrom returned ENOTCONN, and no session was established and no remote data was received.
- Do not attribute it to known families such as Mirai: the sample uses the old-ABI socketcall and has no family strings, configuration or signature evidence.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. Only a connect attempt returning ENETUNREACH was observed for C2; no session was established and no response was received, so per the rules the C2 and configuration are marked static + pending_dynamic_verify.
2. The success branch that writes received data to stdout was not triggered dynamically (no peer, no data); this behavior was confirmed by disassembly.
3. The sample has no strings, configuration, signatures or family constants, so family attribution is uncertain and only a descriptive candidate name can be given.
4. The sample is ARM architecture, and dynamic analysis was performed via user-mode instruction emulation (with real kernel system calls), not a native ARM hardware/firmware environment.
5. No file drops, persistence, privilege escalation or lateral movement were observed; this sample appears to be only a callback channel/payload carrier.

## Evidence Index

<details>
<summary>Expand 13 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:e3c452db56` | ELF structure parsing | ELF32 ARM EXEC, entry 0x10054, single LOAD(R-X), no interp/needed/symbols |
| `ref:28a42942fb` | elf.sections | .text RVA 0x54 size 164, .ARM.attributes, .shstrtab; no other sections |
| `ref:cb3fff4eca` | elf.imports | No PT_INTERP, no DT_NEEDED, import_count=0 |
| `ref:7cd9e6b2b5` | Hashing and fingerprinting | md5 c0aed2dea90ba7d471f998b3fa994748 / sha256 318c0dcf...; size=480 |
| `ev-000001` | String extraction | Only 5 ASCII strings: aeabi, Cortex-A5, .shstrtab, .text, .ARM.attributes; no flag/URL |
| `ref:aeb5de04ba` | disasm.function | 42 instructions from entry 0x10054: socketcall creates socket/connect, recv loop, write, exit |
| `ref:a72a906f51` | disasm.bytes | Disassembled 160 bytes of .text with base 0x10054, confirming svc #0x900066/0x900004/0 and branch targets |
| `ref:b1a04d12d0` | cfg.function | 3 basic blocks: 0x54-0xC7 main flow, 0xCC-0xDB stdout write, 0xE0-0xF7 exit; no call |
| `ref:a0620cc219` | addr.translate | File offset 0xF0 => RVA 0xF0 => VA 0x100F0, inside the LOAD segment, i.e. the embedded sockaddr_in |
| `ev-000002` | emu.qemu | ARM user-mode execution exit=0, no stdout/stderr, network isolated |
| `ev-000011` | dyn.trace.strace | Dynamic event socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3 |
| `ev-000012` | dyn.trace.strace | Dynamic event connect(3, {AF_INET, htons(27900), 58.227.227[.]64}, 16) = -1 ENETUNREACH |
| `ref:8071a24311` | dyn.trace.strace | Complete system call sequence including recvfrom(3, ..., 300, MSG_WAITALL)=ENOTCONN and exit_group(0) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
