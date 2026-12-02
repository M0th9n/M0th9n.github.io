---
title: "Malware Sample Analysis: XorDDoS (ELF · elf · 056fffc6)"
published: 2026-11-29
draft: false
description: "Malicious (confidence medium): XorDDoS · dropper/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["XorDDoS","dropper","loader","ELF"]
family: "XorDDoS"
behaviors: ["dropper","loader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis (Linux sample) + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-XorDDoS-056fffc6"
---

> [!WARNING]
> **Verdict: malicious** · Family **XorDDoS** (doubtful) · Confidence **medium**
> 
> Aliases: Linux.Xor.DDoS, Xor.DDoS, AES.DDoS, Xorddos
> 
> The sample is a small ARM32 ELF downloader/loader. main first uses /tmp/log_de.log as a single-instance marker, then resolves the hardcoded 110[.]173[.]53[.]101:80 and opens a TCP connection, retrying every 10 seconds indefinitely on failure; once connected it sends an HTTP GET check-in request carrying a User-Agent disguised as Windows Firefox, reads the response headers byte by byte, then creates an anonymous file in memory via memfd_create, decrypts the downloaded content with XOR 0x99, and finally executes filelessly as [kworker/0:2] via fexecve. Actual execution in the hardened isolated instance observed C2 connection attempts (ENETUNREACH) and 10-second retries; due to network isolation, no successful session or second-stage payload was obtained.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **XorDDoS** · aliases Linux.Xor.DDoS, Xor.DDoS, AES.DDoS, Xorddos · _doubtful_ |
| Confidence | **medium** |
| Behavior class | dropper · loader |
| Difficulty | medium |
| First seen | 2026-11-29 02:10:18 |
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Check single-instance marker</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1070</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Parse hardcoded C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Connect C2, endless retry</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Send HTTP check-in request</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Parse response, fetch payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f` |
| MD5 | _Not recorded_ |
| Size | 7,628 bytes (7.4 KB) |
| Type | ELF · `elf` |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence; **6** are statically available and **2** were obtained through dynamic analysis.

### 1. Check single-instance marker

`T1070` · Confidence **high** · Dynamic

On startup it calls access("/tmp/log_de.log", F_OK); if the marker file already exists it simply exits with exit(0), avoiding repeat runs on the same host.

> **Evidence**: 0x106b2 loads 0x1098c ("/tmp/log_de.log"), 0x106b6 blx access, 0x106ba cbnz, 0x106bc blx exit; dynamic syscall trace: access("/tmp/log_de.log", F_OK) = -1 ENOENT
> 
> **Source**: `ref:dc68cef0ec` · `ref:83877e71ed`

### 2. Parse hardcoded C2

`T1071.001` · Confidence **high** · Static

It reads the C2 address string 110[.]173[.]53[.]101 and the network-byte-order port 80 from the read-only data segment; it resolves with gethostbyname first and falls back to inet_addr on failure.

> **Evidence**: the literal at 0x10838 points to the IP string at 0x1099f; the halfword 0x5000 at 0x1099c becomes port 80 after byte swap; 0x106dc blx gethostbyname, 0x106e4 blx inet_addr
> 
> **Source**: `ref:163ab3502f` · `ref:ac3701a8a7` · `ref:dc68cef0ec`

### 3. Connect back to C2 with infinite retries

`T1095` · Confidence **high** · Dynamic

After socket(AF_INET, SOCK_STREAM, 0) it sets setsockopt(SOL_TCP, TCP_SYNCNT, 10) and connects to 110[.]173[.]53[.]101:80; when connect returns -1 it calls sleep(10) and retries indefinitely.

> **Evidence**: 0x106fa blx socket(2,1,0); 0x10712 blx setsockopt(...,6,7,&10,4); 0x1071c blx connect; 0x10722 bne; 0x10726 blx sleep(10). Dynamic syscall trace: connect(... sin_port=htons(80), 110[.]173[.]53[.]101) = -1 ENETUNREACH, followed by a 10s clock_nanosleep loop
> 
> **Source**: `ref:dc68cef0ec` · `ref:83877e71ed` · `ref:fccb04b017`

### 4. Send HTTP check-in request

`T1071.001` · Confidence **high** · Static

After the connection succeeds, sprintf builds "GET /?a=a32&h=&t=ws_&p=80 HTTP/1.1" with Host: <IP>:80 and a User-Agent disguised as Windows Firefox, then sends the check-in/registration request with send.

> **Evidence**: 0x10750 blx sprintf, format string at 0x109c0; arguments include 0x10a43 "a32", 0x10a47 "ws_"; 0x1075e blx send(fd,buf,0x400,0)
> 
> **Source**: `ref:163ab3502f` · `ref:ac3701a8a7` · `ref:dc68cef0ec`

### 5. Parse response and fetch payload

`T1105` · Confidence **high** · Static

It reads the response byte by byte with recv(fd, buf, 1, 0); once the terminating \r\n\r\n of the response headers is detected, the following bytes are treated as the payload to execute.

> **Evidence**: 0x10776 blx recv(fd,r7,1,0); 0x10780-0x1079e compares 0x0a/0x0d to detect \r\n\r\n; payload handling starts at 0x107a4
> 
> **Source**: `ref:dc68cef0ec`

### 6. Stage payload in an in-memory file

`T1620` · Confidence **high** · Static

It calls syscall 385 (memfd_create, "a", MFD_CLOEXEC) to create an anonymous file in kernel memory and writes the decrypted payload into it, avoiding any disk footprint.

> **Evidence**: 0x107a4 movw r0,#0x181(=385=memfd_create); 0x107a8 r1 points to 0x10a4b "a"; 0x107aa r2=1; 0x107ac blx syscall; 0x107e0 blx write(memfd,buf,len)
> 
> **Source**: `ref:dc68cef0ec` · `ref:ac3701a8a7`

### 7. XOR-decrypt the downloaded payload

`T1140` · Confidence **high** · Static

Each received payload byte is XORed with 0x99 before being written to the in-memory file; this is single-byte XOR obfuscation, not strong encryption.

> **Evidence**: 0x107ce eor r1,r1,#0x99; 0x107d2 strb r1,[r3],#1; loops over the length returned by recv
> 
> **Source**: `ref:dc68cef0ec`

### 8. Disguise as a thread and execute in memory

`T1036.005` · Confidence **high** · Static

It executes the payload via fexecve(memfd) with argv={"[kworker/0:2]", NULL} and the current environment variables, and sets the CWD environment variable to the original program's realpath to masquerade as a kernel worker thread.

> **Evidence**: 0x107fe blx realpath(argv[0],buf); 0x1080a blx setenv("CWD",buf,1); 0x10814 stores "[kworker/0:2]"; 0x1081e blx fexecve(memfd,argv,environ)
> 
> **Source**: `ref:dc68cef0ec` · `ref:163ab3502f`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's response and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://110[.]173[.]53[.]101/` | 80 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `/tmp/log_de.log`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `110[.]173[.]53[.]101` | Yes | Static |
| `c2_port` | `80` | Yes | Static |
| `c2_uri` | `/?a=%s&h=%s&t=%s&p=%d` | Yes | Static |
| `http_get_template` | `GET /?a=%s&h=%s&t=%s&p=%d HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0\r\n\r\n` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0` | No | Static |
| `arch_tag` | `a32` | No | Static |
| `platform_tag` | `ws_` | No | Static |
| `single_instance_marker` | `/tmp/log_de.log` | Yes | Static |
| `memfd_name` | `a` | No | Static |
| `encryption_algo` | `single-byte XOR key 0x99` | Yes | Static |
| `disguise_process_name` | `[kworker/0:2]` | No | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- Do not claim a successful C2 connection or retrieval of a second-stage payload: in the dynamic environment connect returned ENETUNREACH, no successful session appeared, and no payload was recovered.
- Do not describe XOR 0x99 as strong encryption: it is only lightweight obfuscation in the payload-transfer stage.
- Do not classify this sample as ransomware or a stealer: there is no file encryption, credential collection, or data exfiltration logic in the code.
- Do not treat it as a complete DDoS botnet in itself: this sample only implements check-in and download-and-execute, and no attack command handling or traffic-generation behavior was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis (Linux sample) + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic environment is forcibly offline and every connect returned ENETUNREACH, so no C2 session could be established; the C2 is therefore marked static and left as pending_dynamic_verify.
2. The decrypted second-stage sample could not be recovered; the memfd_create, XOR 0x99, and fexecve execution chain is inferred from static decompilation only and has not been runtime-verified.
3. Family attribution lacks independent corroboration from vendor engines, YARA rules, or a successful session; it is filled in only as a candidate and marked as uncertain.
4. The sample is ARM32, and actual execution was performed through an instruction-set emulation layer, which may differ from real ARM devices in syscall details.
5. The sample uses access("/tmp/log_de.log") as its single-instance check; that file did not exist in this analysis environment, so the behavior path was the first-run branch.

## Evidence Index

<details>
<summary>Expand 6 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted key strings including the C2 IP, HTTP GET template, disguised UA, [kworker/0:2], and /tmp/log_de.log |
| `ev-000002` | emu.qemu | ARM emulated execution timed out (exit 124) with no output, consistent with a hang retrying after connection failure |
| `ev-000003` | dyn.exec | Real execution in the hardened isolated instance (arm via instruction-set emulation), timed out with exit 124 |
| `ref:fe345280c7` | dyn.trace | Syscall trace captured access/socket/setsockopt/connect and the 10-second retry sequence |
| `ref:3f655ad8d3` | ELF structure parsing | Confirmed ELF32 little-endian ARM, dynamically linked libc, and symbols such as main |
| `ref:dc68cef0ec` | manual.thumb_disasm | Manual Thumb disassembly reconstructed the full main logic and PLT call relationships |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
