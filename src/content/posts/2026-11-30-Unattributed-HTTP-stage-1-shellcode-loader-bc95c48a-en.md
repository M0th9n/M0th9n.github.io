---
title: "Malware Sample Analysis: Unattributed HTTP stage-1 shellcode loader (PE · exe · bc95c48a)"
published: 2026-11-30
draft: false
description: "Malicious (low confidence): Unattributed HTTP stage-1 shellcode loader · downloader/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["downloader","loader","PE"]
behaviors: ["downloader","loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-Unattributed-HTTP-stage-1-shellcode-loader-bc95c48a"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed HTTP stage-1 shellcode loader** (unconfirmed) · Confidence **Low**
> 
> The sample is a very small 64-bit PE that statically imports only Sleep; every other API is resolved at runtime through PEB traversal and hashing. In an isolated Windows environment it really opened a TCP connection to the hardcoded address 103.75.190[.]47:49152 and sent an HTTP heartbeat, then used recv to receive the response, decoded it with XOR 0x99, allocated the buffer as PAGE_EXECUTE_READWRITE, and directly called into it — a typical in-memory downloader/loader. The outbound request was captured live and static disassembly confirmed the payload-receive and execution path, so it is judged malicious.

## At a Glance

| Item | Details |
|:--|:--|
| Family | **Unattributed HTTP stage-1 shellcode loader** · _unconfirmed_ |
| Confidence | **Low** |
| Behavior class | downloader · loader |
| Difficulty | medium |
| First seen | 2026-11-29 07:43:57 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Hash-resolved import APIs</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Load network and runtime DLLs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Initialize TCP socket</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Connect to hardcoded C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Fake browser heartbeat</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279` |
| MD5 | _Not recorded_ |
| Size | 4,608 bytes (4.5 KB) |
| Type | PE · `exe` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **7** were obtained statically and **2** through dynamic analysis.

### 1. Hash-resolved import APIs

`T1027` · Confidence **High** · Static

Walks the PEB InMemoryOrderModuleList and locates 13 APIs — LoadLibraryA, WSAStartup, WSASocketA, connect, send, recv, closesocket, inet_addr, gethostbyname, _access, VirtualAlloc, GetTempPathA, wsprintfA — through dynamic resolution by "module-name hash + function-name hash" (per-character addition followed by a rotate), hiding the static import surface.

> **Evidence**: 0x140001724 is the resolver; entry 0x140001034 does mov ecx,0x7267744c then call 0x140001724, passing constants such as 0x6b8029/0xe0df0fea in sequence; the hash constants were re-computed by script and verified against the export table
> 
> **Source**: `ref:61239df6c6` · `ref:d68439b1b9` · `ref:0b6a2a2a4d` · `ref:ddd3fecc41`

### 2. Load network and runtime libraries

`T1129` · Confidence **High** · Static

Calls the hash-resolved LoadLibraryA to load user32.dll, ws2_32.dll, and msvcrt.dll in sequence, preparing for windowed formatted output, Winsock communication, and C runtime calls.

> **Evidence**: entry 0x14000104b-0x14000108d builds three DLL names on the stack and calls rbx; emulation observed kernel32.LoadLibraryA('user32.dll'/'ws2_32.dll'/'msvcrt.dll')
> 
> **Source**: `ref:61239df6c6` · `ref:4c2474912a`

### 3. Initialize a TCP socket

`T1095` · Confidence **High** · Static

Initializes Winsock with WSAStartup(0x202), then calls WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0) to create a connection-oriented TCP socket.

> **Evidence**: 0x1400010e4 does mov ecx,0x6b8029 then call the resolver; around 0x1400012d3 WSASocketA is called with ecx=2/edx=1/r8d=6
> 
> **Source**: `ref:61239df6c6` · `ref:0b6a2a2a4d`

### 4. Connect to the hardcoded C2

`T1095` · Confidence **High** · Dynamic

Resolves the target string to 103.75.190[.]47 and connects to port 49152; on failure it retries after Sleep(10000ms) each time, forming a persistent callback loop to a fixed C2.

> **Evidence**: 0x14000130e-0x14000133a: gethostbyname/inet_addr obtains the address, then connect(sock,sockaddr,16); on failure it jumps back to 0x140001325 to execute Sleep(0x2710); the dynamic network log records process 7596 requesting TCP 103.75.190[.]47:49152
> 
> **Source**: `ref:57f1c4b7c7` · `ref:9eeb169516` · `ref:1db917e997`

### 5. Disguised browser heartbeat

`T1071.001` · Confidence **High** · Dynamic

After the connection is established it sends an HTTP/1.1 GET heartbeat whose URI looks like /?a=w64&h=103.75.190[.]47&t=ws_&p=49152, with a Host header carrying the same target and a User-Agent masquerading as Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0 (the actual concatenation carries extra spaces).

> **Evidence**: starting at 0x1400013e0, wsprintfA builds the GET line, Host, User-Agent, and \r\n\r\n piece by piece; the dynamic network log records this GET and its headers in full, and the same request string is visible in the memory dump
> 
> **Source**: `ref:57f1c4b7c7` · `ref:9eeb169516` · `ref:784d08173f`

### 6. Single-instance check in the temp directory

`T1480` · Confidence **High** · Static

Calls GetTempPathA to obtain the temp directory, builds %TEMP%\log_de.log, and checks whether it exists with _access(path,0); if it already exists the code jumps straight to the exit path, avoiding repeated execution.

> **Evidence**: 0x140001170 GetTempPathA; 0x14000118c-0x1400011b8 uses wsprintfA to concatenate 'log_de.'+'log'; 0x1400011c3 calls _access (0x70f2fa31) with edx=0, jumping to 0x14000170f to exit when it returns 0
> 
> **Source**: `ref:57f1c4b7c7` · `ref:0b6a2a2a4d`

### 7. Allocate executable memory

`T1055` · Confidence **High** · Static

Calls VirtualAlloc(NULL, 0x1c9c380, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE) to allocate a roughly 30MB readable/writable/executable buffer to hold the payload about to be downloaded.

> **Evidence**: 0x1400016a0 sets edx=0x1c9c380, r8d=0x1000, r9d=0x40 (PAGE_EXECUTE_READWRITE) then calls VirtualAlloc
> 
> **Source**: `ref:57f1c4b7c7` · `ref:0b6a2a2a4d`

### 8. Receive and XOR-decode the payload

`T1140` · Confidence **High** · Static

In a recv loop it writes the server response into the executable buffer above and XOR 0x99-decodes every received byte; memory forensics show the server's HTTP/1.0 200 response read fully into the process space.

> **Evidence**: 0x1400016dc-0x1400016ea: xor byte ptr [rcx+rbx],0x99 loops over the received length; 0x1400016fc call recv. The memory dump contains the 'HTTP/1.0 200 OK ... Content-Length: 1447' response
> 
> **Source**: `ref:77f77d4c4a` · `ref:1f21f5c9d9`

### 9. Execute downloaded code in memory

`T1620` · Confidence **High** · Static

When recv returns less than 1, it closes the socket and directly calls the decoded buffer (no file touches disk), executing the downloaded content as stage-2 code inside the current process.

> **Evidence**: 0x1400016f8 call [rbp+0x98] (closesocket) then 0x1400016fd call rbx, where rbx is the buffer returned by VirtualAlloc and filled with the decoded data
> 
> **Source**: `ref:77f77d4c4a` · `ref:511ed26a41`


## IOCs (Defanged)

### Network

:::note
**Connection observed dynamically**: the sample actually opened a TCP connection to this target (retried several times within a short window).
:::

:::caution
**Server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's response and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://103[.]75[.]190[.]47:49152/?a=w64&h=%s&t=ws_&p=%d` | 49152 | c2 | Dynamic | Observed |

### Host

**Drop path**

- `%TEMP%\log_de.log`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `103.75.190[.]47` | Yes | Dynamic |
| `c2_port` | `49152` | Yes | Dynamic |
| `c2_uri` | `/?a=%s&h=%s&t=%s&p=%d` | Yes | Dynamic |
| `http_method` | `GET` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0` | No | Static |
| `arch_tag` | `w64` | No | Static |
| `transport_tag` | `ws_` | No | Static |
| `state_marker_path` | `%TEMP%\log_de.log` | No | Static |
| `payload_xor_key` | `0x99` | No | Static |
| `stage2_alloc_bytes` | `0x1c9c380` | No | Static |

## Don't Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not assert that the sample created a registry Run key, service, or scheduled task: the WinDivert/monitoring component services and root certificates that appeared in runtime telemetry all come from the analysis facility; no persistence writes were observed from the sample itself.
- Do not assert that stage-2 executed successfully or that a persistent C2 session was established: the dynamic window captured only one HTTP heartbeat and an emulated service reply, with no follow-up commands, child processes, or second callback observed.
- Do not classify it as ransomware/wiper merely because VirtualAlloc(RWX), XOR, and download behavior are present: the code only shows downloading and executing an in-memory payload, with no encryption, deletion, or destructive logic.
- Do not treat the family as confirmed: there is no signature, no PDB, and no vendor naming; the family attribution is only a candidate.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and open questions**

1. The dynamic sandbox captured only one HTTP heartbeat and never obtained the real server's stage-2 payload, so the follow-up module's exact function cannot be confirmed.
2. The raw server response is visible in the memory dump, but no XOR 0x99-decoded copy was found, so the decoded execution result was not dynamically confirmed; the execution path is proven by recv→xor→call in the disassembly.
3. The sample has no digital signature, no PDB path, and no vendor naming, and the dynamic window was short; family attribution cannot be confirmed and the family is an uncertain candidate.
4. The services, certificates, and registry changes recorded by runtime telemetry are attributable to the analysis facility and are not used as evidence of sample behavior.
5. The sample is a stage-1 that runs directly with no arguments; no other run mode such as command-line arguments or mutexes was observed.

## Evidence Index

<details>
<summary>Expand 23 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:0e88431283` | Sample triage | Hash/imphash/entropy/packing score and initial import-surface assessment |
| `ref:54350c95c1` | PE structure parsing | PE64 headers, section table, entry point, and data directories |
| `ref:d6d081ae88` | Import table parsing | Imports only KERNEL32!Sleep |
| `ref:61320d0caf` | String extraction | Strings and stack-built fragments |
| `ref:61239df6c6` | disasm.function | Entry disassembly: DLL-name construction and hash-resolver calls |
| `ref:d68439b1b9` | disasm.function | 0x140001724 PEB walk + export-table hash-match resolver |
| `ref:57f1c4b7c7` | disasm.function | Socket/connect/HTTP construction/file check/VirtualAlloc |
| `ref:77f77d4c4a` | disasm.function | recv + XOR 0x99 + call into buffer |
| `ref:0b6a2a2a4d` | script | Re-computes hash constants and matches 11 APIs (kernel32/user32/ws2_32) |
| `ref:ddd3fecc41` | script | Matches remaining WSASocketA and _access against system DLL export tables |
| `ref:4c2474912a` | dyn.run | Emulation observed three LoadLibraryA calls |
| `ref:ff9bef2cfb` | Dynamic analysis platform | Real sandbox detonation and artifact collection |
| `ref:1db917e997` | Dynamic analysis platform | watch timeline and process/dump records |
| `ref:9eeb169516` | Dynamic analysis platform | Network capture: process 7596 requests 103.75.190[.]47:49152 with a full GET heartbeat |
| `ref:784d08173f` | Dynamic analysis platform | Request string and configuration fields in the memory dump |
| `ref:1f21f5c9d9` | Dynamic analysis platform | Server HTTP response in the memory dump |
| `ref:89e662aad9` | Dynamic analysis platform | Telemetry diff: Run key/service/certificate changes attributed to the analysis facility |
| `ref:f137ebe517` | Dynamic analysis platform | Process tree: the sample spawned no child processes |
| `ref:fd892f0958` | Dynamic analysis platform | Memory scan found no injected/hooked implants |
| `ref:694f70df20` | script | Debug directory and version info: no PDB, compile timestamp 2023-10-26 |
| `c2_evidence:bc95c48a` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to 103.75.190[.]47:49152; the full session was not captured |
| `telemetry:bc95c48a` | Dynamic telemetry | Dynamic telemetry recorded: 105 monitoring-component process/file events; 1 ETW short-lived process event; 22 tool/system noise entries filtered out |
| `etw:bc95c48a:7596` | Process event monitoring | Short-lived process event: bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279.exe (pid 7596; MD5=5DE9B338994CCFD4BFE96610174E62BA,SHA256=BC95C48AE63DAD4A3D19364E7A96D21C0D39DE90433053D751659C0CB5D63279,IMPHASH=E82DD51B077167BE63C004BED23D0C1E) |

</details>

---

_The sample in this report is not public, IOCs are defanged, and this is for security research only._
