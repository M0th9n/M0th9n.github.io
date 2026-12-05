---
title: "Malware Sample Analysis: Win32/XOR-0x99 TCP Downloader (PE · exe · e6147455)"
listTitle: "Win32/XOR-0x99 TCP Downloader · e6147455"
published: 2026-12-04
draft: false
description: "Malicious (low confidence): Win32/XOR-0x99 TCP Downloader · downloader/loader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Win32/XOR-0x99 TCP Downloader", "downloader", "loader", "PE"]
family: "Win32/XOR-0x99 TCP Downloader"
behaviors: ["downloader", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-Win32-XOR-0x99-TCP-Downloader-e6147455"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Win32/XOR-0x99 TCP Downloader** (uncertain) · Confidence **Low**
> 
> Disassembly shows the program resolves APIs through PEB traversal and hashing; after startup it connects to the hard-coded address 119.42.148[.]186:21, XORs received data byte by byte with 0x99, writes it into PAGE_EXECUTE_READWRITE memory, and transfers execution to it — typical second-stage payload download/load behavior. In the dynamic sandbox the sample process actually initiated the above TCP connection; static and dynamic evidence agree.

## Overview

| Item | Details |
|:--|:--|
| Family | **Win32/XOR-0x99 TCP Downloader** · _uncertain_ |
| Confidence | **Low** |
| Behavior class | downloader · loader |
| Difficulty | medium |
| First seen | 2026-12-04 14:34:18 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">PEB walk + hash API resolution</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Load network libraries at runtime</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Build C2 address and port</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">TCP callback to C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Receive payload via socket</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d` |
| MD5 | _Not recorded_ |
| Size | 3,584 bytes (3.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | _Not collected_ |
| Compile time | 2023-10-26 14:42:18 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.00 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

There are **8** behaviors in total, each with attached evidence; **6** of them are statically available and **2** were obtained through dynamic analysis.

### 1. PEB walk and hash-based API resolution

`T1027` · Confidence **High** · Static

Reads the PEB through fs:[0x30], walks the Ldr module chain, and separately computes ror13 hashes of the module name (uppercased) and the export name (raw bytes), adds them, and compares the sum against built-in constants to locate APIs, avoiding exposure through the import table.

> **Evidence**: 0x40145f FUN_40145f: mov eax, fs:[0x30] → Ldr → InLoadOrderModuleList; two ror13 hash routines at 0x4013ba/0x401407; lstrlenA/lstrcatA/lstrcpyA correspond exactly to constants under module hash 0x21d0939e
> 
> **Source**: `ref:498e8001ad` · `ref:959e15beb7` · `ref:bf9cb89224` · `ref:d54a4cf638`

### 2. Runtime loading of network libraries

`T1129` · Confidence **High** · Dynamic

The program's import table contains only KERNEL32!Sleep; at runtime it then loads user32.dll, ws2_32.dll, and msvcrt.dll, and only after that does it gain window-formatting and socket capabilities.

> **Evidence**: Emulation log kernel32.LoadLibraryA("user32.dll") @0x401492; dynamic memory scan of pid 6200's module table includes ws2_32.dll, msvcrt.dll, user32.dll
> 
> **Source**: `ref:70a6412d2a` · `ref:4a6dbcc6e4` · `ref:7dc1d16b0d`

### 3. Building the C2 address and port

`T1027` · Confidence **High** · Static

Uses stack immediates with the format string "%s%s" to build the C2 address 119.42.148[.]186, and writes the sockaddr_in port field as 0x1500 (network byte order 00 15, i.e. 21).

> **Evidence**: 0x401151/0x40116b/0x401187: immediates 0x2e393131('119.'), 0x312e3234('42.1'), 0x312e3834('48.1'), 0x3638('86'); 0x4012b4: push 0x1500 stored to [esp+0x8a]
> 
> **Source**: `ref:81a8313c1f` · `ref:d54a4cf638`

### 4. Initiating TCP callback to C2

`T1095` · Confidence **High** · Dynamic

The sample process actually initiated a TCP connection to 119.42.148[.]186:21; network monitoring recorded the outbound connection and the fake network server accepted the session; system telemetry also recorded a DNS query by this process for the same address.

> **Evidence**: Network monitoring: e614…exe (pid 6200) requested TCP 119.42.148[.]186:21; then FTP session opened (connect); system event telemetry: pid 6200 Dns query QueryName=119.42.148[.]186
> 
> **Source**: `ref:7dc1d16b0d` · `ref:0a7a428ccb` · `ref:66a880d5fd`

### 5. Receiving payload over the socket

`T1105` · Confidence **Medium** · Static

Loops the receive function on the established socket with a buffer size of 0x64000, writing the received data into an executable memory region allocated afterwards.

> **Evidence**: 0x4012d3–0x40131e: call [esp+0xc0] receives data in a loop with length 0x64000; the receive function pointer comes from the hash resolution table
> 
> **Source**: `ref:af70af83a1` · `ref:d54a4cf638`

### 6. XOR-decrypting the payload

`T1140` · Confidence **High** · Static

Performs XOR 0x99 decryption on the receive buffer byte by byte, looping for the number of bytes returned by the receive function.

> **Evidence**: 0x401327: xor byte ptr [esi], 0x99; 0x40132f–0x40133b loops for the returned length
> 
> **Source**: `ref:af70af83a1` · `ref:5d42d0e91f`

### 7. Executing the payload in RWX memory

`T1620` · Confidence **High** · Static

Calls VirtualAlloc(0, 0x1C9C380, MEM_COMMIT, PAGE_EXECUTE_READWRITE) to allocate about 30 MB of readable, writable, executable memory, writes the decrypted data into it, and directly calls into it for execution.

> **Evidence**: 0x4012b9: push 0x40; push 0x1000; push 0x1c9c380; call [esp+0xc0]; 0x40135c call [pcStack_3ac]; 0x401380 call pcVar4 (allocated region)
> 
> **Source**: `ref:af70af83a1` · `ref:5d42d0e91f`

### 8. Timed sleep and connection retry

`T1497.003` · Confidence **Medium** · Static

Calls Sleep(10000) in the wait/retry path, looping at 10-second intervals to reduce behavior density and wait for network conditions.

> **Evidence**: 0x401239: push 0x2710; call dword ptr [0x402000] (Sleep); loop jumps back near 0x401231
> 
> **Source**: `ref:81a8313c1f`


## IOCs (Defanged)

### Network

> Grading note: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (retried several times within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's response and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `119.42.148[.]186:21` | 21 | download | Dynamic | Observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `119.42.148[.]186` | Yes | Static |
| `c2_port` | `21` | Yes | Static |
| `transport` | `raw TCP (connect + recv)` | Yes | Static |
| `payload_xor_key` | `0x99` | Yes | Static |
| `recv_chunk_size` | `0x64000 (409600)` | No | Static |
| `alloc_size` | `0x1C9C380 (30000000)` | Yes | Static |
| `alloc_protection` | `PAGE_EXECUTE_READWRITE (0x40)` | Yes | Static |
| `api_resolution` | `PEB walk + ror13(module name) + ror13(export name) hash lookup` | No | Static |
| `runtime_dlls` | `user32.dll; ws2_32.dll; msvcrt.dll` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `119.42.148[.]186:21` (port 21); use DNS/proxy logs to trace historical resolutions and connections to the same target.

> The above is a draft of remediation recommendations based on the evidence in this report; block/alert rules must be validated in the target environment before deployment.

## Common Misjudgments to Avoid

:::important
The following conclusions are **easy to misjudge**; please keep them in mind when citing this report.

- Do not report as ransomware/wiper/stealer: no file encryption, deletion, credential, or browser data access behavior was found.
- Do not assert that the second-stage payload was successfully downloaded and executed: the dynamic sandbox only recorded the TCP connection, no server response or downloaded data was obtained, and stage2 was not captured.
- Do not assert persistence: dynamic telemetry showed no registry writes, service/scheduled task creation, or dropped files by this sample.
- Do not assert the names of all hash-resolved APIs: except for lstrlenA/lstrcatA/lstrcpyA, which map precisely, the other function names are inferred from call signatures.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and To Be Verified**

1. The dynamic sandbox only recorded the sample process (pid 6200) initiating the TCP connection to 119.42.148[.]186:21 and its DNS query; no complete request/response or downloaded data was obtained. The C2's "download" role and payload content are static inferences, pending_dynamic_verify.
2. The payload receive, XOR 0x99 decryption, and RWX execution chain are all confirmed by disassembly, but no valid server-side data was received during the run, so the full decrypt-and-execute process could not be reproduced dynamically.
3. APIs are resolved dynamically through PEB traversal and combined "module name/export name" hashing; apart from lstrlenA/lstrcatA/lstrcpyA, which map precisely, the remaining function names are inferred from call signatures and parameters, leaving uncertainty.
4. System event telemetry did not show registry, service, scheduled task, or file writes by this sample; follow-on behavior after receiving a valid payload cannot be ruled out.
5. Stage2 was not obtained, so the final payload's functionality and impact cannot be assessed.

## Evidence Index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:aeb64c4e63` | Sample triage | sha256/imphash/section entropy/import surface triage: 3584 bytes, single import Sleep, .text entropy 6.001 |
| `ref:c04f7dda6d` | PE structure parsing | PE structure: I386, GUI subsystem, 3 sections, EP RVA 0x1000, import directory RVA 0x2114 |
| `ref:4c295adf06` | Import table parsing | Import table contains only KERNEL32.dll!Sleep, imphash e82dd51b077167be63c004bed23d0c1e |
| `ref:3ab6c33393` | String extraction | String surface contains only user/ws2_/msvc fragments and Sleep/KERNEL32.dll, no plaintext C2 |
| `ref:81a8313c1f` | disasm.function | Entry 0x401000 disassembly: string concatenation, WSAStartup/socket/connect, Sleep(10000) retry |
| `ref:959e15beb7` | unpack.antidebug | Statically identified PEB access fs:[0x30] @ RVA 0x136f |
| `ref:5d42d0e91f` | decompile.function | Entry pseudocode: VirtualAlloc(0,0x1c9c380,0x1000,0x40), XOR 0x99, call allocated region |
| `ref:498e8001ad` | decompile.function | FUN_00401369 pseudocode: combined hash of uppercased module name ror13 + export name ror13 to resolve APIs |
| `ref:bf9cb89224` | disasm.bytes | Complete API resolution code from 0x40145f and 18 hash constants |
| `ref:70a6412d2a` | dyn.run | Emulation log kernel32.LoadLibraryA("user32.dll") @0x401492 |
| `ref:7dc1d16b0d` | Dynamic analysis platform | Real dynamic observation: sample pid 6200 starts and enters network behavior; timeline/memory dump/network log packaged |
| `ref:4a6dbcc6e4` | sandbox.artifacts | pid 6200 memory scan module table includes user32/ws2_32/msvcrt; suspicious injection count 0 |
| `ref:0a7a428ccb` | sandbox.netlog | Network monitoring: e614…exe (6200) requested TCP 119.42.148[.]186:21, then FTP session established |
| `ref:66a880d5fd` | sandbox.telemetry | System event telemetry: pid 6200 issued Dns query 119.42.148[.]186; all other registry/service events come from the analysis infrastructure |
| `ref:d54a4cf638` | evidence.record | Script verification: C2 string concatenation, port 21, XOR 0x99, 0x64000 receive buffer, 30MB RWX, combined hash mapping lstr* |
| `c2_evidence:e6147455` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to 119.42.148[.]186:21; complete session not captured |
| `telemetry:e6147455` | Dynamic telemetry | Dynamic telemetry recorded: 118 process/file events from monitoring components; 1 ETW short-lived process event; 22 tool/system noise entries filtered |
| `etw:e6147455:6200` | Process event monitoring | Short-lived process event: e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d.exe (pid 6200; MD5=9E49F7B5678A902DB5403F7088479457,SHA256=E614745567517ACCFC45CF94938F9D240AECD308E278F97D7255995356D1CD0D,IMPHASH=E82DD51B077167BE63C004BED23D0C1E) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
