---
title: "Malware Sample Analysis: MessageSender (PE · exe · d0819a2f)"
published: 2026-11-30
draft: false
description: "Malicious (low confidence): MessageSender · loader/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["MessageSender","loader","downloader","PE"]
family: "MessageSender"
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-MessageSender-d0819a2f"
---

> [!WARNING]
> **Verdict: malicious** · Family **MessageSender** (unconfirmed) · Confidence **low**
> 
> The entry function first performs multi-pronged anti-analysis checks; once they pass, it takes a 1719-byte x86 shellcode from its own RT_RCDATA resource (type 10 / ID 1337), allocates executable memory and runs it as a thread; the shellcode resolves APIs by export hashing, decrypts the embedded configuration to obtain C2 121.127.244[.]93:443, then establishes a raw TCP connection, sends the 8-byte marker "BFuck", receives up to 0x7014c bytes of stage two and executes it through a timer callback. This call chain was reproduced item by item from entry decompilation and instruction-level emulation.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **MessageSender** · _unconfirmed_ |
| Confidence | **low** |
| Behavior class | loader · downloader |
| Difficulty | medium |
| First seen | 2026-11-29 17:59:50 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Check debugger and sandbox</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Enumerate processes vs blocklist</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Unpack embedded resource and run</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Resolve APIs by hash</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Emulation hits anti-debug exit</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e` |
| MD5 | _not recorded_ |
| Size | 17,408 bytes (17.0 KB) |
| Type | PE · `exe` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **7** are available statically and **2** were obtained through dynamic analysis.

### 1. Check for debugger and sandbox

`T1622` · Confidence **high** · static

The entry first calls FUN_004010e0: it checks PEB.BeingDebugged (PEB+2) and NtGlobalFlag (0x70) at PEB+0x68, calls CheckRemoteDebuggerPresent, retrieves ntdll!NtQueryInformationProcess via GetProcAddress and queries the debug port with ProcessDebugPort (7); any hit returns 0 and makes the main program exit.

> **Evidence**: 0x4010e0: fs:[0x30], [eax+2], [eax+0x68]&0x70, CheckRemoteDebuggerPresent, NtQueryInformationProcess(7)
> 
> **Source**: `ev-000011`

### 2. Enumerate processes and compare with blocklist

`T1057` · Confidence **high** · static

It enumerates system processes via CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)+Process32FirstW/NextW, then compares each process name with 19 built-in analysis/sandbox tool names (sandboxie.exe, sbiectrl.exe, sbiedll.exe, wireshark.exe, dumpcap.exe, procmon.exe, procmon64.exe, processhacker.exe, ollydbg.exe, x32dbg.exe, x64dbg.exe, windbg.exe, ida.exe, idag64.exe, idat64.exe, debugger.exe, joeboxcontrol.exe, cuckoo-agent.exe, apatedns.exe) using CompareStringOrdinal; on a hit it closes the handle and exits.

> **Evidence**: 0x401282 Process32NextW loop; the IAT from 0x402000 and the 19-entry wide-character pointer array at 0x403000
> 
> **Source**: `ev-000011` · `ev-000009`

### 3. Unpack the embedded resource and execute it

`T1027.009` · Confidence **high** · static

After the anti-analysis checks pass, FindResourceW(NULL,1337,RT_RCDATA) locates the resource, SizeofResource gets its length, LoadResource/LockResource get a pointer, VirtualAlloc(PAGE_READWRITE) allocates memory of the same size and the bytes are copied one by one, VirtualProtect changes it to PAGE_EXECUTE_READ, and after FlushInstructionCache a CreateThread executes it; the main thread then calls WaitForSingleObject(INFINITE) and stays resident in a Sleep(-1) infinite loop.

> **Evidence**: entry decompilation: FindResourceW((HMODULE)0,0x539,0xa) → VirtualAlloc(dwSize,0x3000,4) → VirtualProtect(...,0x20,...) → CreateThread → WaitForSingleObject(0xffffffff)
> 
> **Source**: `ev-000010` · `ev-000013`

### 4. Resolve system APIs by hash

`T1106` · Confidence **high** · static

The embedded shellcode does not rely on an import table: it walks PEB→Ldr→InMemoryOrderModuleList and each module's export table, computes a rolling hash on export names and module names separately with a 32-bit rotate-right by 13 and add, and matches hash(export name)+hash(DLL name) against hardcoded constants to resolve LoadLibraryA, VirtualAlloc, VirtualFree, WSAStartup, socket, getaddrinfo, htons, connect, send, recv, WSACleanup, Sleep, CreateTimerQueueTimer.

> **Evidence**: 0x400324 ror edx,0xd hash function; 0x400349 PEB/export table walk; all 13 API constants matched one by one during emulation
> 
> **Source**: `ev-000012` · `f89554ca02`

### 5. Decrypt the embedded C2 configuration

`T1140` · Confidence **high** · static

The shellcode searches for the marker "By@V<" in position-independent code, copies the 0x144 bytes of ciphertext after the marker to a heap buffer, and decrypts it in place with a homemade XOR keystream generated from a 32-byte key (including MD5 initial constants); at plaintext offset 0 is the C2 address string, and at offset 0x40 is the WORD port 0x01bb (443).

> **Evidence**: 0x40017f xor byte [edi+ebx],dl loop; decrypted output "121.127.244[.]93", offset 0x40 is bb 01
> 
> **Source**: `ev-000012`

### 6. Fetch the payload over a TCP connection to C2

`T1095` · Confidence **high** · static

After WSAStartup(0x202) it calls socket(AF_INET=2,SOCK_STREAM=1,IPPROTO_TCP=6), resolves the decrypted IP with getaddrinfo, fills sockaddr with htons(443), and retries connect every 3 seconds on failure; once connected it sends the 8-byte "BFuck\x00\x00\x00" as a stage marker, then loops recv into a 0x7014c-byte RWX buffer.

> **Evidence**: 0x4001f5 WSAStartup; 0x400213 socket(2,1,6); 0x40027d connect; 0x40029x send("BFuck"); 0x4002b4 recv loop
> 
> **Source**: `ev-000012`

### 7. Execute the payload from a timer callback

`T1620` · Confidence **high** · static

Once receiving completes, it copies the 0x144-byte configuration block to offset 0x70008 of the payload buffer, then calls CreateTimerQueueTimer(&hTimer,NULL,Callback=buffer base,Parameter=buffer base,DueTime=0,Period=0,Flags=WT_EXECUTEINTIMER(0x20)) so the downloaded content executes directly in a timer thread; it then calls Sleep(INFINITE) to keep the process alive.

> **Evidence**: 0x4002d5 memcpy to [ebx+0x70008]; 0x4002e9 resolves CreateTimerQueueTimer and calls it with 7 arguments; 0x400305 Sleep(0xffffffff)
> 
> **Source**: `ev-000012`

### 8. Emulation triggers the anti-debug exit

`T1622` · Confidence **high** · dynamic

During instruction-level emulation, CheckRemoteDebuggerPresent returns 1 (the process is judged to be debugged), the entry check function immediately returns 0, and the program calls ExitProcess directly without executing the resource loading or network stages; this shows that the anti-debug branch blocks subsequent payload stages in monitored environments.

> **Evidence**: emulation event: KERNEL32.CheckRemoteDebuggerPresent ret=0x1 @pc=0x40112f, after which only ExitProcess remains, with no FindResourceW/VirtualAlloc
> 
> **Source**: `1db7254bbb`

### 9. Quick exit inside the sandbox

`T1497.001` · Confidence **medium** · dynamic

In the real sandbox, after the sample process started under its own PID, within a 20-second quiet window / 11 polling rounds it spawned no new processes and dropped no files, and the network monitoring log shows no connection from this process to 121.127.244[.]93 or any address; the process then ended.

> **Evidence**: sandbox timeline: no candidate child processes after sample PID 7820 was created; the network monitoring log has no request/response between this process and the target IP
> 
> **Source**: `0ae07f1dc1`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed in the network-isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `121.127.244[.]93` | 443 | c2 | static | ⏳ not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `resource_id` | `RT_RCDATA(10) / ID 1337 (0x539)` | yes | static |
| `c2_hosts` | `121.127.244[.]93` | yes | static |
| `c2_port` | `443` | yes | static |
| `encryption_algo` | `homemade XOR stream cipher: 32-byte key (12-byte constant + MD5 initial constants 0x67452301/0xefcdab89/0x98badcfe/0x10325476), keystream generated per byte index by shift/multiply/XOR` | yes | static |
| `protocol_magic` | `BFuck\x00\x00\x00` | yes | static |
| `stage2_recv_buffer` | `0x7014c bytes (allocated PAGE_EXECUTE_READWRITE)` | no | static |
| `config_offset_in_stage2` | `0x70008` | no | static |

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not claim that a real outbound session of this sample was captured: the process exits quickly inside the sandbox, and network monitoring recorded no connection from it to 121.127.244[.]93:443.
- Do not claim that the sample has persistence capability: the code contains no service/registry/scheduled task/autostart writes, and no file drop behavior.
- Do not read port 443 as HTTPS/TLS communication: this stage is raw TCP that sends only an 8-byte fixed marker and then receives a binary payload, using no TLS/HTTP library.
- Do not judge the final payload type (stealer, ransomware, RAT, etc.): the second-stage sample was not obtained, so its function cannot be assessed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. Inside the dynamic sandbox the sample process ended shortly after starting; no network connection or in-memory payload execution was observed, so the C2 and protocol can only be confirmed by static decompilation and instruction-level emulation; the C2 is therefore marked recoverability=static, pending_dynamic_verify=true.
2. The second-stage payload was not obtained, so its final function and any subsequent persistence/lateral movement cannot be determined.
3. The sample has many anti-analysis conditions (PEB debug flag, NtGlobalFlag, remote debugger, ProcessDebugPort, physical memory size, RDTSC timing, 19 tool process names), so it may simply not execute in monitored/virtualized environments and its real behavior surface may be suppressed.
4. The family name relies only on the sample's own version information MessageSender, with no vendor naming, YARA, or multi-engine results to cross-check.
5. The port 443 traffic recorded during the dynamic window all comes from system components (system update/browser update processes) and is unrelated to this sample, so it cannot serve as evidence of a C2 session.

## Evidence Index

<details>
<summary>Expand 16 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1 and file size 17408 |
| `ev-000002` | scan.imphash | imphash=a7d6aedc1b2f5d689be195d37c6db4e2 |
| `ev-000009` | String extraction | strings: 19 sandbox/debugger tool names, NtQueryInformationProcess, version information MessageSender 1.1.2[.]0 |
| `ev-000010` | decompile.function | entry 0x401000: FindResourceW(1337,RCDATA)→VirtualAlloc→VirtualProtect(0x20)→CreateThread execution |
| `ev-000011` | decompile.function | 0x4010e0 anti-analysis function: PEB/NtGlobalFlag/CheckRemoteDebuggerPresent/NtQueryInformationProcess(7)/GlobalMemoryStatusEx/RDTSC/process name blocklist |
| `ev-000012` | Scripted forensics | instruction-level emulation of RCDATA 1337 shellcode: hash-resolves 13 APIs, decrypts config to 121.127.244[.]93:443, send "BFuck", recv, CreateTimerQueueTimer execution |
| `ev-000013` | Scripted forensics | extracted RT_RCDATA ID 1337: 1719 bytes, file offset 0x2528, sha256=790fdca3..., valid x86 prologue |
| `1db7254bbb` | dyn.run | emulation observation: CheckRemoteDebuggerPresent returns 1 → immediate ExitProcess, resource loading not reached |
| `0ae07f1dc1` | Dynamic analysis platform | real sandbox: after sample PID 7820 started there were no child processes / no dropped files, network monitoring has no outbound record for it, and the process exited quickly |
| `66e08ce193` | Sample triage | triage: 5 sections, no anomalies, not packed (score 0), .rsrc 12508 bytes carries the embedded payload |
| `2d7642279a` | PE structure parsing | PE32 i386 GUI, entry RVA 0x1000, resource directory RVA 0x4000 size 12508 |
| `40d7634af0` | Import table parsing | only 21 KERNEL32 imports: FindResourceW/LoadResource/VirtualAlloc/VirtualProtect/CreateThread/process enumeration, etc. |
| `2def715616` | disasm.function | entry disassembly: FindResourceW→SizeofResource→LoadResource→LockResource→VirtualAlloc→copy→VirtualProtect→CreateThread |
| `f89554ca02` | disasm.bytes | RCDATA shellcode disassembly: hash-resolution stub, "By@V<" search, XOR decryption loop, WSAStartup/socket/connect/send/recv/CreateTimerQueueTimer |
| `telemetry:d0819a2f` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 127; ETW short-lived process events 1; tool/system noise filtered 24 |
| `etw:d0819a2f:7820` | Process event monitoring | short-lived process event: d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e.exe (pid 7820; MD5=61DACC1E62D0E182D363D1304FEE408B,SHA256=D0819A2F720D5017DFC6A9F82AA4BBFB97CD7E8EC9EEDE38C1F9B4F39D3CF98E,IMPHASH=A7D6AEDC1B2F5D689BE195D37C6DB4E2) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
