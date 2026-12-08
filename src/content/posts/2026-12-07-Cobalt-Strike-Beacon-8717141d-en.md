---
title: "Malware Sample Analysis: Cobalt Strike Beacon (PE · exe · 8717141d)"
listTitle: "Cobalt Strike Beacon · 8717141d"
published: 2026-12-07
draft: false
description: "Malicious (high confidence): Cobalt Strike Beacon · implant/backdoor · difficulty medium · static decompilation (dynamic execution produced no runtime behavior)"
tags: ["Cobalt Strike Beacon", "implant", "backdoor", "PE"]
family: "Cobalt Strike Beacon"
behaviors: ["implant", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution produced no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-Cobalt-Strike-Beacon-8717141d"
---

> [!WARNING]
> **Verdict: malicious** · Family **Cobalt Strike Beacon** · Confidence **high**
> 
> Aliases: Cobalt Strike, CS Beacon, Beacon, CobaltStrike
> 
> The file is a 64-bit DLL with a self-implemented reflective loader (export name server.dll, sole export ordinal 1); decompiling that export reveals complete ReflectiveLoader logic: walking the PEB module list, using ROR13 hashes to locate LoadLibraryA/GetProcAddress in kernel32/ntdll, mapping the image section by section, handling relocations and the IAT, then jumping to the entry point. The file embeds a Cobalt Strike-style HTTPS callback address, the default Chrome/58 User-Agent, a dns:// request template and a base32 alphabet, and imports process injection, token theft, CryptoAPI session encryption and other capabilities. Overall it is judged a malicious backdoor/implant, not a generic packer or ordinary tool.

## Overview

| Item | Content |
|:--|:--|
| Family | **Cobalt Strike Beacon** · Aliases Cobalt Strike, CS Beacon, Beacon, CobaltStrike |
| Confidence | **high** |
| Behavior classes | implant · backdoor |
| Difficulty | medium |
| First seen | 2026-12-06 19:50:52 |
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8717141d03b4be2b7124f3c4f5d8b17a2d08973217d0982569febfe0d0922eed/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Reflectively load itself</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">HTTPS beacon callback</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">DNS covert channel</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">SMB named pipe comms</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1021.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Inject into remote process</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `8717141d03b4be2b7124f3c4f5d8b17a2d08973217d0982569febfe0d0922eed` |
| MD5 | _not recorded_ |
| Size | 294,912 bytes (288.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `e0c6330275987a3a8a4a08496229f1da` |
| TLSH | `T11F54D647F2BA20E9D8B6C1395697722BBAB2B4564774DB8BC304564F1F32BE0A53D304` |
| Compile time | 2026-01-18 04:41:24 UTC |
| Digital signature | No signature table |
| Highest section entropy | 5.87 (`.text`) |
| PDB path | _not recorded_ |

## Behavior analysis

A total of **11** behaviors, each backed by evidence, and all are available statically.

### 1. Reflectively load itself

`T1620` · Confidence **high** · Static

The sole export (ordinal 1, RVA 0x00A28C) is a self-implemented ReflectiveLoader: it back-searches for the MZ/PE headers, walks the PEB InLoadOrderModuleList, uses ROR13 hashes to locate kernel32.dll (0x6A4ABC5B)/ntdll.dll (0x3CFA685D) and LoadLibraryA (0xEC0E4E8E)/GetProcAddress (0x7C0DFCAA), then maps sections, fixes relocations, rebuilds the IAT by hash and calls the image entry point, achieving reflective loading without touching disk.

> **Evidence**: 0x18000A28C decompilation: PEB+0x18→+0x20 module walk; hashes 0x6A4ABC5B/0x3CFA685D/0xEC0E4E8E/0x7C0DFCAA; ending (*entry)(0,1); export table dll_name=server.dll ordinal 1 rva 41612
> 
> **Source**: `ref:05b331251f` · `ref:af54fd6c5a` · `ref:063978d259`

### 2. HTTPS beacon callback

`T1071.001` · Confidence **high** · Static

Reads hxxps://172.232.226[.]103:36169/VVfHxMEc/.../ from the embedded configuration as the callback address, and sends HTTP(S) beacons via WinINet/WinHTTP's InternetOpenW/HttpSendRequestW and WinHttpConnect/WinHttpSendRequest; the User-Agent is fixed as Chrome/58.0.3029.110.

> **Evidence**: attached data area 0x47630 UTF-16 C2 URL; 0x47C3C UTF-16 User-Agent; imports WININET(HttpSendRequestW iat 234784/InternetReadFile 234808) and WINHTTP(WinHttpConnect 234736/WinHttpSendRequest 234688)
> 
> **Source**: `ref:66acc957c2` · `ref:f73cef4497` · `ref:0eeb2957ac`

### 3. DNS covert channel

`T1071.004` · Confidence **high** · Static

Embeds the dns://%s?ns=%s&sid=%s&req=%d&cli=%s& request template, a base32 alphabet and the %03u.%u.tx., 7812.reg0. encoding formats, able to encode tasks and return data into DNS queries/TXT records; the code at RVA 0x12C09 references the template to assemble query strings and resolves them via DNSAPI's DnsQuery_W/DnsFree.

> **Evidence**: UTF-16 0x38770 dns:// template, 0x38690 base32, 0x38710 %03u.%u.tx., 0x38728 7812.reg0.; xref RVA 0x12C09 lea r8,[rip+0x26F60] points to 0x39B70; imports DnsQuery_W iat 233680/DnsFree 233672
> 
> **Source**: `ref:66acc957c2` · `ref:14975f7f2f` · `ref:f73cef4497`

### 4. SMB named pipe comms

`T1021.002` · Confidence **high** · Static

Uses \\%s\pipe\%s to construct a remote named pipe path, and combines CreateNamedPipeW/ConnectNamedPipe/PeekNamedPipe/SetNamedPipeHandleState to implement a peer-to-peer named pipe channel (usable for SMB beacons or lateral comms).

> **Evidence**: UTF-16 0x38650 \\%s\pipe\%s; xref RVA 0x10EF8 lea rcx,[rip+0x28B51]; imports CreateNamedPipeW 234304/ConnectNamedPipe 234240/PeekNamedPipe 234288
> 
> **Source**: `ref:66acc957c2` · `ref:dd5b6babe7` · `ref:f73cef4497`

### 5. Inject into remote process

`T1055` · Confidence **high** · Static

Combines VirtualAllocEx/WriteProcessMemory/VirtualProtectEx/CreateRemoteThread, and can execute remote code via ntdll's RtlCreateUserThread/NtQueueApcThread; it also uses CreateToolhelp32Snapshot+Thread32First/Next+OpenThread+SuspendThread/ResumeThread to enumerate and control target threads, which are classic process injection and thread hijacking capabilities.

> **Evidence**: IAT VirtualAllocEx@234072, WriteProcessMemory@234120, VirtualProtectEx@234080, CreateRemoteThread@234104, OpenThread@233952, SuspendThread@233968; .rdata 0x385A0 RtlCreateUserThread, 0x38310 NtQueueApcThread
> 
> **Source**: `ref:f73cef4497` · `ref:7de6676239`

### 6. Steal and impersonate tokens

`T1134.001` · Confidence **high** · Static

Obtains and duplicates process/thread tokens via OpenProcessToken/OpenThreadToken/DuplicateHandle, then impersonates the logged-on user with ImpersonateLoggedOnUser; it also enables SeDebugPrivilege/SeSecurityPrivilege via AdjustTokenPrivileges+LookupPrivilegeValueW to expand operating privileges.

> **Evidence**: ADVAPI32 ImpersonateLoggedOnUser iat 233624, OpenProcessToken 233480, OpenThreadToken 233488, AdjustTokenPrivileges 233568; UTF-16 SeDebugPrivilege 0x382C8, eSeSecurityPrivilege 0x385D6; xref RVA 0x2B16
> 
> **Source**: `ref:f73cef4497` · `ref:66acc957c2` · `ref:dd5b6babe7`

### 7. CLR in-memory assembly execution

`T1055` · Confidence **medium** · Static

Explicitly references mscoree.dll and has CLR loading-related code paths, able to load and execute .NET assemblies in memory in conjunction with process injection (execute-assembly style), avoiding dropping managed modules to disk.

> **Evidence**: UTF-16 mscoree.dll 0x38FD8; xref RVA 0x2B2B9 (lea rdx,[rip+0xF118]) points to this string
> 
> **Source**: `ref:66acc957c2` · `ref:dd5b6babe7`

### 8. Abuse the worker thread factory

`T1055` · Confidence **medium** · Static

Dynamically resolves ntdll's TpWorkerFactory object type in code, and combined with the imported NtQueryInformationWorkerFactory/NtSetInformationWorkerFactory and the IoCompletion object name, has a technical path to execute code or inject through the worker thread factory/completion port.

> **Evidence**: UTF-16 TpWorkerFactory 0x38E70, IoCompletion 0x38E50; RVA 0x278B9 lea rdx,[rip+0x129F0]=0x3A270 followed by call [GetProcAddress]; .rdata 0x38E00/0x38E20 imports NtQuery/SetInformationWorkerFactory
> 
> **Source**: `ref:66acc957c2` · `ref:5ea1da491e` · `ref:7de6676239`

### 9. Encrypted session exfiltration

`T1573.002` · Confidence **medium** · Static

Calls CryptoAPI (CryptAcquireContextW/CryptImportKey/CryptGenRandom/CryptEncrypt/CryptDecrypt/CryptDuplicateKey) with the Microsoft Enhanced RSA and AES Cryptographic Provider, plus CRYPT32's public-key import/certificate property interfaces, to perform asymmetric + symmetric encryption on beacon sessions and exfiltrated data.

> **Evidence**: UTF-16 provider 0x38420; ADVAPI32 CryptImportKey iat 233472, CryptEncrypt 233560, CryptDecrypt 233552, CryptGenRandom 233576; CRYPT32 CryptImportPublicKeyInfo 233656/CertGetCertificateContextProperty 233640
> 
> **Source**: `ref:66acc957c2` · `ref:f73cef4497`

### 10. Reconnoiter host information

`T1082` · Confidence **high** · Static

Collects host name, volume serial number, system version and bitness fingerprints via GetComputerNameW/GetVolumeInformationW/GetSystemTime/GetVersionExW/IsWow64Process, for beacon registration and subsequent task decisions.

> **Evidence**: KERNEL32 GetComputerNameW iat 234192, GetVolumeInformationW 234184, GetSystemTime 234128, GetVersionExW 234008, IsWow64Process 234424
> 
> **Source**: `ref:f73cef4497`

### 11. Anti-debug and environment probing

`T1622` · Confidence **medium** · Static

Imports IsDebuggerPresent and uses OutputDebugStringW to construct exception-based detection; the code directly reads the PEB (x64 gs:[0x60]) and contains cpuid instructions, used to determine whether it is in a debugger/VM environment.

> **Evidence**: static anti-debug: IsDebuggerPresent import; PEB x64 access code rva 41834(0xA36A); cpuid code rva 178882(0x2BAC2)
> 
> **Source**: `ref:999470af1e` · `ref:f73cef4497`


## IOCs (defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above address comes from static analysis; no successful connection or session was observed in the isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://172.232.226[.]103:36169/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/` | 36169 | c2 | Static | ⏳ Not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `172.232.226[.]103:36169` | Yes | Static |
| `c2_uri` | `/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/` | Yes | Static |
| `transport` | `HTTPS(WinINet/WinHTTP) + DNS(dns://) + SMB named pipe (\\%s\pipe\%s)` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36` | No | Static |
| `dns_request_template` | `dns://%s?ns=%s&sid=%s&req=%d&cli=%s&` | No | Static |
| `dns_encoding` | `base32 alphabet abcdefghijklmnopqrstuvwxyz234567; encoded strings %03u.%u.tx. and 7812.reg0.` | No | Static |
| `pipe_path_template` | `\\%s\pipe\%s` | No | Static |
| `encryption_algo` | `CryptoAPI session key encryption (Microsoft Enhanced RSA and AES Cryptographic Provider; CryptImportKey/CryptGenRandom/CryptEncrypt/CryptDecrypt)` | No | Static |
| `beacon_params` | `additional configuration area at 0x47A30: u32 0x12C(300)/0xE10(3600)/0x0A(10), semantics unconfirmed (suspected sleep/retry parameters)` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxps://172.232.226[.]103:36169/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/` (port 36169); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules need to be validated in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assert that process injection has been completed on a real host merely because VirtualAllocEx/CreateRemoteThread/WriteProcessMemory are imported; no injection or child process was observed within this run window.
- Do not treat this file as a double-clickable EXE; it is a DLL containing only the reflective loader export at ordinal 1, requires a host/loader, and sandbox automated detonation produced no process.
- Do not attribute the ctldl[.]windowsupdate[.]com / Microsoft-CryptoAPI traffic in the network monitoring logs to the sample; these are update traffic from system processes.
- Do not claim that the C2 was connected during execution or that the configuration was dynamically decrypted; the C2/templates come from plaintext static configuration in the overlay data area, no successful session was obtained, and it should be marked static with pending_dynamic_verify.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is a DLL that requires a host or reflective loader to load it, and has no named export for rundll32; the candidate process count was 0 within the dynamic sandbox analysis window, no malicious runtime behavior was observed, and reproduced=false.
2. The C2 URL, User-Agent and DNS/SMB templates reside in the overlay data area outside the PE declared sections (starting at 0x47600; the declared raw ends at 0x44E00), which normal image mapping does not load; therefore the configuration is only statically recovered, with recoverability=static and pending_dynamic_verify=true.
3. The DNS channel's specific domain, SMB pipe name, mutex, and registry/service/scheduled task host persistence items were not recovered from the static configuration, and no corresponding write behavior was observed.
4. Emulated execution only reached the CRT/DllMain initialization stage (about 157 API calls, no network/file/registry events) and cannot serve as dynamic evidence of malicious behavior.
5. The semantics of the values 0x12C/0xE10/0x0A at 0x47A30 in the additional configuration area cannot be uniquely determined from the static bytes; only an inference of suspected sleep/retry parameters exists.

## Evidence index

<details>
<summary>Expand 16 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c01358fa24` | Sample triage | Hash/imphash/Rich/per-section entropy and packing score (packing.score=0) |
| `ref:063978d259` | PE structure parsing | PE32+ AMD64 DLL, 5 sections, entry RVA 0x2B004, SizeOfImage 0x4F000 |
| `ref:af54fd6c5a` | pe.exports | dll_name=server.dll, sole export ordinal 1, RVA 41612 |
| `ref:f73cef4497` | Import table parsing | 9 DLLs/187 imports: network, injection, token, CryptoAPI, named pipe, DNS |
| `ref:05b331251f` | decompile.ghidra | Decompiled 0x18000A28C: ReflectiveLoader (PEB walk/ROR13 hash/mapping/relocation/IAT/entry call) |
| `ref:66acc957c2` | custom.strings | UTF-16 string extraction: C2 URL, Chrome/58 UA, dns:// template, base32, pipe template, TpWorkerFactory/mscoree, etc. |
| `ref:7de6676239` | custom.strings | .rdata ASCII strings: \\%s\pipe\%s, PACKET TRANSMIT/RECEIVE, ntdll injection-related API names |
| `ref:0eeb2957ac` | custom.hexdump | Additional data area 0x47600-0x48000: configuration URL/UA/numeric parameters and import fragments |
| `ref:dd5b6babe7` | custom.xref | Located RVAs of string references in .text: DNS template 0x12C09, pipe 0x10EF8, TpWorkerFactory 0x278B9, mscoree 0x2B2B9 |
| `ref:14975f7f2f` | disasm | Disassembly from 0x12BF0: references the dns:// template and assembles the query string |
| `ref:5ea1da491e` | disasm | Disassembly from 0x27830: resolves TpWorkerFactory and calls GetProcAddress |
| `ref:999470af1e` | unpack.antidebug | Static anti-debug: IsDebuggerPresent/OutputDebugString/PEB x64/cpuid |
| `ref:6ee66b8337` | dyn.run | Speakeasy emulation only reached CRT/DllMain initialization, no network/file/registry events |
| `ref:3b1a30bc06` | Dynamic analysis platform | Dynamic sandbox detonation: 0 candidate processes, 0 dumps, timeline events empty, rolled back |
| `ref:49559adae2` | sandbox.live | Run logs show only system windowsupdate traffic; the sample produced no process |
| `telemetry:8717141d` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 109; 24 tool/system noise entries filtered |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
