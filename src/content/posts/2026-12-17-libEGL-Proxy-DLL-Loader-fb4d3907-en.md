---
title: "Malware Sample Analysis: libEGL Proxy DLL Loader (PE · exe · fb4d3907)"
listTitle: "libEGL Proxy DLL Loader · fb4d3907"
published: 2026-12-17
draft: false
description: "Malicious (medium confidence): libEGL Proxy DLL Loader · loader/downloader/injector · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["libEGL Proxy DLL Loader", "loader", "downloader", "injector", "PE"]
family: "libEGL Proxy DLL Loader"
behaviors: ["loader", "downloader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-libEGL-Proxy-DLL-Loader-fb4d3907"
---

> [!WARNING]
> **Verdict: Malicious** · Family **libEGL Proxy DLL Loader** (suspected) · Confidence **Medium**
> 
> Aliases: libEGL.dll proxy loader, PayloadThread downloader
> 
> Static decompilation fully recovers the malicious call chain: DllMain creates PayloadThread on process attach, sleeps 5000 milliseconds, then sends an HTTP GET /payload.bin to api[.]lelele[.]kdns[.]fr:8001 to download the second stage; when the downloaded content exceeds 511 bytes, it maps a system DLL via NtCreateSection/NtMapViewOfSection, walks executable sections, changes them to writable with VirtualProtect and overwrites them with memcpy, then restores execute permission and runs it with CreateThread — a proxy DLL loader and module-overwrite injection chain.

## Overview

| Item | Content |
|:--|:--|
| Family | **libEGL Proxy DLL Loader** · Aliases libEGL.dll proxy loader, PayloadThread downloader · _suspected_ |
| Confidence | **Medium** |
| Behaviors | loader · downloader · injector |
| Difficulty | medium |
| First seen | 2026-12-16 18:15:23 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fb4d390710f0c87507979ad156ac2e2ff3cb961b463c4baa7d30919c2fb0f5e8/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Forwards libEGL exports</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Creates thread on load</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">5-second delay before callback</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Fetches stage 2 over HTTP</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Calls ntdll section mapping</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `fb4d390710f0c87507979ad156ac2e2ff3cb961b463c4baa7d30919c2fb0f5e8` |
| MD5 | _Not recorded_ |
| Size | 66,264 bytes (64.7 KB) |
| Type | PE · `exe` |
| IMPHASH | `edd5f0ea5189d76f30c9c32bd9e26714` |
| TLSH | `T1F35373D5BFC85D97EE45237823FA81622BBEB99046134F636524C6310F03BE279E9706` |
| Compile time | 2026-12-12 11:44:34 UTC |
| Digital signature | No signature table |
| Highest section entropy | 5.65 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior analysis

**7** behaviors in total, each backed by evidence, and all are statically obtainable.

### 1. Forwards libEGL exports

`T1574.002` · Confidence **High** · Static

The sample provides 115 egl* exports under the name libEGL.dll, all forwarders pointing to libEGL_orig.<same-name function>, so host programs depending on EGL can load it normally while keeping the export surface intact.

> **Evidence**: .edata export table has 115 named forwarders (libEGL_orig.*); string offset 15526 is 'libEGL.dll'
> 
> **Source**: `ev-000021` · `call:call_0eab0944a1b64dd583b767c6` · `call:call_349e16c0c4b54fe087cbd7e9`

### 2. Creates thread on load

`T1106` · Confidence **High** · Static

In the DLL_PROCESS_ATTACH (param_2 == 1) branch, DllMain calls DisableThreadLibraryCalls and CreateThread to start PayloadThread, then immediately calls CloseHandle, so the background logic starts automatically when the host loads the DLL.

> **Evidence**: DllMain @ 0x253091b40 (RVA 0x1b40) calls CreateThread(PayloadThread); PayloadThread entry 0x253091820 (RVA 0x1820)
> 
> **Source**: `ev-000022` · `call:call_87ac50b9c583454994577336`

### 3. Five-second delay before callback

`T1497.003` · Confidence **High** · Static

PayloadThread entry first calls Sleep(5000) and enters the download logic after a fixed delay, a time-based execution delay evasion.

> **Evidence**: PayloadThread @ 0x253091820 calls Sleep(5000) at the start
> 
> **Source**: `ev-000023` · `call:call_868fcd090b724d5bb0a34673`

### 4. Fetches stage 2 over HTTP

`T1071.001` · Confidence **High** · Static

http_get.constprop.0 calls WSAStartup and getaddrinfo to resolve api[.]lelele[.]kdns[.]fr:8001, and after connect succeeds sends GET /payload.bin HTTP/1.1 (Host: api[.]lelele[.]kdns[.]fr, User-Agent: Mozilla/5.0, Accept: */*, Connection: close), loops recv and grows the buffer with realloc; it then locates CRLFCRLF and strips the response headers with memmove, returning to the caller only when the body length exceeds 511 bytes.

> **Evidence**: http_get.constprop.0 @ 0x2530915a0; string offsets 10851 'api[.]lelele[.]kdns[.]fr', 10870 '/payload.bin', 10888 'GET %s HTTP/1.1'; imports getaddrinfo/connect/send/recv
> 
> **Source**: `ev-000024` · `ev-000021` · `call:call_87535b913d4c4137b330bc33`

### 5. Calls ntdll section mapping

`T1106` · Confidence **High** · Static

PayloadThread dynamically resolves NtCreateSection and NtMapViewOfSection via GetModuleHandleW(L"ntdll.dll") and GetProcAddress, bypassing the import table to use native section object mapping APIs directly.

> **Evidence**: PayloadThread @ 0x253091820: GetModuleHandleW("ntdll.dll") -> GetProcAddress("NtCreateSection") -> GetProcAddress("NtMapViewOfSection")
> 
> **Source**: `ev-000023` · `ev-000021`

### 6. Maps five system DLLs

`T1055` · Confidence **High** · Static

It tries in turn to open shell32.dll, comctl32.dll, mshtml.dll, ole32.dll and msvcrt.dll under C:\Windows\System32\ with CreateFileW, maps them as images via NtCreateSection/NtMapViewOfSection, validates the MZ/PE headers and section table, and picks the first executable section whose size is not smaller than the payload length as the carrier.

> **Evidence**: STOMP_HOSTS pointer array at RVA 0x5360 (data boundary ending after 0x5288); 5 UTF-16 path file offsets 11032/11096/11168/11232/11296; PayloadThread @ 0x253091820 section table walk (*(byte*)(lVar9+0x27) & 0x20)
> 
> **Source**: `ev-000023` · `ev-000021` · `call:call_b7ef3ac2c8c5492989d0a3be`

### 7. Overwrites executable section and executes

`T1055` · Confidence **High** · Static

For the chosen executable section it first sets VirtualProtect to PAGE_EXECUTE_READWRITE (0x40), writes the downloaded payload with memcpy, restores PAGE_EXECUTE_READ (0x20) with VirtualProtect, and finally calls CreateThread with the section start address as entry and then CloseHandle, forming module-overwrite injection.

> **Evidence**: PayloadThread @ 0x253091820: VirtualProtect(0x40) -> memcpy(_Src,_Size) -> VirtualProtect(0x20) -> CreateThread(sectionVA)
> 
> **Source**: `ev-000023` · `call:call_868fcd090b724d5bb0a34673`


## IOC (defanged)

### Network

> Grading: all network targets are sample-specific addresses, treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed in the network-isolated analysis environment, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://api[.]lelele[.]kdns[.]fr:8001/payload[.]bin` | 8001 | download | Static | ⏳ not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]lelele[.]kdns[.]fr` | Yes | Static |
| `c2_port` | `8001` | Yes | Static |
| `c2_uri` | `/payload[.]bin` | Yes | Static |
| `http_method` | `GET` | Yes | Static |
| `http_user_agent` | `Mozilla/5.0` | No | Static |
| `load_delay_ms` | `5000` | No | Static |
| `minimum_payload_size` | `512` | No | Static |
| `proxy_export_count` | `115 (all forwarded to libEGL_orig.<egl*>)` | Yes | Static |
| `stomp_hosts` | `C:\Windows\System32\shell32.dll; C:\Windows\System32\comctl32.dll; C:\Windows\System32\mshtml.dll; C:\Windows\System32\ole32.dll; C:\Windows\System32\msvcrt.dll` | Yes | Static |
| `injection_apis` | `NtCreateSection; NtMapViewOfSection; VirtualProtect; memcpy; CreateThread` | Yes | Static |

## Detection and mitigation recommendations

- **Network side**: Block or closely monitor `hxxp://api[.]lelele[.]kdns[.]fr:8001/payload[.]bin` (port 8001); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above is a draft remediation recommendation based on the evidence in this report; validate in the target environment before deploying blocking/alerting rules.

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- It must not be claimed that downloading, execution or persistence of the second-stage payload /payload.bin was observed: this analysis obtained no real runtime session or payload content, and the related behavior is inferred only from static decompilation.
- The overlay (31960 bytes) must not be judged as a reflective loader or executable second stage: it starts with a .file DWARF debug info section, and no MZ/PE header was found.
- The presence of GetProcAddress/LoadLibraryA in the import table or of TLS callbacks alone must not lead to asserting that the sample performs DLL sideloading or persistence; export forwarding and DllMain thread creation must be understood together with the 0x253091b40 / 0x253091820 call chain.
- api[.]lelele[.]kdns[.]fr must not be labeled as a C2 with an established session; currently only static configuration evidence exists, and pending_dynamic_verify is true.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Reason not reproduced**: no dynamic host was available.

**Limitations and to-be-verified**

1. No dynamic sandbox analysis capable of obtaining runtime behavior was performed; actual network sessions, memory overwrites or second-stage execution were not observed; reproduced is false, and all behavior conclusions come from static decompilation and control-flow evidence.
2. The sample is a DLL that requires an external host to load it before DllMain triggers; the dynamic channel obtained no runtime behavior, and behavior_cause is recorded as no_host.
3. The C2 domain, port and URI were extracted from static strings and decompilation; no HTTP response or session was obtained; recoverability is static and pending_dynamic_verify is true.
4. The second-stage payload was not obtained, so its specific functionality, persistence and follow-on behavior are unknown; the family name could not be checked against public naming; family is a candidate name and uncertain is marked true.
5. The five system DLL paths are injection carrier candidates embedded in the sample; the sample only overwrites executable sections in the mapped memory view, and static analysis cannot prove that it modifies files on disk.
6. TLS callbacks 0/1 are MinGW CRT initialization routines; the existence of TLS callbacks alone is not evidence of persistence or malicious behavior.

## Evidence index

<details>
<summary>Expand 13 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000022` | decompile.function | Decompile DllMain @ RVA 0x1b40: creates PayloadThread on DLL_PROCESS_ATTACH |
| `ev-000023` | decompile.function | Decompile PayloadThread @ RVA 0x1820: after Sleep, downloads and overwrites executable sections of a system DLL to execute |
| `ev-000024` | decompile.function | Decompile http_get.constprop.0 @ RVA 0x15a0: connects to api[.]lelele[.]kdns[.]fr:8001 to fetch /payload.bin |
| `ev-000021` | String extraction | Extracted C2 domain, URI, HTTP request templates and 5 system DLL paths |
| `ev-000025` | decompile.function | TLS callback 0 is MinGW CRT initialization logic, not a malicious entry point |
| `ev-000026` | decompile.function | TLS callback 1 is MinGW CRT initialization logic, not a malicious entry point |
| `call:call_0eab0944a1b64dd583b767c6` | PE structure parse | PE structure: AMD64 DLL, entry RVA 0x12ef, 18 sections, 115 exports, overlay present |
| `call:call_87535b913d4c4137b330bc33` | Import table parse | Imports WS2_32 network APIs and KERNEL32 thread/memory APIs |
| `call:call_349e16c0c4b54fe087cbd7e9` | decompile.symbols | Function/string list: PayloadThread, http_get, STOMP host paths and forwarded exports |
| `call:call_b7ef3ac2c8c5492989d0a3be` | script | overlay at file offset 34304, 31960 bytes in total, starts with .file (DWARF) and has no MZ/PE header; confirms STOMP_HOSTS pointer array at RVA 0x5360 |
| `call:call_f0ce7d9358c54282933eb288` | unpack.detect | No packer/protector signals detected |
| `call:call_f6d0773f8b3d4cb19cc45efa` | Sample triage | Hash/entropy/triage: no structural anomalies, packing score 0, imports include WS2_32 |
| `dynamic_plan:fb4d3907` | PE structure parse | Pure-byte precheck type pe_dll, suggested tier windows_sandbox, anti-debug grade none |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
