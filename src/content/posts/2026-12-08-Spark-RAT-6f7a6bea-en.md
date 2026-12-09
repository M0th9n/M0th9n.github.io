---
title: "Malware Sample Analysis: Spark RAT (PE · exe · 6f7a6bea)"
listTitle: "Spark RAT · 6f7a6bea"
published: 2026-12-08
draft: false
description: "Malicious (medium confidence): Spark RAT · loader/rat · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Spark RAT", "loader", "rat", "PE"]
family: "Spark RAT"
behaviors: ["loader", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-Spark-RAT-6f7a6bea"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Spark RAT** (uncertain) · Confidence **Medium**
> 
> Aliases: Spark, SparkRAT, XZB-1248/Spark, GolangRAT
> 
> After running for real in an isolated sandbox, the sample reflectively mapped a ~7.9MB implant PE (export name tcp_windows_amd64.dll, config structure consistent with the Spark RAT client) inside its own process, repeatedly connected to 134.175.194[.]17:5432 during execution, and a plaintext C2 configuration could be extracted from memory. On the static side there is also a reflective PE loader at the end of the file, obfuscated Go symbols, and 3.3MB of high-entropy embedded data, making it a loader that uses Go as a host and loads a built-in RAT.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Spark RAT** · aliases Spark, SparkRAT, XZB-1248/Spark, GolangRAT · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | loader · rat |
| Difficulty | medium |
| First seen | 2026-12-06 12:01:04 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Reflective load of built-in RAT</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Connect to C2 port 5432</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Plaintext C2 config in memory</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Reflective loader at file tail</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Screen capture capability</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597` |
| MD5 | _Not recorded_ |
| Size | 5,105,152 bytes (4.9 MB) |
| Type | PE · `exe` |
| IMPHASH | `29c78be06b08f1034fb52a93199307ff` |
| TLSH | `T15036F047B89000FAD1AAD2348A665662BB717CA50F2157D33B10B7F82F73BE85E39354` |
| Compile time | invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 7.97 (`.data`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence; **2** are statically available and **9** were obtained through dynamic analysis.

### 1. Reflective loading of built-in RAT

`T1620` · Confidence **High** · Dynamic

Within seconds of process startup, a MEM_PRIVATE implant PE with base 0x67700000 and size 0x7c5000 appeared in its own process (not in the loaded module list, complete PE headers, 11 sections), meaning the built-in RAT client was memory-mapped and executed.

> **Evidence**: memory scan: module=67700000, module_size=0x7c5000, has_pe=1, is_listed_module=0, mapping_type=MEM_PRIVATE; implant module dump sha256=1102bee14e205d86f9828a4286813fd53b8936082025c480c9a2ca942371aff9
> 
> **Source**: `ref:6ec5b8e60d` · `ref:0918360c9a` · `ref:ca08f83b29` · `ref:01aa8a3ca6`

### 2. Connecting to C2 port 5432

`T1095` · Confidence **High** · Dynamic

During execution the process initiated 7 TCP connections to 134.175.194[.]17:5432 (the first about 3 seconds after startup, retrying at intervals of 6 to 36 seconds); port 5432 is the PostgreSQL default port and was used to disguise the C2 channel.

> **Evidence**: network monitoring log (pid 4668): requested TCP 134.175.194[.]17:5432, times 23:46:02 / 23:46:08 / 23:46:28 / 23:46:38 / 23:47:14 / 23:47:19 / 23:48:25
> 
> **Source**: `ref:6ec5b8e60d` · `ref:ad25e7b42c`

### 3. Plaintext C2 configuration in memory

`T1027` · Confidence **High** · Dynamic

During execution, a plaintext client configuration JSON was present in memory: server=134.175.194[.]17:5432, type=tcp, vkey=qwe123qwe, salt=qwe123qwe, d=30, h=10, showing that the built-in data was decrypted into a plaintext configuration after startup.

> **Evidence**: process memory dump offset 40945216: {"server":"134.175.194[.]17:5432","type":"tcp","vkey":"qwe123qwe","proxy":"","salt":"qwe123qwe","l":false,"e":false,"d":30,"h":10}
> 
> **Source**: `ref:ad25e7b42c` · `ref:6ec5b8e60d`

### 4. Reflective loader at the file tail

`T1620` · Confidence **High** · Static

1536 bytes starting at file offset 0x4DE000 (after the last section, not belonging to any section) form an x64 position-independent reflective PE loader: it validates MZ/PE, copies sections and relocations, walks the PEB module list, and resolves LoadLibraryA/GetProcAddress by uppercase-name CRC32.

> **Evidence**: 0x4DE039: mov eax,0x5A4D / cmp word [rbx],ax; 0x4DE094: cmp dword [rdi],0x4550; CRC32 constants 0x6ae69f02=CRC32("KERNEL32.DLL"), 0x3fc1bd8d=CRC32("LOADLIBRARYA"), 0xc97c1fff=CRC32("GETPROCADDRESS")
> 
> **Source**: `ref:6e4f736889` · `ref:92a376ebdb`

### 5. Screen capture capability

`T1113` · Confidence **Medium** · Dynamic

The implant module's import table contains gdi32.BitBlt/CreateDIBSection/CreateCompatibleDC and user32.GetDC/GetMonitorInfoW/EnumDisplayMonitors, providing the ability to capture desktop screenshots for remote desktop use.

> **Evidence**: implant module IAT: gdi32.BitBlt @0x7C1454, CreateDIBSection @0x7C1464; user32.EnumDisplayMonitors/GetDC @0x7B80C8 area
> 
> **Source**: `ref:01aa8a3ca6` · `ref:175dc8e434`

### 6. Inject keyboard and mouse input

`T1219` · Confidence **Medium** · Dynamic

The implant module's import table contains user32.SendInput/MapVirtualKeyA/VkKeyScanA/GetCursorPos/SetForegroundWindow/PostMessageA, allowing it to inject keyboard and mouse events into the desktop for remote control.

> **Evidence**: user32.SendInput @IAT 0x7C1814, MapVirtualKeyA @0x7C17E4, GetCursorPos @0x7C1794, SetForegroundWindow @0x7C181C
> 
> **Source**: `ref:01aa8a3ca6`

### 7. Read and write the clipboard

`T1115` · Confidence **Medium** · Dynamic

Clipboard API names such as GetClipboardData and SetClipboardData appear in memory in the same area as the configuration strings, providing the ability to read and write clipboard contents.

> **Evidence**: around memory dump offset 40205300: GetClipboardData / SetClipboardData / GetFileAttributesExW adjacent to 134.175.194[.]17:5432
> 
> **Source**: `ref:ad25e7b42c`

### 8. Execute system commands

`T1059.001` · Confidence **Medium** · Dynamic

The implant module's strings include C:\Windows\System32\cmd.exe, powershell, and the os/exec package path, providing the ability to execute operator commands through a system shell.

> **Evidence**: implant module strings: C:\Windows\System32\cmd.exe (offset 4222752), powershell (offset 4175719), os/exec (offset 4168183)
> 
> **Source**: `ref:175dc8e434` · `ref:d1a140050b`

### 9. Enumerate processes and windows

`T1057` · Confidence **Medium** · Dynamic

The implant module's import table and strings include EnumWindows/GetWindowTextA/GetWindowThreadProcessId and EnumProcesses/Process32FirstW, allowing it to enumerate windows and processes and obtain the foreground window title.

> **Evidence**: user32.EnumWindows @0x7C1784, GetWindowTextA @0x7C17CC; memory strings EnumProcesses / Process32FirstW
> 
> **Source**: `ref:01aa8a3ca6`

### 10. Collect host account information

`T1033` · Confidence **Medium** · Dynamic

GetComputerNameExW, GetTokenInformation, and ConvertSidToStringSidW appear in memory along with the actual hostname, indicating the client collects host information such as hostname, token, and user SID.

> **Evidence**: around memory dump offset 40205389: GetComputerNameExW / DESKTOP-7QK4M2P / GetTokenInformation / ConvertSidToStringSidW
> 
> **Source**: `ref:ad25e7b42c`

### 11. Symbol and string obfuscation

`T1027` · Confidence **High** · Static

Go symbols and strings are obfuscated: the buildinfo version string is unknown, function/package names are replaced with random identifiers, and the .data section carries 3.3MB of high-entropy data (entropy 7.97) holding encrypted literals and embedded data.

> **Evidence**: .data entropy 7.97; .rdata name table contains random identifiers such as TuKWTbxFG/WpKps2juo; Go buildinf version is unknown
> 
> **Source**: `ref:c0b72a8802` · `ref:d6e97f0f03` · `ref:d30b255e41`


## IOCs (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `134.175.194[.]17:5432` | 5432 | c2 | Dynamic | Observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `134.175.194[.]17` | Yes | Static |
| `c2_port` | `5432` | Yes | Static |
| `transport` | `tcp` | Yes | Dynamic |
| `vkey` | `qwe123qwe` | Yes | Dynamic |
| `salt` | `qwe123qwe` | Yes | Dynamic |
| `heartbeat` | `h=10` | No | Dynamic |
| `disconnect_time` | `d=30` | No | Dynamic |
| `encrypt_flag` | `e=false` | No | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `134.175.194[.]17:5432` (port 5432); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not conclude that the sample has anti-debugging/anti-VM capabilities just because it contains rdtsc, cpuid, and GetThreadContext: these are routine instructions and thread context interfaces of the Go runtime.
- Do not claim that persistence was established: no changes to HKCU/HKLM Run keys, services, or scheduled tasks were observed within the dynamic window.
- Do not classify it as a downloader or ransomware: the implant module is mapped directly from built-in data in memory, and no dropped files or file encryption behavior were observed.
- Do not assert that credentials or keylogging content were stolen: only clipboard, screen, and input control capabilities are confirmed from the import table and strings; no actual operator session was captured.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `1102bee14e205d86f9828a4286813fd53b8936082025c480c9a2ca942371aff9`) |

**Limitations and pending verification**

1. C2 has only connection attempts: network monitoring recorded multiple TCP handshake-style outbound connections, but no complete request/response or callback session was obtained, so the C2 entry is marked as statically recovered and remains pending dynamic re-verification.
2. The family determination is based on the implant module's export name (tcp_windows_amd64.dll), Go configuration structure, and robotgo dependency; the sample's symbols are obfuscated and there is no explicit family string, so this is a medium-confidence conclusion.
3. The implant module is a memory-reconstructed version, not the original file bytes; the hashes of dumps at two time points differ slightly (runtime memory was modified), and the reported hash corresponds to the main dump.
4. Screen capture, keyboard/mouse injection, clipboard, and command execution capabilities are confirmed from the implant module's import table and strings; no session in which the operator actually issued commands was captured.
5. No static decryption was performed on the high-entropy data embedded in .data; the correspondence between the built-in payload and the implant module is inferred from timing and memory-mapping behavior.
6. Information such as the hostname observed in the sandbox belongs to the test environment and is not treated as victim host IOC.

## Evidence Index

<details>
<summary>Expand 21 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c0b72a8802` | Sample triage | Hash/section entropy/structure anomaly triage: .data entropy 7.97, only 2 DLLs imported |
| `ref:d6e97f0f03` | PE structure parsing | PE64 GUI, 11 sections, entry RVA 0x14B0, no resource/debug directories |
| `ref:7c1528a78b` | Import table parsing | KERNEL32+msvcrt, 101 imports in total, Go/MinGW runtime characteristics |
| `ref:b061d9ef9e` | pe.exports | Only export _cgo_dummy_export, a Go cgo link artifact |
| `ref:d30b255e41` | String extraction | 7603 ASCII strings; Go runtime error strings and randomized identifiers |
| `ref:c64ba5e47f` | Cryptographic constant identification | Only CRC32 and base64 constants; no AES/SHA algorithm constants hit |
| `ref:555407a976` | unpack.detect | No common packer signatures hit; not UPX/common packer |
| `ref:9d8a505a0c` | unpack.antidebug | GetThreadContext/rdtsc/cpuid hits, routine Go runtime implementation |
| `ref:6e4f736889` | disasm.bytes | Overlay disassembly: MZ/PE validation and indirect call entry |
| `ref:92a376ebdb` | evidence.record | Script confirms the overlay is a reflective PE loader resolving exports by CRC32 hash |
| `ref:7ec48f650f` | dyn.run | Emulation only reached Go runtime initialization; no malicious API behavior produced |
| `ref:6ec5b8e60d` | Dynamic analysis platform | Real dynamic run: process 4668, memory implant PE dump, 7x TCP 134.175.194[.]17:5432 |
| `ref:0918360c9a` | PE structure parsing | Implant module is PE64 DLL, 11 sections, 126 imports, entry RVA 0x1330 |
| `ref:ca08f83b29` | pe.exports | Implant module export DLL name tcp_windows_amd64.dll |
| `ref:01aa8a3ca6` | Import table parsing | Implant module IAT: user32/gdi32 screen, input, window, and clipboard-related APIs |
| `ref:d1a140050b` | String extraction | Implant module 12409 strings, including Go runtime and network/command-related strings |
| `ref:ad25e7b42c` | evidence.record | Extracted plaintext C2 configuration and host information strings from memory dump |
| `ref:175dc8e434` | evidence.record | Implant module config structure, robotgo dependency, and cmd.exe/powershell strings |
| `c2_evidence:6f7a6bea` | Connection evidence extraction | Dynamic network monitoring recorded 7 connection attempts to 134.175.194[.]17:5432; full session not captured |
| `telemetry:6f7a6bea` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 126; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:6f7a6bea:4668` | Process event monitoring | Short-lived process event: 6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597.exe (pid 4668; MD5=F275B989397C9193B3962FF7AA1CC716,SHA256=6F7A6BEAEE97BBDC9CADD45AC2D35DB9673E77A610DD577C5587DED2E7183597,IMPHASH=29C78BE06B08F1034FB52A93199307FF) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
