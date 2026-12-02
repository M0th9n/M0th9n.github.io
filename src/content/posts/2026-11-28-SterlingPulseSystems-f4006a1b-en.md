---
title: "Malware Sample Analysis: SterlingPulseSystems (PE · exe · f4006a1b)"
published: 2026-11-28
draft: false
description: "Malicious (medium confidence): SterlingPulseSystems · loader/backdoor · difficulty hard · dynamic sandbox + static decompilation"
tags: ["SterlingPulseSystems","loader","backdoor","PE"]
family: "SterlingPulseSystems"
behaviors: ["loader","backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-SterlingPulseSystems-f4006a1b"
---

> [!WARNING]
> **Verdict: malicious** · Family **SterlingPulseSystems** (unconfirmed) · Confidence **medium**
> 
> Aliases: Sterling Pulse Systems (self-signed publisher), SterlingPulseSystems/main.go Go loader
> 
> The sample is a symbol-obfuscated Go program (module SterlingPulseSystems/main.go, -trimpath). After actually running in an isolated Windows environment, its process held a private RWX memory region (0x140000000, 258,048 bytes) within about 2 seconds of startup, containing a complete PE image (SizeOfImage 259,682; PE headers, section table and IAT all parseable), which memory scanning flagged as an implanted PE and successfully dumped. The imported surface of the dumped payload concentrates on screen capture (GetDC/GetWindowDC/BitBlt/GetDIBits/CreateCompatibleBitmap/EnumDisplaySettingsW) and desktop/foreground window control (CreateDesktopW/OpenDesktopW/CloseDesktop/GetForegroundWindow/GetKeyboardLayout), and also includes WMI/COM and user information calls. Meanwhile, the source program's .rdata embeds an approximately 285,360-byte high-entropy (≈7.9) data container, which the main program copies wholesale into a heap object. The file also carries a self-signed "Sterling Pulse Systems" code-signing certificate with a DigiCert timestamp, creating the appearance of a vendor signature. The above combination (in-process reflective payload + high-entropy embedded container + symbol obfuscation + self-signed brand disguise) already constitutes directly provable suspicious loader/backdoor capability, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **SterlingPulseSystems** · aliases Sterling Pulse Systems (self-signed publisher), SterlingPulseSystems/main.go Go loader · _unconfirmed_ |
| Confidence | **Medium** |
| Behavior class | loader · backdoor |
| Difficulty | hard |
| First seen | 2026-11-27 02:18:40 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Map RWX payload in-process</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Payload can capture screen</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Silent residency after running</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Self-signed brand cert disguise</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Go symbol name obfuscation</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7` |
| MD5 | _Not recorded_ |
| Size | 11,585,464 bytes (11.0 MB) |
| Type | PE · `exe` |

## Behavioral Analysis

**7** behaviors in total, each backed by evidence; **4** are statically available and **3** were obtained through dynamic analysis.

### 1. Mapping an RWX payload in-process

`T1055` · Confidence **High** · Dynamic

About 2 seconds after the sample process (PID 2584) started, a 258,048-byte MEM_PRIVATE, PAGE_EXECUTE_READWRITE memory region existed at 0x140000000, starting with 'MZ'; memory scanning judged it an implanted PE not listed in the module table and successfully dumped it (247,906 bytes, 4 sections, SizeOfImage 259,682).

> **Evidence**: Memory forensics: '4d 5a 78 00…' (MZ) at 0x140000000; memory scan reports implanted_pe=1, protection=0x40, module=140000000, module_size=0x3f000
> 
> **Source**: `ref:c24adcb241` · `ref:bd61ff2b44` · `ref:9ff8447814`

### 2. Payload has screen capture capability

`T1113` · Confidence **Medium** · Dynamic

The dumped payload's import names include screen capture functions such as GetDC, GetWindowDC, BitBlt, GetDIBits, CreateCompatibleBitmap, CreateCompatibleDC, EnumDisplaySettingsW and GetSystemMetrics, along with CreateDesktopW/OpenDesktopW/CloseDesktop, GetForegroundWindow, GetKeyboardLayout, GetUserNameA, LookupPrivilegeValueW and CoInitializeSecurity/CoSetProxyBlanket/CoCreateInstance (COM/WMI) and other desktop and host-information functions, giving it screenshot and hidden-desktop operation capability.

> **Evidence**: Memory payload .rdata import name table: BitBlt / GetDIBits / CreateCompatibleBitmap / CreateDesktopW / OpenDesktopW / GetForegroundWindow / GetKeyboardLayout / CoInitializeSecurity
> 
> **Source**: `ref:ca084db5a4` · `ref:476b6dc916`

### 3. Silent residency after running

`T1059` · Confidence **High** · Dynamic

The sample survived continuously in the dynamic environment for about 148 seconds until analysis closure; during this period it created no child processes, made no network connections (network monitoring recorded no DNS/TCP requests for this PID), and no file drops or registry writes were observed; behavior is consistent with "waiting for standard input after startup".

> **Evidence**: Process timeline: first seen 01:50:04, closed 01:52:31, only 1 candidate process, 0 new processes; no entry for this PID in the network monitoring log; telemetry has only 1 process creation event for this image
> 
> **Source**: `ref:490e51f551` · `ref:56da4fbb59` · `ref:533b5cd5ec`

### 4. Self-signed brand certificate disguise

`T1553.002` · Confidence **High** · Static

The file carries an Authenticode signature: the signer certificate subject and issuer are both C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems (a self-signed root, not issued by a public CA), timestamped by a public timestamp service, creating a "vendor-signed" appearance.

> **Evidence**: Certificate table parsing: subject=C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems; issuer=same subject; timestamp chain is DigiCert TSA
> 
> **Source**: `ref:8e91464b74` · `ref:c9c91a2619`

### 5. Go symbol name obfuscation

`T1027` · Confidence **High** · Static

Built with Go 1.21.9, module path SterlingPulseSystems/main.go, compiled with -trimpath; the 50-odd function names in the main package are all random strings (such as main.gcmiICga2nN, main.xoBGkBgW, main.fjQEUUTF), with no .debug information, consistent with garble-style symbol obfuscation, significantly raising the cost of static analysis.

> **Evidence**: Go build info: path SterlingPulseSystems / go1.21.9 / -trimpath=true; function table parsing yields randomly named functions such as main.gcmiICga2nN(0xbbc80), main.xoBGkBgW(0x3f5240)
> 
> **Source**: `ref:060aafabd8` · `ref:8d95731e7f`

### 6. Embedded high-entropy data container

`T1027` · Confidence **High** · Static

Inside .rdata (starting around 0x9b44ec) there is a 16-byte constant and about 285,360 bytes of high-entropy (around 7.9) data; disassembly shows main.xoBGkBgW first allocates an object, writes the 16-byte constant, then uses rep movsq 35,670 times (285,360 bytes) to copy the whole block into the new object, showing the container is part of the program's execution path.

> **Evidence**: main.xoBGkBgW rva 0x3f5240: lea rsi,[rip+0x5bc22f]→0xdb517a; mov ecx,0x8b56; rep movsq; preceded by movabs rcx,0x72c5d6650de8724a / 0x2afacadbe9300d48
> 
> **Source**: `ref:79ea0392ac` · `ref:7392e0aa22` · `ref:4c283316b6`

### 7. Parsed text command interface

`T1059` · Confidence **Medium** · Static

The program implements parsing of pipe-separated ADD/QUERY/REMOVE text commands (error strings such as malformed command syntax, unknown command verb %q, ADD requires 8 fields), and around fields such as scenario name/piston/wind/hull outputs JSON and DOT graphs; this business interface reads data from standard input and may serve both as a legitimate appearance and as a command entry point.

> **Evidence**: main.gcmiICga2nN(0xbbc80) references strings such as INGEST_COMMAND/EXECUTE_QUERY/PACKAGE_ARCHIVE/SCORE_AND_RANK/COMPUTE_HULL/BUILD_SEGMENT_TREE; the string table contains ADD|/QUERY| command samples and JSON tags
> 
> **Source**: `ref:7e667d4291` · `ref:4c283316b6`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `embedded_container_rva` | `from about 0x9b44ec: 16-byte constant (4a72e80d65d6c572480d30e9dbcafa2a) + about 285,360 bytes high-entropy (≈7.9) data; the main program allocates an object in main.xoBGkBgW (rva 0x3f5240) then copies the whole block with 35,670 rep movsq` | yes | static |
| `payload_image_base` | `0x140000000 (private RWX memory region, SizeOfImage 259,682, dump file 247,906 bytes)` | yes | dynamic |
| `payload_sha256` | `43689dbd2f1a1afd8ccf19d9ac0cc32ea46354d316fe643c4a59437f4720aea1` | yes | dynamic |
| `signer_subject` | `C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems (self-signed; issuer same as subject)` | no | static |
| `go_build_module` | `SterlingPulseSystems/main.go, go1.21.9, -trimpath=true, GOOS=windows` | no | static |

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Must not claim a C2 address or outbound behavior was found: network monitoring recorded no DNS/TCP requests while the process ran; the c2 field is empty.
- Must not classify this sample as ransomware or a credential stealer: no file encryption, browser/wallet data reads or credential exfiltration were observed.
- Must not claim the memory payload has been executed and produced behavior: it is only confirmed that the complete PE image resided in RWX memory and could be dumped by memory forensics; it was not seen going online, dropping files or injecting other processes.
- Must not claim persistence exists: no service, scheduled task or registry autorun was observed.
- Must not treat the "organ stop index/scenario computation" business appearance as direct evidence of benignness: it coexists with the in-process reflective payload, embedded high-entropy container and self-signed brand certificate; the appearance alone cannot rule out malicious loading.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sandbox did not provide standard input to the sample, so the ADD/QUERY/REMOVE business logic and the possible command entry point were not triggered; only startup-phase residency and the memory payload were observed.
2. Network monitoring recorded no DNS/TCP activity for the process, so no C2 or callback target can be given; an empty c2 does not mean the sample lacks network capability.
3. The decryption/unpacking algorithm of the embedded ~285 KB high-entropy container has not been reproduced, and plaintext matching the memory payload bytes could not be statically reconstructed from the file; the payload's origin (that container or runtime generation) still awaits verification.
4. The memory payload is only confirmed to reside there with its import surface; its actual screenshotting, desktop switching or networking was not observed, so "backdoor/RAT" is judged by capability surface, not by observed behavior.
5. The family name SterlingPulseSystems is taken from the sample's own module path and self-signed certificate, not a canonical family name from public intelligence; confidence is medium and uncertain.

## Evidence Index

<details>
<summary>Expand 22 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c9c91a2619` | static-pe-triage | Hash/section entropy/packing score: sha256=f4006a…d1da7, 8 sections, .text entropy 6.025, packing.score=0, anomalies 0; imports only kernel32 (45) |
| `ref:8c95b1bbcb` | static-pe-headers | PE64 GUI, image_base 0x400000, entry rva 0x61420, SizeOfImage 11,964,416; SECURITY directory present (rva 0xb0a000, 8120 bytes) |
| `ref:ed3c03513d` | static-imports | Only kernel32, 45 imported functions, including VirtualAlloc/VirtualFree/VirtualQuery, LoadLibraryW/GetProcAddress/CreateThread/DuplicateHandle/CreateProcessW and others |
| `ref:7e667d4291` | static-strings | 8,266 ASCII strings; includes Go build ID, SterlingPulseSystems, ADD\|/QUERY\| command samples, JSON tags, DOT graph format; no URL/IP |
| `ref:060aafabd8` | static-strings | Go 1.21.9, path SterlingPulseSystems, -trimpath=true, GOOS=windows; main.* random function names and organ/scenario business strings |
| `ref:8d95731e7f` | static-gosymtab | Parsed Go pclntab to get 2,056 functions; main.main rva 0x21c120, main.gcmiICga2nN rva 0xbbc80, main.xoBGkBgW rva 0x3f5240, etc. |
| `ref:4c283316b6` | static-xref | String cross-references: main.gcmiICga2nN references INGEST_COMMAND/PACKAGE_ARCHIVE/SCORE_AND_RANK/COMPUTE_HULL/BUILD_SEGMENT_TREE; main.main references Cathedral_Baseline_Registration |
| `ref:79ea0392ac` | static-disasm | Inside main.xoBGkBgW: after movabs rcx,0x72c5d6650de8724a / 0x2afacadbe9300d48 are written to the new object, lea rsi→0xdb517a, mov ecx,0x8b56, rep movsq copies 285,360 bytes |
| `ref:7392e0aa22` | static-entropy | In the 0x9b4680–0x9f9e80 range, 1 KB window entropy reaches 7.68–7.94, judged an embedded high-entropy data container; whole .rdata section entropy remains 2.039 (the container share is small) |
| `ref:8e91464b74` | static-certificate | Authenticode certificate chain: signer subject=issuer=C=US,O=Sterling Pulse Systems,CN=Sterling Pulse Systems (self-signed), plus DigiCert Trusted Root G4 and DigiCert timestamp chain |
| `ref:490e51f551` | dynamic-sandbox | Real dynamic detonation: sample dropped and executed, 1 candidate process (PID 2584), 29 polls, rolled back after closure; memory scanning dumped 2 files |
| `ref:56da4fbb59` | dynamic-timeline | Timeline: first seen 01:50:04, closed 01:52:31; only 1 process event, no new processes; detonator dumped early.t0.dmp (44,828,686 bytes) |
| `ref:bd61ff2b44` | dynamic-memory-forensics | This process's memory scan: workingset found module 140000000, size 0x3f000, MEM_PRIVATE, protection 0x40, implanted_pe=1, is_64_bit=1; dumped 140000000.exe; the same log contains the process runtime environment |
| `ref:533b5cd5ec` | dynamic-network-capture | Network monitoring log: only outbound traffic from system processes (svchost/monitoring component/Edge update), no DNS/TCP records for sample PID 2584 |
| `ref:c24adcb241` | dynamic-minidump | Process minidump memory list: region at VA 0x140000000 size 258,048, first bytes 4d 5a 78 00 (MZ), confirmed an in-memory PE image |
| `ref:9ff8447814` | dynamic-payload-carve | Extracted the payload from memory scan artifacts: 247,906 bytes, sha256=43689dbd2f1a1afd8ccf19d9ac0cc32ea46354d316fe643c4a59437f4720aea1 |
| `ref:c0ce717bfb` | static-pe-headers | Payload structure: PE64 GUI, 4 sections (.text/.rdata/.data/.reloc), image_base 0x140000000, entry rva 0x20f0, SizeOfImage 259,682, no signature/no debug directory |
| `ref:476b6dc916` | static-imports | Payload import surface (memory reconstruction): screen/desktop/COM APIs, including BitBlt, GetDIBits, CreateDesktopW, OpenDesktopW, GetForegroundWindow, GetKeyboardLayout, CoInitializeSecurity, etc. |
| `ref:ca084db5a4` | static-strings | Payload .rdata: import name table (ExitProcess/GetCommandLineW/…/BitBlt/CreateCompatibleBitmap/GetDIBits/GetUserNameA/LookupPrivilegeValueW) and obfuscated strings, '23.11.2026', '74af12e21fd684da55c475747f8da28d' |
| `ref:b059cd90df` | dynamic-telemetry | Telemetry has only 1 process creation event for the sample image (PID 2584, parent powershell.exe); no registry/file/service events triggered by the sample appeared |
| `telemetry:f4006a1b` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 108; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:f4006a1b:2584` | Process event monitoring | Short-lived process event: f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7.exe (pid 2584; MD5=D614090CB0A0BEFD0D31FB35CFB13342,SHA256=F4006A1B917A9E55993D3A17C3A59546C9C3A09FA964742E02867DEC860D1DA7,IMPHASH=4F2F006E2ECF7172AD368F8289DC96C1) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
