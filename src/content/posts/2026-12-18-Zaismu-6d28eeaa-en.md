---
title: "Malware Sample Analysis: Zaismu (PE · exe · 6d28eeaa)"
listTitle: "Zaismu · 6d28eeaa"
published: 2026-12-18
draft: false
description: "Malicious (high confidence): Zaismu · loader/injector/implant · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Zaismu", "loader", "injector", "implant", "PE"]
family: "Zaismu"
behaviors: ["loader", "injector", "implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-18-Zaismu-6d28eeaa"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Zaismu** · Confidence **high**
> 
> Aliases: ZaismuClient, Etribreax Zaismu
> 
> After running, the sample drops and launches a temp-directory child process in the isolated environment, implanted PE/shellcode appears in its own and explorer.exe memory, and it actively resolves and sends HTTP POST requests carrying host identifiers and encrypted data to ctom42[.]tattoo on port 443; the above malicious behaviors were all directly observed through real dynamic execution and memory forensics.

## Overview

| Item | Content |
|:--|:--|
| Family | **Zaismu** · Aliases ZaismuClient, Etribreax Zaismu |
| Confidence | **High** |
| Behavioral class | loader · injector · implant |
| Difficulty | hard |
| First seen | 2026-12-16 17:55:54 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6d28eeaafe60cb11fd4c06ba3faf2c1db2a63b1bfa4a9453e30471d30df26cfb/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drop and execute stage-2 payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Beacon C2 and report host ID</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Upload encrypted data to C2</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1041</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Implant PE in own process</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Inject payload into explorer</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `6d28eeaafe60cb11fd4c06ba3faf2c1db2a63b1bfa4a9453e30471d30df26cfb` |
| MD5 | _Not recorded_ |
| Size | 4,526,448 bytes (4.3 MB) |
| Type | PE · `exe` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T152266C07BE9451E4D092EB38C6671B72A6B6F888D33633EB5E8036701F753D1AA79704` |
| Compile time | Invalid (0) |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.67 (`.rdata`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**7** behaviors in total, each linked to evidence; **2** are available statically and **5** were obtained through dynamic analysis.

### 1. Drop and execute stage-2 payload

`T1105` · Confidence **high** · Dynamic

At runtime the sample process writes an embedded executable to %TEMP%\mixtier15.exe and then launches that file as a separate child process; the child process version information is Zaismu/Etribreax/ZaismuClient.exe, forming the complete chain of dropping and executing a stage-2 payload.

> **Evidence**: process/file creation telemetry: PID 6840 creates C:\Users\analyst\AppData\Local\Temp\mixtier15.exe; process creation telemetry: PID 8084 starts with cmdline "...\mixtier15.exe", parent PID 6840, Image=mixtier15.exe, OriginalFileName=ZaismuClient.exe
> 
> **Sources**: `ev-000019` · `ref:ccd7dfab17`

### 2. Beacon C2 and report host identifiers

`T1071.001` · Confidence **high** · Dynamic

After resolving the domain ctom42[.]tattoo, the main process initiates a TLS connection to 192.0.2[.]123:443, sends a POST request to / with a Chrome/117 User-Agent, and the first form body contains tag=f89db2a21ccc2f9d6299df62fdeab2ff, exp=1796910823, hwid=0137dfff850f0689d389fd2b7a15aa35, showing license tag and host fingerprint reporting.

> **Evidence**: network emulation logs from 01:16:39 show PID 6840 querying ctom42[.]tattoo and connecting to 192.0.2[.]123:443; at 01:16:44 HTTPListener443 records POST /, Host=ctom42[.]tattoo, Content-Type=application/x-www-form-urlencoded, body containing tag/exp/hwid; DNS resolution telemetry PID 6840 QueryName=ctom42[.]tattoo
> 
> **Sources**: `ev-000019` · `ref:ccd7dfab17`

### 3. Upload encrypted data to C2

`T1041` · Confidence **high** · Dynamic

On the same C2 connection, the main process then sends a multipart/form-data request (field access_token empty, type=0, file named data, content 1216 bytes of high-entropy binary), and sends another 6 bytes of application/octet-stream data, indicating encrypted data or session payload exfiltration to the C2.

> **Evidence**: network emulation log 01:16:44 HTTPListener443 records a multipart POST with boundary=1o1FwHky, name="file"; filename="data" application/octet-stream about 1216B; then records an application/octet-stream Content-Length=6 POST, Host=ctom42[.]tattoo
> 
> **Sources**: `ev-000019` · `ref:ccd7dfab17`

### 4. Implant PE in own process

`T1620` · Confidence **high** · Dynamic

A memory scan found an unlisted-module implanted PE at base 0x140000000 inside the main sample process PID 6840 (MEM_PRIVATE, 268933 bytes, 4 sections, separate import table), indicating the sample reflectively loads or implants a second-stage PE in its own address space.

> **Evidence**: memory scan report PID 6840 scanned.modified.implanted_pe=1, module=140000000 size=41000, is_listed_module=0, protection=40 MEM_PRIVATE, has_pe=1; dump file 140000000.exe parses as an AMD64 executable with entry RVA 0x2130, 0 exports, and 40 imported DLLs
> 
> **Sources**: `ev-000019` · `ref:35b249ff7b`

### 5. Inject payload into explorer process

`T1055` · Confidence **medium** · Dynamic

Within the analysis window, implanted content was found in explorer.exe (PID 4128) memory: at 0x8fe0000 there is a 798720-byte shellcode region (containing a PE structure internally), and at 0x8fe2000 there is a 790528-byte executable DLL with 8 sections, TLS, and .fptable, indicating the sample chain uses process injection to keep the payload resident in a system process.

> **Evidence**: full process memory scan report PID 4128 main_image_path=C:\Windows\explorer.exe, modified.implanted_pe=1, scan module 8fe0000 has_pe=1/has_shellcode=1 sections_count=8 is_dll=1; artifacts 8fe0000.shc 798720B, 8fe2000.dll 790528B (PE parsing: TLS, .fptable, 8 sections)
> 
> **Sources**: `ev-000019` · `ref:f87a274027` · `ref:fc71ad6f41`

### 6. Static indicators of anti-debugging and environment probing

`T1622` · Confidence **medium** · Static

Static scanning identified anti-debugging/environment-probing traces in .text, including a GetThreadContext import, RDTSC timing checks (RVA 39057), CPUID (RVA 10152), and int 2Dh (RVA 337839); meanwhile the structure scan shows no packing, and the WinLicense packer verdict lacks structural and string corroboration.

> **Evidence**: anti-analysis static scan: GetThreadContext via kernel32 import, rdtsc @0x9881(.text), int 2Dh @0x5273f(.text), cpuid @0x27a8(.text), level=high_confidence_evasion; packer detection returns packed=false, packer=null; no WinLicense/Themida/VMProtect strings detected in the sample
> 
> **Sources**: `ref:70a4f7f6d3` · `ref:21c972cbec` · `ref:076796fdcc`

### 7. Go obfuscation and runtime decryption

`T1027` · Confidence **high** · Static

The sample is a standalone executable compiled with Go 1.21.2 (module IronRidge, CGO_ENABLED=0, trimpath); main-package function names are randomized, and static strings contain no plaintext C2 domain, User-Agent, or license tag; these network settings only appear at runtime, indicating key configuration is decrypted/generated at runtime.

> **Evidence**: static strings contain the Go build ID and go1.21.2; the symbol table has 42 randomly named main.* functions plus main.main; the import table has only 45 kernel32 symbols including LoadLibraryW/LoadLibraryExW/GetProcAddress; static scanning did not hit ctom42/tattoo/Chrome/117/tag=/hwid=, while the dynamic network requests show them in full
> 
> **Sources**: `ref:225427b022` · `ref:480cbaebea` · `ref:076796fdcc` · `ref:51dc8d99f1`


## IOCs (Defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated a TCP connection to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://ctom42[.]tattoo/` | 443 | c2 | dynamic | observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `%TEMP%\mixtier15.exe` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `ctom42[.]tattoo` | yes | dynamic |
| `c2_port` | `443` | yes | dynamic |
| `c2_uri` | `/` | yes | dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0[.]0 Safari/537.36` | no | dynamic |
| `campaign_id` | `f89db2a21ccc2f9d6299df62fdeab2ff` | yes | dynamic |
| `expiry_epoch` | `1796910823` | no | dynamic |
| `install_path` | `%TEMP%\mixtier15.exe` | yes | dynamic |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://ctom42[.]tattoo/` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `%TEMP%\mixtier15.exe` and its parent process chain, and confirm whether it is a drop or persistence location of the sample.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easily misjudged**; take care when citing this report.

- Do not assert that the sample is packed with WinLicense or Themida based solely on static packer/anti-debug precheck results; the PE structure scan shows packed=false and no packer sections, and no corresponding strings were detected in the sample.
- No registry Run keys, services, or scheduled-task persistence writes were observed; it must not be claimed that the sample established a persistence mechanism.
- No credential theft, file-encrypting ransomware, or lateral movement behavior was observed; it should not be classified as ransomware, infostealer, or worm.
- Existing events cannot directly distinguish whether the actor injecting into explorer.exe is the main sample or the child process mixtier15.exe; it must not be written as an observed injection API call by a specific PID.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | No |

**Limitations and items to verify**

1. No registry Run keys, services, or scheduled-task persistence writes were observed; network emulation recorded only the request side and did not obtain C2 response content, so subsequent commands and task assignments cannot be confirmed.
2. The child process mixtier15.exe could not be dumped (open_failed=87); the full execution chain of 8fe2000.dll and 140000000.exe was not reconstructed step by step, and only their PE structures, import surfaces, and memory implantation facts were confirmed.
3. The WinLicense packer signal in the static precheck is not corroborated by strings or PE structure (packer detection packed=false); CPUID/RDTSC/int 2Dh may partly come from the Go runtime or compiler boilerplate, so the anti-debugging strength remains a reserved judgment.
4. The specific initiating process of the explorer.exe injection (main sample or child process) was not directly distinguished by API call events; attribution is based on the sample chain's execution time window and memory forensics.
5. Configuration such as the C2 domain, User-Agent, and tag/exp does not appear in plaintext in the static sample and was obtained from runtime dynamic network observation, so the relevant fields are all marked as dynamic.

## Evidence Index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000019` | evidence.record | Dynamic artifact summary: process/file creation, C2 request content, memory implantation, and telemetry diff |
| `ref:ccd7dfab17` | Dynamic analysis platform | Real sandbox run return: candidate process PID 6840, timeline and artifact archive, rolled back |
| `ref:51dc8d99f1` | PE structure parsing | Sample PE structure: AMD64, 8 sections, entry RVA 391200, no structural anomalies |
| `ref:076796fdcc` | Import table parsing | Sample import table: 45 kernel32 symbols, including LoadLibraryW/GetProcAddress etc. |
| `ref:70a4f7f6d3` | unpack.antidebug | Static anti-debug signals: GetThreadContext, rdtsc, int 2Dh, cpuid |
| `ref:21c972cbec` | unpack.detect | Packer detection: packed=false, packer=null |
| `ref:225427b022` | String extraction | String extraction: Go build ID, 8948 ASCII strings, no plaintext C2 domain |
| `ref:480cbaebea` | decompile.symbols | Function symbol list: 1709 function entries |
| `ref:35b249ff7b` | PE structure parsing | Implanted PE structure of 140000000.exe: 4 sections, 40 imported DLLs |
| `ref:f87a274027` | PE structure parsing | 8fe2000.dll structure: AMD64 DLL, 8 sections, TLS/.fptable |
| `ref:fc71ad6f41` | Import table parsing | 8fe2000.dll imports: 109 symbols, kernel32/user32/ntdll |
| `ref:39d44f6805` | String extraction | 140000000.exe string statistics: 572 ASCII strings |
| `ref:6438e24be9` | String extraction | 8fe2000.dll string statistics: ASCII 1219 / UTF16 53 |
| `dynamic_plan:6d28eeaa` | PE structure parsing | Pure-byte precheck type pe_exe, recommended tier windows_sandbox, anti-debug grade high_confidence_evasion |
| `c2_evidence:6d28eeaa` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to ctom42[.]tattoo:443; no complete session was captured |
| `telemetry:6d28eeaa` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 128; ETW short-lived process events 2; filtered tool/system noise 22 |
| `etw:6d28eeaa:6840` | Process event monitoring | Short-lived process event: 6d28eeaafe60cb11fd4c06ba3faf2c1db2a63b1bfa4a9453e30471d30df26cfb.exe (pid 6840; MD5=795AF49370AD4682BA19A318ECAF6A57,SHA256=6D28EEAAFE60CB11FD4C06BA3FAF2C1DB2A63B1BFA4A9453E30471D30DF26CFB,IMPHASH=4F2F006E2ECF7172AD368F8289DC96C1) |
| `etw:6d28eeaa:8084` | Process event monitoring | Short-lived process event: mixtier15.exe (pid 8084; MD5=415D549F9A8FE9F662B6E7893FD521C1,SHA256=CC82A4B6E66A7CB12720939AFBEDBE8D689B3A24A6C9C8F9710438A79725C6C7,IMPHASH=14D6B8DCABD2A868C78F76C5F27F7799) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
