---
title: "Malware Sample Analysis: WPS Office kvpvbsext64.dll (Kingsoft kvprinter component) · (PE · exe · 709fc7b4)"
listTitle: "未归因 · 709fc7b4"
published: 2026-12-05
draft: false
description: "Benign (high confidence): WPS Office kvpvbsext64.dll (Kingsoft kvprinter component) · benign · difficulty easy · dynamic sandbox + static decompilation"
tags: ["PE"]
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-05-WPS-Office-kvpvbsext64.dll-Kingsoft-kvprinter-component-709fc7b4"
---

> [!NOTE]
> **Verdict: Benign** · Family **WPS Office kvpvbsext64.dll (Kingsoft kvprinter component)** · Confidence **high**
> 
> Aliases: kvpvbsext, kvprinter, Kingsoft WPS Office
> 
> The file is a PE32+ DLL (with its extension changed to .exe). Its PE Authenticode signature is valid, with the signer being Zhuhai Kingsoft Office Software Co., Ltd. (DigiCert code-signing chain, timestamp 2025-06-04), and both the version resource and the debug symbol path point to kvpvbsext64.dll, the kvprinter component of WPS Office 12.1.0.26375. The import surface consists only of KERNEL32 and five user-mode DLLs: USER32/SHELL32/ole32/OLEAUT32/SHLWAPI, with no network-, registry-, service-, scheduled-task-, process-injection- or cryptography-related imports; dynamic sandbox detonation produced no new processes, network sessions or persistence changes. The code and the exported script-host interfaces are designed features of the WPS printing component, and no malicious implementation was found, so it is judged a legitimately signed component rather than a malicious sample.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **WPS Office kvpvbsext64.dll (Kingsoft kvprinter component)** · aliases kvpvbsext, kvprinter, Kingsoft WPS Office |
| Confidence | **high** |
| Behavior class | benign |
| Difficulty | easy |
| First seen | 2026-12-04 23:33:51 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Verify Kingsoft signature</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Confirm WPS print component</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Export script-host interface</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">No network imports</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">No new process on detonation</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa` |
| MD5 | _not recorded_ |
| Size | 176,632 bytes (172.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `3bcb24a52c7aee5df21c5aa013a893b2` |
| TLSH | `T169047B57B2A454BBE537C234C9935A06EB7674111B6097DF0364827E2F633E0AE3EB60` |
| Compile time | 2026-04-23 05:11:35 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.46 (`.text`) |
| PDB path | `H:\pub_18tol\master_kso_v12\Build\Release_x64\WPSOffice\office6\kvprinter\kvpvbsext64.pdb` |

## Behavior Analysis

There are **11** behaviors in total, each backed by evidence; **8** are available statically and **3** were obtained through dynamic analysis.

### 1. Verify Kingsoft signature

`N/A` · Confidence **high** · Static

The file's PE Authenticode signature is valid, with the signer being Zhuhai Kingsoft Office Software Co., Ltd. (DigiCert code-signing chain, timestamp 2025-06-04); the certificate covers the entire image content, and no post-signing tampering was found.

> **Evidence**: signature verification Status=Valid; Signer=CN=Zhuhai Kingsoft Office Software Co., Ltd.; Issuer=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1; timestamp 2025-06-04
> 
> **Source**: `ev-000021`

### 2. Confirm WPS print component

`N/A` · Confidence **high** · Static

The version resource and debug symbol path consistently point to the kvprinter module of WPS Office 12.1.0.26375; the export table contains ScriptInterpreter::RunScript (0x2400, 0x2480), _X86ScriptHostEntry (0x46f0) and RunDll32Entry (0x4950).

> **Evidence**: PDB string off 130816; export RVAs 0x2400/0x2480/0x46f0/0x4950; version resource ProductName=WPS Office, FileVersion=12,1,0,26375
> 
> **Source**: `ev-000015` · `ev-000016` · `ev-000021`

### 3. Export script-host interface

`T1218.011` · Confidence **medium** · Static

The exported interfaces can be invoked by an external host: _X86ScriptHostEntry parses command-line arguments and enters the internal script execution function, while RunScript wraps COM initialization and enters the same execution path; this capability requires an external host to supply valid arguments and contains no self-starting invocation.

> **Evidence**: 0x46f0 _X86ScriptHostEntry -> CommandLineToArgvW/StrToIntExW -> FUN_0x180001900; 0x2400 RunScript -> FUN_0x1800042f0; 0x4950 RunDll32Entry returns empty
> 
> **Source**: `ev-000014` · `ev-000015` · `ev-000016` · `ev-000017` · `ev-000019` · `ev-000020`

### 4. No network imports

`N/A` · Confidence **high** · Static

Direct imports include only KERNEL32.dll (83 symbols), and delay imports include only five user-mode DLLs: USER32/SHELL32/ole32/OLEAUT32/SHLWAPI; there are no network APIs such as WinINet, WinHTTP, WS2_32 or URLMON, and statically there is no C2, download or outbound channel.

> **Evidence**: import table dll_count=1 (KERNEL32); delay-import resolution yields 5 user-mode DLLs; no network-related imports
> 
> **Source**: `ref:9bc311b081` · `ev-000022`

### 5. No persistence-related imports

`N/A` · Confidence **high** · Static

It does not import persistence APIs such as RegCreateKey/RegSetValue/CreateService/StartService/Schtasks, and no boot auto-start, service installation or scheduled-task creation implementation is seen in the static code paths.

> **Evidence**: the import table has no ADVAPI32 registry/service symbols and no task-scheduling-related APIs; the exported code revolves only around COM and script-host initialization
> 
> **Source**: `ref:9bc311b081` · `ev-000022`

### 6. Not packed and entropy normal

`N/A` · Confidence **high** · Static

.text entropy is 6.457, .rdata 5.001, .data 2.681, with no high-entropy section overall; packer detection did not hit, the import table is complete, and static analysis can proceed directly.

> **Evidence**: packing.score=0; .text entropy 6.457; sections normal
> 
> **Source**: `ev-000004` · `ref:6c9c40004e`

### 7. No cryptographic constants

`N/A` · Confidence **high** · Static

No AES S-box, SHA/MD5 initialization constants, TEA/CRC tables or base64 constants were identified; statically it does not support encryption/decryption, hash verification or configuration decryption.

> **Evidence**: cryptographic constant scan hit_count=0, algorithms=[]
> 
> **Source**: `ref:4cd55af4f8`

### 8. Runtime-level debug probing

`T1497` · Confidence **low** · Static

Statically there are an IsDebuggerPresent import, OutputDebugStringW, x64 gs:[0x60] PEB access and a cpuid instruction; these are consistent with MSVC runtime initialization and CPU feature detection, and no active anti-debugging or environment evasion behavior was observed.

> **Evidence**: IAT IsDebuggerPresent rva 98568; gs:[0x60] rva 48634; cpuid rva 24219
> 
> **Source**: `ref:fc77365f02`

### 9. Detonation produced no new process

`N/A` · Confidence **high** · Dynamic

After automatic detonation in the dynamic sandbox, no new process or child process appeared within 11 polls (candidate_count=0, events=[]); the file is a DLL (with an .exe extension), and the automatic detonator did not establish an executable host invocation chain.

> **Evidence**: dynamic sandbox timeline: polls=11, candidate_count=0, events=[]; the drop record shows the file entered the automatic detonation directory, but no process creation event occurred
> 
> **Source**: `ref:fe270699ae`

### 10. No sample-related outbound connections

`N/A` · Confidence **high** · Dynamic

The sessions recorded by network monitoring are all system updates or analysis-environment traffic; no DNS, TCP or HTTP request initiated by the sample process appeared.

> **Evidence**: dynamic sandbox network log: only system/tool process traffic; the sample process did not appear; no candidate process in the timeline
> 
> **Source**: `ref:fe270699ae`

### 11. Telemetry shows no persistence changes

`N/A` · Confidence **high** · Dynamic

Comparing telemetry before and after detonation: Run keys, security-software exclusions, the certificate store and the service table show no sample-related changes; the new services and certificates all come from the analysis environment's own components.

> **Evidence**: telemetry diff: run_keys changes 0, defender changes 0; services only added analysis-environment components; certificates only added analysis-environment root certificates
> 
> **Source**: `ref:fe270699ae`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (reason in "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOC was recovered.**

## Detection and Mitigation Recommendations

- This report recovered no IOC that can be directly used for blocking; it is recommended to hunt using the static fingerprints and behavioral characteristics in "Sample Identification" and to re-verify in an isolated environment.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- It cannot be judged malicious merely because the file appeared in a malware quarantine zone: its Authenticode signature is valid, and its version information, debug symbol path and exported interfaces all point to an official WPS Office component.
- It cannot be called a stealer, backdoor, downloader, injector or ransomware: the import surface has no network, registry, service, scheduled-task, process-injection or cryptography-related capabilities.
- It cannot be claimed that the sample itself executed arbitrary scripts or commands: RunScript/_X86ScriptHostEntry are exported interfaces that require an external host to pass valid arguments, and no execution chain was observed in this dynamic detonation.
- IsDebuggerPresent, OutputDebugStringW, CPUID or PEB access cannot be deemed malicious anti-analysis: these characteristics are consistent with MSVC runtime initialization and CPU feature detection, and there is no behavioral evidence.
- The file cannot be directly tied to any specific APT or malicious family: with no parent loader and no external intelligence, all that can be confirmed is that it is a legitimate WPS Office component.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The file is a PE32+ DLL (with an .exe extension) and requires an external host such as rundll32 or WPS to invoke its exports; automatic detonation did not establish a host invocation chain and no runtime code behavior was obtained, so the dynamic conclusion is based only on the absence of observed anomalies.
2. Only the file itself was analyzed this time; the parent or loader that dropped it was not obtained, so it cannot be determined whether it was used for DLL side-loading or impersonation drops. If it appears in the same directory as a suspicious host, it should be reviewed separately as a side-loading scenario.
3. The isolated environment has no real external network by default and network observation is based on a simulated network; no sample outbound connection was observed, but script or network behavior that only triggers with specific host arguments cannot be ruled out.
4. Public malware intelligence (first-seen time, multi-engine detection results) is unreachable in the isolated environment, so the family determination is based only on the file's own signature, version and code evidence.
5. Analysis-environment processes and network noise were present during the sandbox run; services, certificates and traffic introduced by analysis tools were removed through telemetry differencing and are not attributed to the sample.

## Evidence Index

<details>
<summary>Expand 17 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa, md5=78476064c5d9ac0145ebedbeb8628569, imphash=3bcb24a52c7aee5df21c5aa013a893b2 |
| `ev-000004` | scan.entropy | section .text entropy 6.457, .rdata 5.001, .data 2.681, no high-entropy section |
| `ref:014137406e` | PE structure parsing | PE32+ AMD64 DLL, 7 sections, entry RVA 0x5e44, 4 exports, SECURITY directory 20984 bytes, no structural anomalies |
| `ref:9bc311b081` | Import table parsing | Imports only 83 symbols from KERNEL32.dll, imphash=3bcb24a52c7aee5df21c5aa013a893b2 |
| `ref:98d18ac58b` | pe.exports | DLL name kvpvbsext64.dll, exports two RunScript entries, RunDll32Entry, _X86ScriptHostEntry |
| `ev-000015` | decompile.function | Decompiled _X86ScriptHostEntry @0x1800046f0: command-line parsing, WOW64 check, enters the script execution function |
| `ev-000016` | decompile.function | Decompiled ScriptInterpreter::RunScript @0x180002400: invokes the internal script execution function after COM initialization |
| `ev-000017` | decompile.function | Decompiled the narrow-string overload of ScriptInterpreter::RunScript @0x180002480 |
| `ev-000019` | decompile.function | Decompiled the internal script execution function @0x1800042f0, including GUID generation and script argument handling |
| `ev-000020` | decompile.function | Decompiled the script load/execute function @0x180001900 |
| `ref:4cd55af4f8` | Cryptographic constant identification | Cryptographic constant scan hit_count=0 |
| `ref:6c9c40004e` | unpack.detect | No packer detected, packed=false, confidence=0 |
| `ref:fc77365f02` | unpack.antidebug | Statically identified IsDebuggerPresent, OutputDebugStringW, gs:[0x60] PEB access, cpuid |
| `ev-000021` | evidence.record | Signature verification Status=Valid; signer Zhuhai Kingsoft Office; version resource WPS Office 12.1.0.26375 / kvpvbsext64.dll |
| `ev-000022` | evidence.record | Delay imports include only 5 user-mode DLLs, no network/registry APIs; SECURITY directory covers the end of file, no overlay |
| `ref:fe270699ae` | Dynamic analysis platform | Dynamic sandbox detonation across 11 polls, candidate_count=0, events=[], no dump; no sample-related changes in network or telemetry |
| `telemetry:709fc7b4` | Dynamic telemetry | Dynamic telemetry recorded: monitored component process/file events 108; filtered tool/system noise 24 |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
