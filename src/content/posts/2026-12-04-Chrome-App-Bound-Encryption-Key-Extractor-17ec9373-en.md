---
title: "Malware Sample Analysis: Chrome App-Bound Encryption Key Extractor (PE · exe · 17ec9373)"
listTitle: "Chrome App-Bound Encryption Key Extractor · 17ec9373"
published: 2026-12-04
draft: false
description: "Malicious (medium confidence): Chrome App-Bound Encryption Key Extractor · stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Chrome App-Bound Encryption Key Extractor", "stealer", "PE"]
family: "Chrome App-Bound Encryption Key Extractor"
behaviors: ["stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-Chrome-App-Bound-Encryption-Key-Extractor-17ec9373"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Chrome App-Bound Encryption Key Extractor** (doubtful) · Confidence **Medium**
> 
> Aliases: ce_debugger, Chrome ABE v20 Key Extractor, HackTool:Win64/ChromeABE
> 
> The sample is a standalone 64-bit console tool whose only function is to bypass Chrome/Edge App-Bound Encryption (v20): it launches the browser as a debugger, intercepts decryption function arguments through hardware breakpoints, retrieves a 32-byte candidate key from the target process's memory, and validates it against the v20 blob with AES-256-GCM, outputting the master key on success. This master key can directly decrypt App-Bound-protected browser cookies, saved passwords, and payment data; it is a key prerequisite component of credential theft, and its implementation and purpose clearly point to malicious data theft rather than an ordinary system administration tool.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Chrome App-Bound Encryption Key Extractor** · aliases ce_debugger, Chrome ABE v20 Key Extractor, HackTool:Win64/ChromeABE · _doubtful_ |
| Confidence | **Medium** |
| Behavior class | stealer |
| Difficulty | medium |
| First seen | 2026-12-02 06:37:11 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Parse v20 encrypted blob</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Launch browser as debugger</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Terminate same-name browser processes</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Scan modules to locate decryption anchor</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Launched via PowerShell</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7` |
| MD5 | _not recorded_ |
| Size | 109,609 bytes (107.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `5bd534dc4160fe96b74c34063b5825e8` |
| TLSH | `T122B3C3D076D51CD9EA15527C45EA82326A3DF9E0CA139B1B9120F7320F23ED13DDA62A` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 6.18 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **7** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Parse v20 encrypted blob

`T1140` · Confidence **High** · Static

Splits command-line argument 3 by commas into up to 8 hexadecimal blobs; after decoding, each must be longer than 30 bytes and start with 'v20', otherwise it outputs 'bad blob(s)'.

> **Evidence**: main @ 0x14000A0F0: after strtok_s(...,","), verifies *(short*)==0x3276 and the third byte=='0'; length threshold 0x1e
> 
> **Source**: `ref:676070ca29`

### 2. Launch browser as debugger

`T1106` · Confidence **High** · Static

Uses CreateProcessA to launch the target browser with DEBUG_ONLY_THIS_PROCESS (0x2); the command line appends '--v=1 --enable-logging=stderr --no-first-run --no-default-browser-check about:blank', and it then loops on WaitForDebugEvent to process debug events.

> **Evidence**: main @ 0x14000A0F0: CreateProcessA(_Argv[1], cmdline, ..., dwCreationFlags=2, ...) + WaitForDebugEvent; the launch argument string is at 0x14000C170
> 
> **Source**: `ref:676070ca29` · `ref:4434f03662`

### 3. Terminate same-name browser processes

`T1057` · Confidence **High** · Static

Before starting the debugger, enumerates processes with CreateToolhelp32Snapshot/Process32First/Next, matches case-insensitively on the image name with the path stripped, calls OpenProcess(0x100001)+TerminateProcess on same-name instances other than the current PID and waits for them to exit, repeating up to 12 times.

> **Evidence**: main @ 0x14000A0F0: _stricmp(image name, basename); OpenProcess(0x100001); TerminateProcess; Sleep(600)
> 
> **Source**: `ref:676070ca29`

### 4. Scan modules to locate the decryption anchor

`T1005` · Confidence **High** · Static

Walks the modules loaded in the target process (Module32First/Next), sorts them by module size and reads .rdata/.data, searches for the string 'OSCrypt.AppBoundProvider.Decrypt.ResultCode', then locates in .text the RIP-relative reference pointing to that string, using it as the hardware breakpoint address.

> **Evidence**: find_anchor @ 0x140001E90 byte-compares 0x2e7470797243534f/'AppBound'/'Provider'/'.Decrypt'/'crypt.Re'/'sultCode'; scanner @ 0x1400022A0 matches the 48/4C 8B 05 RIP-relative xref pattern
> 
> **Source**: `ref:2742103e6e` · `ref:1e86e46639` · `ref:a93a5a3102`

### 5. Intercept the key via hardware breakpoints

`T1106` · Confidence **High** · Static

Enumerates threads in the target process; after SuspendThread it writes DR0-DR3 and DR7 (LEN=3, 4 breakpoints) via GetThreadContext/SetThreadContext; on single-step exceptions it reads the general-purpose registers, and uses ReadProcessMemory to read 0x20 bytes from the target process as a candidate AES-256 key, supporting one level of indirect pointer dereference.

> **Evidence**: apply_slots @ 0x1400014C0 sets CONTEXT.Dr0-Dr3/Dr7; arm_all @ 0x140001630 arranges them in bulk with OpenThread(0x5a)+SuspendThread/ResumeThread; probe_ptr @ 0x140001AE0 calls ReadProcessMemory(...,0x20,...)
> 
> **Source**: `ref:fa8733fb20` · `ref:d6d700f3f3` · `ref:f2f36484d0`

### 6. Validate the master key with AES-GCM

`T1555.003` · Confidence **High** · Static

For each 32-byte candidate key, calls BCryptOpenAlgorithmProvider("AES"), BCryptSetProperty(ChainingModeGCM), BCryptGenerateSymmetricKey, and BCryptDecrypt to decrypt the v20 blob; on successful decryption it writes the key into the global g_keyhex and outputs 'VALIDATED against v20 blob' and 'KEY:<hex>'; on failure it accumulates until 'hit budget exhausted, no valid key'.

> **Evidence**: add_cand @ 0x1400016F0: L"AES", L"ChainingModeGCM", BCryptDecrypt(...,puVar12+0xf,...); strings 'VALIDATED against v20 blob', 'KEY:%s', 'hit budget exhausted, no valid key'
> 
> **Source**: `ref:12b526dd37` · `ref:450af804ea` · `ref:a93a5a3102`

### 7. Extract the browser master key

`T1539` · Confidence **High** · Static

The tool's sole output is the 32-byte master key for Chrome/Edge App-Bound Encryption (v20); with that key, protected cookies, login credentials, and payment information can be decrypted offline, a key capability for stealing browser sessions and credentials.

> **Evidence**: usage string 'ce_debugger.exe <browser.exe> <name> <v20blobhex>'; anchor 'OSCrypt.AppBoundProvider.Decrypt.ResultCode'; output 'KEY:%s'
> 
> **Source**: `ref:4434f03662` · `ref:a93a5a3102` · `ref:12b526dd37`

### 8. Launched via PowerShell

`T1059.001` · Confidence **High** · Dynamic

In the dynamic environment the sample was launched by a PowerShell parent process, PID 1056; the command line contained only the sample's own path, the image hash and command line were recorded, and no child processes were created during the run.

> **Evidence**: dynamic event: ETW parent_image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe, command_line only the sample path, pid=1056
> 
> **Source**: `ref:dbb1ebcd77`

### 9. Argument-less run prints usage

`T1059` · Confidence **High** · Dynamic

When delivered without arguments, the sample only prints 'usage: ce_debugger.exe <browser.exe> <name> <v20blobhex>' to stderr and exits by itself within about 1 second; it does not enter the process enumeration, browser debugging, or key extraction branches, and produces no files on disk or registry/service modifications.

> **Evidence**: dynamic event: watch timeline shows pid=1056 appearing at 03:16:28 with gone=true, dump file count 0; early process memory dump size 7,398,456 bytes; no child processes
> 
> **Source**: `ref:dbb1ebcd77`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end of the report).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `none (no Winsock/WinINet/WinHTTP in the import table; the sample process had no network traffic within the dynamic window)` | No | Static |
| `target_browser` | `command-line argument 1 specifies the browser executable path (e.g. chrome.exe / msedge.exe)` | Yes | Static |
| `blob_format` | `v20 prefix + 12-byte nonce + ciphertext + 16-byte GCM tag, single block up to 512 bytes, up to 8 blocks` | Yes | Static |
| `encryption_algo` | `AES-256-GCM (BCryptOpenAlgorithmProvider("AES") + ChainingModeGCM)` | Yes | Static |
| `anchor_symbol` | `OSCrypt.AppBoundProvider.Decrypt.ResultCode` | Yes | Static |
| `launch_flags` | `--v=1 --enable-logging=stderr --no-first-run --no-default-browser-check about:blank` | No | Static |
| `key_output` | `KEY:<64 hex digits> on stderr; the global variable g_keyhex stores the master key` | Yes | Static |

## Detection and Mitigation Recommendations

- No IOCs directly usable for blocking were recovered in this report; hunting is recommended based on the static fingerprints and behavioral characteristics in "Sample Identification", with verification in an isolated environment.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not claim the sample has built-in C2, outbound contact, or data exfiltration capability: the import table has no networking APIs such as Winsock/WinINet/WinHTTP, and the sample process made no DNS/TCP/UDP requests within the dynamic window.
- Do not claim it is a complete infostealer trojan: the sample does not read browser profile directories, does not collect/package/exfiltrate data, and only solves for the master key from the v20 blob passed on the command line.
- Do not claim it has ransomware, destructive, or lateral movement capability: there are no imports or logic related to file encryption, shadow copy deletion, service creation, or remote execution.
- Do not claim credential theft was observed in this dynamic run: when delivered without arguments the sample only prints usage and exits, so the browser debugging and key extraction paths were not triggered.
- Do not assert that it performs code injection merely because GetThreadContext/SetThreadContext appear: it only uses debug registers to set hardware breakpoints and read registers/memory, without writing to the target's code section.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic deliverer passed no command-line arguments to the sample, so the browser debugging, hardware breakpoint, and key extraction paths were not triggered in the real environment; the related behaviors come from static decompilation.
2. The sample has no network capability, and no network sessions of the sample process were observed within the dynamic window, so c2 is empty; this does not mean the upper-layer stealer employing this tool lacks outbound capability.
3. The family name is a functional canonical name; no public vendor family name directly corresponds to the sample, so family is marked uncertain.
4. Within the dynamic run window, no files written to disk, registry modifications, service creation, or scheduled tasks were observed; the telemetry diff is empty.
5. The actual decryption effectiveness of the App-Bound master key was not verified: it requires a real browser v20 blob and a matching browser version, and no such input was provided in this analysis.

## Evidence Index

<details>
<summary>Expand 15 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:b2c4df76de` | Sample triage | Hash/imphash/section entropy/anomaly and packing score (packing.score=0, 16 sections) |
| `ref:340d70cafc` | PE structure parsing | PE64 structure: AMD64, CUI, entry RVA 0x1440, TLS directory, 16 sections, 3 imported DLLs |
| `ref:450af804ea` | Import table parsing | Import table: bcrypt (AES), KERNEL32 (debugging/thread/process/memory), msvcrt; no network APIs |
| `ref:4434f03662` | String extraction | Strings: ce_debugger usage, SCrypt anchor, --v=1 launch arguments, VALIDATED/KEY output |
| `ref:a93a5a3102` | decompile.symbols | 191 function symbols and strings: main/scanner/find_anchor/apply_slots/arm_all/probe_ptr/add_cand |
| `ev-000020` | decompile.function | main pseudocode: argument parsing, same-name process cleanup, debugger launch, debug event loop, register capture |
| `ev-000021` | decompile.function | scanner pseudocode: wait for module load, scan .rdata/.text to locate the anchor xref and set breakpoints |
| `ev-000022` | decompile.function | apply_slots pseudocode: write DR0-DR3/DR7 hardware breakpoints via CONTEXT |
| `ev-000023` | decompile.function | add_cand pseudocode: validate candidate 32-byte keys by BCrypt AES-GCM decryption and save the KEY |
| `ev-000024` | decompile.function | find_anchor pseudocode: search module .rdata/.data for OSCrypt.AppBoundProvider.Decrypt.ResultCode |
| `ev-000025` | decompile.function | probe_ptr pseudocode: ReadProcessMemory reads the 0x20-byte candidate key, supporting one pointer dereference |
| `ev-000026` | decompile.function | arm_all pseudocode: enumerate threads, SuspendThread/apply_slots/ResumeThread |
| `ref:dbb1ebcd77` | Dynamic analysis platform | Dynamic detonation: pid 1056 started and exited quickly, no child processes; no sample network traffic; no file/registry/service changes |
| `telemetry:17ec9373` | Dynamic telemetry | Dynamic telemetry recorded: 106 monitoring-component process/file events; 1 ETW short-lived process event; 22 filtered tool/system noise items |
| `etw:17ec9373:1056` | Process event monitoring | Short-lived process event: 17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7.exe (pid 1056; MD5=663749514C76CE0F1C3D3A2094B006C4,SHA256=17EC9373743A5E0985637C4C9F035A3AD596E74480A476C300B75C8860D6B1C7,IMPHASH=5BD534DC4160FE96B74C34063B5825E8) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
