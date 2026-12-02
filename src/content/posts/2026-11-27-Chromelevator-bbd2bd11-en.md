---
title: "Malware Sample Analysis: Chromelevator (PE · exe · bbd2bd11)"
published: 2026-11-27
draft: false
description: "Malicious (high confidence): Chromelevator · stealer/injector · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Chromelevator","stealer","injector","PE"]
family: "Chromelevator"
behaviors: ["stealer","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-Chromelevator-bbd2bd11"
---

> [!WARNING]
> **Verdict: malicious** · Family **Chromelevator** · Confidence **high**
> 
> Aliases: ChromElevator, chromelevator
> 
> Static decompilation confirms a complete theft chain: enumerate browser install paths, terminate the browser, create the target process suspended, inject the payload via direct system calls, and retrieve cookies\passwords\cards\IBANs\tokens plus App-Bound encryption keys over a named pipe. The tool extracts credentials from the local browser profile without authorization and actually executed in an isolated sandbox, leaving process and memory records, so it is judged a malicious credential stealer.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **Chromelevator** · Aliases ChromElevator, chromelevator |
| Confidence | **High** |
| Behavior class | stealer · injector |
| Difficulty | medium |
| First seen | 2026-11-27 10:09:15 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded payload</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.013</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Create target process suspended</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Inject via direct syscall</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Retrieve data over named pipe</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1559</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Run in console then exit</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51` |
| MD5 | _Not recorded_ |
| Size | 1,452,544 bytes (1.4 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **8** are statically available and **2** were obtained through dynamic analysis.

### 1. Decrypt the embedded payload

`T1027.013` · Confidence **high** · Static

After startup it prints Deriving runtime decryption keys..., derives keys in memory and decrypts the embedded payload, then prints Payload decrypted (… KB) on success.

> **Evidence**: 0x12af71 references 0x140010418 Deriving runtime decryption keys...; 0x12b031 references 0x140010448 Payload decrypted; file offset 0x10000 onward, about 1 MB region, entropy 7.99
> 
> **Source**: `ref:e946ecda14` · `ref:adb967c4aa` · `ref:57b9321252`

### 2. Create the target process suspended

`T1055.012` · Confidence **high** · Static

It uses CreateProcessW with CREATE_SUSPENDED (flag 4) to launch the target browser, then creates a named pipe and waits for the injected payload to connect.

> **Evidence**: CreateProcessW(...,4,...) and CreateNamedPipeW\ConnectNamedPipeW in FUN_14011bcf4 @0x14011bcf4; strings Creating suspended process:@0xe000, Awaiting payload connection...@0xe060
> 
> **Source**: `ref:553cc645d2` · `ref:adb967c4aa`

### 3. Direct system call injection

`T1055.012` · Confidence **high** · Static

Through direct system calls it allocates memory in the target process, writes the payload and arguments, changes protection to PAGE_EXECUTE_READ and creates a remote thread, achieving reflective process hollowing.

> **Evidence**: strings Allocating memory in target process via syscall...@0xf8d8, Memory protection set to PAGE_EXECUTE_READ@0xf9c0, Thread created@0xfa38; banner Direct Syscall-Based Reflective Hollowing@0xdf38
> 
> **Source**: `ref:adb967c4aa` · `ref:57b9321252`

### 4. Retrieve data over a named pipe

`T1559` · Confidence **high** · Static

It creates a local named pipe, reads payload-returned data by length prefix, and parses the PROFILE\KEY\COOKIES\PASSWORDS\CARDS\IBANS\TOKENS\DATA sections.

> **Evidence**: FUN_14012a188 @0x14012a188 reads the pipe and matches labels such as PROFILE:\COOKIES:\PASSWORDS:\TOKENS:; string __DLL_PIPE_COMPLETION_SIGNAL__@0xf5e0
> 
> **Source**: `ref:57b9321252` · `ref:553cc645d2` · `ref:adb967c4aa`

### 5. Steal browser credentials

`T1555.003` · Confidence **high** · Static

It counts and writes to disk the cookies, passwords, cards, IBANs and tokens extracted from browser profiles; the default output directory is output and can be set with --output-path.

> **Evidence**: FUN_14011b7d8 @0x14011b7d8 concatenates cookies\passwords\cards\IBANs\tokens counts; COOKIES:@0xf638, PASSWORDS:@0xf650; default output path
> 
> **Source**: `ref:96c6d1bb38` · `ref:a6051c094d` · `ref:adb967c4aa`

### 6. Bypass App-Bound encryption

`T1555.003` · Confidence **high** · Static

It requests and parses the Chrome App-Bound Encryption Key and Copilot App-Bound Encryption Key, and takes a degraded path for the NO_ABE case, to decrypt protected data of newer Chrome versions.

> **Evidence**: strings App-Bound Encryption Key@0xf4d0, Copilot App-Bound Encryption Key@0xf4f0; protocol labels NO_ABE:@0xf620 and ASTER_KEY:@0xf628 parsed at 0x12a188
> 
> **Source**: `ref:adb967c4aa` · `ref:57b9321252`

### 7. Enumerate browser install locations

`T1012` · Confidence **high** · Static

It reads the registry App Paths, Uninstall and StartMenuInternet entries to locate the install paths and launch commands of Chrome\Chrome Beta\Edge\Brave\Avast.

> **Evidence**: wide strings at 0xe680-0xf270 covering \\Registry\Machine\SOFTWARE\...App Paths\, ...Uninstall\Google Chrome, ...StartMenuInternet\...\shell\open\command; CLI targets chrome\chrome-beta\edge\brave\avast\all
> 
> **Source**: `ref:adb967c4aa` · `ref:5a16a08ca1`

### 8. Terminate the target browser

`T1562.001` · Confidence **high** · Static

With --kill it enumerates and terminates target browser processes to access their locked profile and database files.

> **Evidence**: strings Terminating browser processes...@0xdf88 and Processes terminated (PID:) messages; FUN_14011bcf4 calls FUN_1401279c4 for process enumeration\termination
> 
> **Source**: `ref:adb967c4aa` · `ref:553cc645d2`

### 9. Runs in console then exits

`T1204.002` · Confidence **high** · Dynamic

In the sandbox it started as a console process with an empty command line and ended without entering the browser theft flow; process creation and a memory dump were recorded, with no child processes.

> **Evidence**: dynamic timeline: pid 2360 (the sample file) created, then gone=true, no child-process events; ETW records its command_line as only the sample's own path
> 
> **Source**: `ref:0d0e5ec9ea` · `ref:2ba2fc83ee`

### 10. Dynamically resolve API sets

`T1129` · Confidence **high** · Dynamic

At runtime it resolves api-ms-win-core-* API set functions via LoadLibraryExW\GetProcAddress and completes CRT initialization; no injection or network APIs were observed in emulation.

> **Evidence**: emulated API sequence: LoadLibraryExW(api-ms-win-core-synch-l1-2-0 \ ...fibers...) followed by GetProcAddress(InitializeCriticalSectionEx\FlsAlloc\FlsGetValue2) and others, 36 calls in total
> 
> **Source**: `ref:2ae73b2a05`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

**Drop paths**

- `output\` (default output directory)
- `\\.\pipe\chrome.sync.<pid>.<tid>.<rand>`
- `\\.\pipe\chromium.ipc.<pid>.<tid>`

**Registry**

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome Beta`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BraveSoftware Brave-Browser`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Avast Secure Browser`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Google Chrome\shell\open\command`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Microsoft Edge\shell\open\command`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Brave\shell\open\command`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `output_path` | `output` | No | Static |
| `target_browsers` | `chrome, chrome-beta, edge, brave, avast, all` | Yes | Static |
| `payload_blob` | `embedded encrypted payload, file offset about 0x10000, about 1 MB, region entropy 7.99` | Yes | Static |
| `pipe_name` | `__DLL_PIPE_COMPLETION_SIGNAL__ \ chrome.sync.%u.%u.%04X \ chromium.ipc.%u.%u \ mojo.%u.%u.%04X[.]chrome` | Yes | Static |
| `encryption_algo` | `keys derived at runtime decrypt the embedded payload (exact algorithm not fully recovered)` | No | Static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; note them when citing this report.

- Do not judge it ransomware or a generic packed trojan based only on high .text entropy and the embedded encrypted block; its function is browser credential theft.
- Do not claim C2\outbound capability: no network APIs appear in the import table or strings, and network monitoring shows no connection records.
- Do not mistake registry reads for persistence: those keys are only used to enumerate browser install paths and launch commands.
- Do not report it as a miner, backdoor or worm; no evidence of such capability was seen.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sandbox delivered the sample with an empty command line; it did not specify a browser target and exited within seconds, so suspended creation, injection and credential writing were not reproduced at runtime; these conclusions come from decompilation, strings and structural evidence.
2. The key derivation and decryption algorithm of the embedded approximately 1 MB encrypted payload was not fully recovered, and the payload binary was not extracted.
3. The sample showed no network communication capability, so no C2 can be given; if a later version adds outbound capability it must be reassessed.
4. No valid telemetry difference for registry\service\certificate\Defender changes was obtained this time, so it cannot be asserted that the sample modifies system configuration.

## Evidence Index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:1fb8978c59` | Sample triage | Hash\imphash\entropy\import surface triage; .text entropy 7.828, packing likelihood 0.35 |
| `ref:c3cdc0fa27` | PE structure parsing | PE64 AMD64 console program, 6 sections, entry RVA 0x134b3c, no exports |
| `ref:6f5d0ae178` | Import table parsing | Only KERNEL32(106)+VERSION(3) imports; includes CreateProcessW\CreateNamedPipeW\ReadFile\VirtualProtect, no network APIs |
| `ref:adb967c4aa` | String extraction | Hits include the Chromelevator banner, CLI usage, browser registry paths, COOKIES\PASSWORDS\TOKENS, App-Bound Encryption Key and other strings |
| `ref:e946ecda14` | Custom script | Entropy measured per 64KB: the region from offset 0x10000, about 1 MB, has entropy 7.997, judged an embedded encrypted payload |
| `ref:5a16a08ca1` | decompile.function | CLI argument parsing: --verbose\--fingerprint\--kill\--output-path, targets chrome\|chrome-beta\|edge\|brave\|avast\|all |
| `ref:553cc645d2` | decompile.function | Main flow of suspended creation via CreateProcessW, named-pipe creation, injection and data return |
| `ref:57b9321252` | decompile.function | Named-pipe reading and PROFILE\KEY\COOKIES\PASSWORDS\TOKENS section parsing |
| `ref:96c6d1bb38` | decompile.function | Counts cookies\passwords\cards\IBANs\tokens and prints a summary |
| `ref:0d0e5ec9ea` | Dynamic analysis platform | Real detonation in the sandbox: process 2360 created, memory dump, gone=true, no child processes |
| `ref:2ba2fc83ee` | Custom script | Reads sandbox artifacts: ETW records an empty command line, network monitoring shows no connections |
| `ref:2ae73b2a05` | dyn.run | Emulated 36 API calls, only CRT initialization and API-set dynamic resolution, never entered injection\network logic |
| `telemetry:bbd2bd11` | Dynamic telemetry | Dynamic telemetry recorded: 104 process/file events from monitoring components; 1 ETW short-lived process event; 21 tool/system noise entries filtered |
| `etw:bbd2bd11:2360` | Process event monitoring | Short-lived process event: bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51.exe (pid 2360; MD5=181EEEE98382A005CBCD747642FAEFF9,SHA256=BBD2BD1144040A7A34DADC4DFFDBDC470D79D6D87E5006BF6E6E64C1977D0F51,IMPHASH=00000000000000000000000000000000) |

</details>

---

_The sample in this report is not public, IOCs are defanged, for security research only._
