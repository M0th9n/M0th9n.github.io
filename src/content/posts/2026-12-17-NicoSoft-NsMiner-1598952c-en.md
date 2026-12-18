---
title: "Malware Sample Analysis: NicoSoft/NsMiner (PE · exe · 1598952c)"
listTitle: "NicoSoft/NsMiner · 1598952c"
published: 2026-12-17
draft: false
description: "Malicious (high confidence): NicoSoft/NsMiner · miner/loader · difficulty medium · static decompilation (dynamic execution did not obtain runtime behavior)"
tags: ["NicoSoft/NsMiner", "miner", "loader", "PE"]
family: "NicoSoft/NsMiner"
behaviors: ["miner", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution did not obtain runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-NicoSoft-NsMiner-1598952c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **NicoSoft/NsMiner** · Confidence **High**
> 
> Aliases: NicoSoft.Sql, NsMiner, XMRig 6.26.0 (modified)
> 
> The sample is a managed DLL loader (assembly NicoSoft.Sql); its embedded resource java.dll is a modified XMRig 6.26.0 native x64 DLL exporting NsMinerStart/NsMinerIsRunning. Decompilation shows it hardcodes the mining pool pool[.]nicosoft[.]xyz:9716, a Monero wallet address and mining thread parameters, creates the mutex nicosoft-rx-v2, binds local port 19716, and periodically terminates other xmrig processes; it is a typical stealthy cryptocurrency mining (miner/loader) malicious program.

## At a glance

| Item | Content |
|:--|:--|
| Family | **NicoSoft/NsMiner** · Aliases NicoSoft.Sql, NsMiner, XMRig 6.26.0 (modified) |
| Confidence | **High** |
| Behavior classes | miner · loader |
| Difficulty | medium |
| First seen | 2026-12-15 14:55:03 |
| Analysis method | Static decompilation (dynamic execution did not obtain runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Reflectively loads embedded miner</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Embedded XMRig miner</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Hardcoded pool and wallet</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Mutex and local listener</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Starts miner worker threads</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370` |
| MD5 | _Not recorded_ |
| Size | 1,475,072 bytes (1.4 MB) |
| Type | PE · `exe` |
| IMPHASH | _Not computed_ |
| TLSH | `T19265AE66B7A401B8D6BBC17CCA975A07D7B2744103219AEF27E04B653F27BE0163E760` |
| Compile time | 2026-12-13 19:03:12 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.53 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior analysis

**7** behaviors in total, each backed by evidence, and all statically available.

### 1. Reflectively loads embedded miner

`T1027` · Confidence **High** · Static

The managed DLL reads the embedded x64 native DLL from its own manifest resource "java.dll", loads it via MemoryModule manual mapping (relocations, import resolution, TLS callbacks), then resolves the export NsMinerStart and calls it; the assembly has no exports and no managed entry point.

> **Evidence**: NicoSoft.Sql.SqlTools.LoadImage/StartMiner reads ManifestResource "java.dll", calls MemoryModule.Load, then GetProcAddress("NsMinerStart") and invokes the delegate
> 
> **Source**: `ref:ac7049b282` · `ref:adcf5bab73` · `ref:3ae9841c0a`

### 2. Embedded XMRig miner

`T1496` · Confidence **High** · Static

The embedded native DLL is a modified build based on XMRig 6.26.0, retaining the RandomX/Monero mining modules and stratum network implementation, and adding the exports NsMinerStart/NsMinerIsRunning as host invocation entry points.

> **Evidence**: exports NsMinerStart @0x71420 / NsMinerIsRunning @0x715c0; strings XMRig 6.26.0, randomx, stratum+tcp://, Monero
> 
> **Source**: `ref:25f1d4e8bf` · `ref:1a51162e3f` · `ref:3ae9841c0a` · `ref:baec1dee90`

### 3. Hardcoded pool and wallet

`T1496` · Confidence **High** · Static

The miner initialization function hardcodes the pool address pool[.]nicosoft[.]xyz:9716 and the Monero wallet address 44sdmBKr…ZfR, and assembles the -o/-u/-p/-k and --cpu-max-threads-hint=50 arguments; the miner password field takes the computer name, falling back to nicosoft on failure.

> **Evidence**: FUN_180070f60 @0x180070f60 writes -o pool[.]nicosoft[.]xyz:9716, -u wallet, -p hostname/nicosoft, -k, --cpu-max-threads-hint=50
> 
> **Source**: `ref:d012610c12` · `ref:704b89e51d`

### 4. Mutex and local listener

`T1496` · Confidence **High** · Static

NsMinerStart first creates the mutex "nicosoft-rx-v2" to prevent duplicate runs (returning immediately if it already exists), then creates an AF_INET TCP socket at 127.0.0[.]1:19716 and calls bind/listen, then creates two worker threads.

> **Evidence**: NsMinerStart @0x180071420: CreateMutexA("nicosoft-rx-v2"); socket/bind/listen 127.0.0[.]1:19716; CreateThread x2
> 
> **Source**: `ref:3ae9841c0a`

### 5. Starts miner worker threads

`T1496` · Confidence **High** · Static

The thread FUN_180071400 created by NsMinerStart enters the engine initialization function FUN_180070f60, constructs the XMRig Process/App and executes app.exec to start RandomX mining; the other thread cleans up competing processes.

> **Evidence**: CreateThread(FUN_180071400) -> FUN_180070f60 -> "run_engine enter" / App.exec; CreateThread(FUN_180070ce0)
> 
> **Source**: `ref:3ae9841c0a` · `ref:3c07eb09a2` · `ref:d012610c12`

### 6. Terminates other miner processes

`T1489` · Confidence **High** · Static

Thread FUN_180070ce0 enumerates system processes via a process snapshot every 10 seconds, matches xmrig.exe, xmrig-6.exe and xmrig-*.exe (length greater than 4), excludes its own PID, and calls OpenProcess+TerminateProcess to force termination, monopolizing mining resources.

> **Evidence**: FUN_180070ce0 @0x180070ce0: Process32FirstW/NextW, compares "xmrig.exe"/"xmrig-", OpenProcess(1)+TerminateProcess, Sleep(10000)
> 
> **Source**: `ref:3b21cb69b3`

### 7. Static anti-debug checks present

`T1622` · Confidence **Medium** · Static

The sample contains static anti-debug/environment check characteristics such as NtQueryInformationProcess, CPUID, IsDebuggerPresent and RDTSC; this dynamic load did not enable anti-debug bypass, hook_audit_count=0, and no runtime bypass behavior was observed.

> **Evidence**: dynamic precheck anti_debug.level=high_confidence_evasion; signals=[CPUID, IsDebuggerPresent, NtQueryInformationProcess, RDTSC]; bypass_applied=false
> 
> **Source**: `ref:22f34eddb8` · `ref:f6b99a89d5`


## IOCs (defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been validated in the controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; under the isolated network of the analysis environment no successful connection or session was observed, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `pool[.]nicosoft[.]xyz:9716` | 9716 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for triage reference only.

**Mutex**

- `nicosoft-rx-v2` (high confidence)

**Drop paths**

- `nicosoft_crash.txt` (high confidence)
- `nicosoft_trace.txt` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `pool[.]nicosoft[.]xyz:9716` | Yes | Static |
| `c2_port` | `9716` | Yes | Static |
| `wallet` | `44sdmBKrPYo6t1Ep2EbkpVKmrgE8mvcbfd3UoXjpCdbRTVAy5RQUwM4WsxYL3NbuPM9BqZ4C7TTsqKzDf9Dw5QCk9Tx2ZfR` | Yes | Static |
| `mining_algorithm` | `RandomX / Monero (XMRig 6.26.0)` | Yes | Static |
| `worker_id` | `Computer name (falls back to nicosoft on failure)` | Yes | Static |
| `cpu_max_threads_hint` | `50` | No | Static |
| `mutex` | `nicosoft-rx-v2` | Yes | Static |
| `local_listen` | `127.0.0[.]1:19716` | No | Static |
| `miner_version` | `XMRig 6.26.0 (build 2026-12-14)` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `pool[.]nicosoft[.]xyz:9716` (port 9716); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `nicosoft_crash.txt` and `nicosoft_trace.txt` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Detection clue**: use the mutex `nicosoft-rx-v2` as a process/memory scanning signature.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not claim that the sample successfully implemented anti-debug bypass at runtime merely because of static hits on anti-debug signals such as NtQueryInformationProcess; this analysis did not enable anti-debug bypass, and the dynamic audit count is 0.
- Do not claim that this dynamic sandbox observed mining or pool communication: the sandbox only successfully loaded the managed assembly without invoking the managed entry point, and no sample process, memory or network behavior was observed.
- Do not classify the sample as ransomware or an infostealer; its core functionality is cryptocurrency mining and cleanup of competing miner processes.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution did not obtain runtime behavior) |
| Unpacking | Yes (stage2 `d8e27b2dc789248d0b499fb8522fd048fde24338447cf247737dcbe57687a34d`) |

**Reason not reproduced**: export entry unavailable.

**Limitations and pending verification**

1. The dynamic sandbox successfully loaded the assembly with a PowerShell host (load_ok=true, call_ok=true, dotnet_entry_invoked=false), but did not invoke the managed entry point, and no miner threads, pool connections or file behavior were observed, so reproduced=false.
2. The dynamic sandbox artifact collection phase timed out and no complete memory dump was returned; therefore no runtime memory forensics evidence can be provided.
3. The pool pool[.]nicosoft[.]xyz:9716 comes only from static hardcoded configuration; no complete request/response session was obtained in any network monitoring, so the c2 is marked static with pending_dynamic_verify=true.
4. Anti-debug/environment check signals come from the static precheck and their runtime effect was not verified in this dynamic window.

## Evidence index

<details>
<summary>Expand 16 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:07e3914c92` | Sample triage | Sample sha256=1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370, md5=d9476687db555c6453690cf1ffe07fdf, size 1475072; only .text/.rsrc two sections, no imports/exports |
| `ref:4669ed72fc` | String extraction | String extraction: 4840 ASCII entries / 259 UTF-16LE entries |
| `ref:ac7049b282` | dnfile parsing | Managed metadata: assembly NicoSoft.Sql, manifest resource java.dll, CLI ResourcesRva=0x2B80; embedded PE located at offset 0xD84 |
| `ref:25f1d4e8bf` | PE parsing | Extracted java.dll resource (sha256 d8e27b2d…7a34d), x64 DLL, exports NsMinerStart/NsMinerIsRunning, imports WS2_32/ADVAPI32/KERNEL32 etc. |
| `ref:adcf5bab73` | IL disassembly | SqlTools.StartMiner reads resource "java.dll" via LoadImage, maps with MemoryModule.Load, GetProcAddress("NsMinerStart") and calls it |
| `ref:1a51162e3f` | String extraction | Embedded miner strings: XMRig 6.26.0, stratum+tcp://, randomx, Monero, pool[.]nicosoft[.]xyz:9716 etc. |
| `ref:3ae9841c0a` | decompile.function | Decompiled NsMinerStart @0x180071420: creates mutex nicosoft-rx-v2, binds 127.0.0[.]1:19716, creates two worker threads |
| `ref:baec1dee90` | decompile.function | Decompiled NsMinerIsRunning @0x1800715c0: returns running status flag |
| `ref:3c07eb09a2` | decompile.function | Decompiled FUN_180071400: calls FUN_180070f60 to start the mining engine |
| `ref:3b21cb69b3` | decompile.function | Decompiled FUN_180070ce0: enumerates and terminates xmrig.exe / xmrig-*.exe processes every 10 seconds |
| `ref:d012610c12` | decompile.function | Decompiled FUN_180070f60: hardcodes pool pool[.]nicosoft[.]xyz:9716, wallet address, -o/-u/-p/-k/--cpu-max-threads-hint=50 and executes App.exec |
| `ref:704b89e51d` | bash | Embedded miner strings and wallet address located: pool[.]nicosoft[.]xyz:9716, 44sdmBKr…ZfR, nicosoft-rx-v2, nicosoft_crash.txt / nicosoft_trace.txt |
| `ref:22f34eddb8` | bash | Dynamic plan and static precheck: kind=pe_dotnet_dll, anti_debug.level=high_confidence_evasion, signals include NtQueryInformationProcess/CPUID/IsDebuggerPresent/RDTSC |
| `ref:f6b99a89d5` | Dynamic sandbox artifact reading | Load record and monitoring timeline: load_ok=true, call_ok=true, dotnet_entry_invoked=false, hook_audit_count=0; no sample pool connection records |
| `dynamic_plan:1598952c` | PE structure parsing | Byte-only precheck type pe_dotnet_dll, recommended tier windows_sandbox, anti-debug grading high_confidence_evasion |
| `dll_loader:1598952c` | Memory dump | Object loader record: load_ok=True, call_attempted=True, call_ok=True, mode=dotnet |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
