---
title: "Malware Sample Analysis: B2E Batch Shutdown Dropper (PE · exe · 2b9b1024)"
listTitle: "B2E Batch Shutdown Dropper · 2b9b1024"
published: 2026-12-04
draft: false
description: "Malicious (confidence medium): B2E Batch Shutdown Dropper · dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["B2E Batch Shutdown Dropper", "dropper", "PE"]
family: "B2E Batch Shutdown Dropper"
behaviors: ["dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-04-B2E-Batch-Shutdown-Dropper-2b9b1024"
---

> [!WARNING]
> **Verdict: Malicious** · Family **B2E Batch Shutdown Dropper** (doubtful) · Confidence **medium**
> 
> Aliases: Bat To Exe Converter wrapper, Activate & Auto ShutDown PC
> 
> The sample is a PE32 GUI program with batch dropper logic wrapped inside: it extracts an RC4-encrypted batch file from its own RCDATA resource, writes it into a randomly named three-level directory under %TEMP%, and executes it with cmd.exe /c. In real dynamic analysis, the sample process was observed spawning cmd.exe, which then executed the dropped .bat and spawned reg.exe to run reg add, and the full batch plaintext was recovered from a memory dump: it first tries to set the svsvc service start type to 0, then runs shutdown /s /t 0 /f to force an immediate shutdown. This behavior modifies system service configuration and forces a shutdown without user consent, with clear destructive and availability impact, so it is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **B2E Batch Shutdown Dropper** · aliases Bat To Exe Converter wrapper, Activate & Auto ShutDown PC · _doubtful_ |
| Confidence | **medium** |
| Behavior class | dropper |
| Difficulty | medium |
| First seen | 2026-12-04 15:19:54 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Enumerate embedded resources</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">RC4 decrypt and decompress resource</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drop and execute batch file</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Tamper service start type</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Force immediate shutdown</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1529</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf` |
| MD5 | _not recorded_ |
| Size | 120,320 bytes (117.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `5877688b4859ffd051f6be3b8e0cd533` |
| TLSH | _not collected_ |
| Compile time | 2019-07-30 08:52:50 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.11 (`.rdata`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

There are **6** behaviors in total, each backed by evidence; **3** are available statically and **3** were obtained through dynamic analysis.

### 1. Enumerate embedded resources

`T1140` · Confidence **high** · Static

Walks its own RCDATA (type 10) resources via EnumResourceTypesW/EnumResourceNamesW/FindResourceW, builds a resource name list and reads them one by one.

> **Evidence**: FUN_00401b8f @0x401b8f calls EnumResourceTypesW; FUN_00402e9d @0x402e9d calls FindResourceW(hModule, name, 0xa).
> 
> **Source**: `ref:f3464020b5` · `ref:f4d8981fc2` · `ref:90465c1648`

### 2. RC4 decrypt and decompress resource

`T1027` · Confidence **high** · Static

Implements standard RC4: a 256-byte S-box initialization with KSA swaps, then byte-by-byte XOR decryption of the resource with the keystream generated by PRGA; some entries are further passed through zlib inflate after decryption.

> **Evidence**: FUN_004011de @0x4011de (S-box init/KSA/PRGA); FUN_0040271b @0x40271b calls FUN_004011de and then calls FUN_0040e7c0 to decompress.
> 
> **Source**: `ref:c7a06eace2` · `ref:851238c40e`

### 3. Drop and execute batch file

`T1059.003` · Confidence **high** · Dynamic

Writes the decrypted batch file into a randomly named three-level directory under %TEMP% and executes it via cmd.exe /c; dynamically, the cmd.exe command line was observed pointing to ...\E7E9.tmp\E7FA.tmp\E7FB.bat.

> **Evidence**: Dynamic monitored component process event: cmd.exe pid 6380, command line "C:\Windows\sysnative\cmd.exe" /c "C:\Users\analyst\AppData\Local\Temp\E7E9.tmp\E7FA.tmp\E7FB.bat C:\dyn\samples\2b9b...exe"; static path construction at FUN_00403df3 @0x403df3.
> 
> **Source**: `ref:2bacb09bd4` · `ref:2e03bda44c` · `ref:851238c40e`

### 4. Tamper with service start type

`T1112` · Confidence **high** · Dynamic

The batch file runs reg add to set the Start value of HKLM\SYSTEM\CurrentControlSet\Services\svsvc to 0 (disabled); dynamically, reg.exe was launched with this command line, but in the before/after service snapshots svsvc's Start is still 3, so the modification did not take effect.

> **Evidence**: reg.exe pid 7380 command line: reg add "HKLM\SYSTEM\CurrentControlSet\Services\svsvc" /v Start /t REG_DWORD /d 0; service snapshots prep/collect are both start=3.
> 
> **Source**: `ref:2bacb09bd4` · `ref:5e505d8479` · `ref:2e03bda44c`

### 5. Force immediate shutdown

`T1529` · Confidence **high** · Dynamic

After reg add, the batch file executes shutdown /s /t 0 /f, attempting a forced immediate shutdown; this plaintext was recovered from a memory dump of the sample process, no shutdown.exe process was observed within the analysis window, and the VM did not actually shut down.

> **Evidence**: The plaintext at sample.t0.dmp offsets 0x17a35d/0x17a3b9 and the UTF-16 plaintext at 0x278d25 all contain shutdown /s /t 0 /f.
> 
> **Source**: `ref:5e505d8479`

### 6. Masquerade as activation tool

`T1036.005` · Confidence **medium** · Static

FileVersion/ProductName/FileDescription/OriginalFileName in the version information are all disguised as Activate & Auto ShutDown PC, and the manifest file uses the CompanyName.ProductName.YourApp template, concealing the real purpose.

> **Evidence**: Product name fields in the VS_VERSION_INFO resource and the MANIFEST resource; resources 16/24.
> 
> **Source**: `ref:7b35574cc2`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC was recovered** (reason in "Analysis Method and Limitations" at the end).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Dropped paths**

- `%TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat` (high confidence)
- `%TEMP%\<RAND>.tmp\<RAND>.tmp\<RAND>.bat` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\svsvc\Start = 0 (only a write attempt was observed; service snapshot still 3, no effect)` (high confidence)

**Services**

- `svsvc (attempted to set Start to 0/disabled)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `embedded_batch` | `reg add "HKLM\SYSTEM\CurrentControlSet\Services\svsvc" /v Start /t REG_DWORD /d 0 ; shutdown /s /t 0 /f` | Yes | Dynamic |
| `service_target` | `HKLM\SYSTEM\CurrentControlSet\Services\svsvc` | Yes | Dynamic |
| `extraction_dir` | `%TEMP%\E7E9.tmp\E7FA.tmp` | Yes | Dynamic |
| `encryption_algo` | `RC4 (256-byte S-box KSA + PRGA), optional zlib inflate` | Yes | Static |
| `resource_type` | `RCDATA (RT_RCDATA = 10)` | Yes | Static |
| `command_shell` | `cmd.exe /c "<extracted .bat> <sample path>"` | Yes | Dynamic |

## Detection and Mitigation Recommendations

- **Host side**: Investigate the creation/writing of `%TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat` and `%TEMP%\<RAND>.tmp\<RAND>.tmp\<RAND>.bat` and their parent process chains, to determine whether they are the sample's drop or persistence locations.
- **Persistence check**: Check the registry `HKLM\SYSTEM\CurrentControlSet\Services\svsvc\Start = 0 (only a write attempt was observed; service snapshot still 3, no effect)`; the service `svsvc (attempted to set Start to 0/disabled)`; and compare them against the host service/scheduled task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Cannot be classified as ransomware or wiper: no file encryption, file wiping, shadow copy deletion, or ransom note was observed within the analysis window.
- Cannot be classified as downloader/backdoor: no outbound connection or download request initiated by the sample was observed in network monitoring, and no C2 was found.
- Cannot be classified as stealer: the sample was not observed reading browser credentials or accessing LSASS; the comsvcs/LSASS-related dumps that appeared during analysis came from analysis tooling, not the sample.
- Cannot claim the service disable succeeded: the service snapshots show svsvc's Start was 3 both before and after analysis, and reg add most likely did not take effect due to permissions or policy.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The svsvc service snapshot was start=3 both before and after analysis, indicating that the registry modification in the batch file did not take effect; it cannot be confirmed whether it would disable the service under administrator privileges.
2. The shutdown /s /t 0 /f in the batch file was recovered only from the memory dump; no shutdown.exe launch was observed within the analysis window and the VM did not shut down, so the actual effect of the forced shutdown was not obtained.
3. The RC4 key is a runtime string and was not extracted from the static side; the batch plaintext relies on the memory dump, and static analysis cannot directly decrypt all resources.
4. Network monitoring recorded only baseline system and browser traffic and found no sample outbound connection, so the C2 fields are empty.
5. No on-disk file sample of the dropped .bat was obtained; its path and text could only be cross-confirmed from the process command line and memory contents.

## Evidence Index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:26b61f1e7e` | Sample triage | sha256=2b9b1024...a578cf, imphash=5877688b4859ffd051f6be3b8e0cd533, 5 sections, no packing signs |
| `ref:b0597b0068` | PE structure parsing | PE32 I386 GUI, 120320 bytes, entry rva 0x1000, image base 0x400000 |
| `ref:f3464020b5` | Import table parsing | Imports EnumResourceTypesW/EnumResourceNamesW/FindResourceW/LoadResource/SizeofResource, WriteFile, CreateFileW, ShellExecuteExW, etc. |
| `ref:f4d8981fc2` | decompile.function 0x401b8f | Enumerates its own resource types and walks the resource list |
| `ref:90465c1648` | decompile.function 0x402e9d | FindResourceW(...,0xa) reads RCDATA and hands it to the decompression/decryption flow |
| `ref:c7a06eace2` | disasm.function 0x4011de | RC4 key scheduling and PRGA XOR decryption loop |
| `ref:851238c40e` | decompile.function 0x403df3 | Builds the cmd/.bat path and enters the resource extraction and execution flow |
| `ref:8e5ee457f6` | local-static-decode | From .data 0x417088, a -(int8) transform decodes B2E runtime strings such as b2eargs/b2eincfilepath/b2eincfilecount/b2eincfile/Select the extraction path/cmd//c/.bat/extd |
| `ref:5e505d8479` | local-memory-forensics | Recovers the batch plaintext at sample.t0.dmp offsets 0x17a35d/0x17a3b9; the UTF-16 plaintext at 0x278d25 matches |
| `ref:2bacb09bd4` | local-telemetry-parse | Monitored component process events: cmd.exe pid 6380 executes %TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat; reg.exe pid 7380 runs reg add svsvc Start=0; service snapshot svsvc start=3 |
| `ref:2e03bda44c` | local-telemetry-parse | Process timeline: sample pid 2432 started at 17:21:26, cmd.exe started at 17:21:33.334, reg.exe started at 17:21:33.622; no shutdown.exe |
| `ref:55e5102afd` | Dynamic analysis platform | Real dynamic detonation completed and rolled back: target process 2432 was dumped; timeline and artifacts archived |
| `telemetry:2b9b1024` | Dynamic telemetry | Dynamic telemetry recorded: monitored component process/file events 121; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:2b9b1024:2432` | Process event monitoring | Short-lived process event: 2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf.exe (pid 2432; MD5=73514E20AE781CC2E6E1152A8A254F2A,SHA256=2B9B10240175F70692072C2771731861E94985D1031C67043FA3EF3A91A578CF,IMPHASH=5877688B4859FFD051F6BE3B8E0CD533) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
