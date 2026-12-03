---
title: "Malware Sample Analysis: Winos/ValleyRAT (Silver Fox lineage) candidate (PE · exe · fc5b616b)"
listTitle: "Winos/ValleyRAT（银狐系）候选 · fc5b616b"
published: 2026-12-02
draft: false
description: "Malicious (low confidence): Winos/ValleyRAT (Silver Fox lineage) candidate · rat/backdoor/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Winos/ValleyRAT（银狐系）候选", "rat", "backdoor", "injector", "PE"]
family: "Winos/ValleyRAT（银狐系）候选"
behaviors: ["rat", "backdoor", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-Winos-ValleyRAT-银狐系-候选-fc5b616b"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Winos/ValleyRAT (Silver Fox lineage) candidate** (doubtful) · Confidence **Low**
> 
> Aliases: Winos 4.0, ValleyRAT, Silver Fox, Yinhu
> 
> The sample is a 64-bit Windows remote-control implant: .rdata embeds a string table encrypted with a custom per-character scheme, which decrypts to a fixed-IP C2, a resident path disguised as RuntimeBroker.exe, a global mutex, a UAC silent-elevation moniker, Defender exclusion commands, AMSI bypass and ntdll injection API lists, several scheduled-task names disguised as system maintenance, and a full anti-VM check list. Both the decryption function and the string table were reproduced through local decompilation/emulation, and the process was successfully detonated in the dynamic sandbox with a memory image captured, so it is high-confidence malicious.

## Quick Overview

| Item | Details |
|:--|:--|
| Family | **Winos/ValleyRAT (Silver Fox lineage) candidate** · aliases Winos 4.0, ValleyRAT, Silver Fox, Yinhu · _doubtful_ |
| Confidence | **Low** |
| Behavior class | rat · backdoor · injector |
| Difficulty | hard |
| First seen | 2026-12-01 08:36:10 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt built-in string table</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Connect back to fixed-IP C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as system file</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Global mutex single-instance</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Self-terminates on run</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691` |
| MD5 | _Not recorded_ |
| Size | 533,504 bytes (521.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `7f972135e4ef2afd8f6b7ede6e0f3f09` |
| TLSH | `T1DFB46BA3939213FCC1A6C374C015362CF6B23F955629469A929AF7210F376886F7EF14` |
| Compile time | 2026-07-27 00:04:08 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.73 (`.pdata`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavior Analysis

**12** behaviors in total, each with attached evidence; **10** are statically available and **2** were obtained through dynamic analysis.

### 1. Decrypt built-in string table

`T1027` · Confidence **High** · Static

After startup, FUN_140018fb0 (wide characters)/FUN_140019b50 (narrow characters) repeatedly call FUN_140019050 to restore byte by byte the string table starting at RVA 0x2d2c4 in .rdata, yielding the C2, paths, mutex, protocol, and API lists. The transform is GF(2)-linear in the input bytes, equivalent to first rotating the bits right by (i%7)+1 and then XORing the key (0xd0+13*i).

> **Evidence**: FUN_140018fb0 @RVA 0x18fb0 -> FUN_140019050 @RVA 0x19050; string table RVA 0x2d2c4; recomputation with Python/unicorn matches
> 
> **Source**: `ref:23542baf18` · `ref:5aed07f767` · `ref:672b25f1d4`

### 2. Connect back to fixed-IP C2

`T1095` · Confidence **Medium** · Static

Through dynamically resolved ws2_32.dll imports (getaddrinfo/socket/connect/send/recv/select/ioctlsocket), it establishes a raw TCP long connection to 145.63.134[.]94 on port 406 or 408, and keeps a System[.]duckdns[.]org dynamic-domain channel; after going online it uses text fields such as task;/task_id;/checkserver; to send and receive tasks.

> **Evidence**: decrypted strings RVA 0x2d32a=145.63.134[.]94, 0x2d346=406, 0x2d34a=408, 0x2e05c=System, 0x2e06a=.duckdns[.]org; ws2_32 import list from RVA 0x2e2e8
> 
> **Source**: `ref:672b25f1d4` · `ref:0671690be9`

### 3. Persist disguised as a system file

`T1036.005` · Confidence **Medium** · Static

It deploys a copy of itself as C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe and creates the C:\ProgramData\Microsoft\Windows directory, using a file name identical to a system component to reduce alerts; it may then restart itself from that path.

> **Evidence**: decrypted string RVA 0x2d2c4=C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe; the Defender exclusion command also references these two directories
> 
> **Source**: `ref:672b25f1d4`

### 4. Global mutex prevents multiple instances

`T1480` · Confidence **Medium** · Static

It calls CreateMutexA to create the Global\RuntimeBrokerAds global mutex, ensuring single-instance execution and serving as an infection marker.

> **Evidence**: narrow-string decryption RVA 0x2e088=Global\RuntimeBrokerAds; KERNEL32!CreateMutexA in the import table
> 
> **Source**: `ref:672b25f1d4` · `ref:0671690be9`

### 5. UAC silent elevation

`T1548.002` · Confidence **Medium** · Static

It uses ole32!CoGetObject with "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" (the CMSTPLUA elevation moniker) to attempt to obtain administrator rights without a prompt.

> **Evidence**: UTF-16 strings RVA 0x2e154=Elevation:Administrator!new:, 0x2e18e={3E5FC7F9-...}; ole32!CoGetObject dynamically imported
> 
> **Source**: `ref:672b25f1d4`

### 6. Disable Defender protection

`T1562.001` · Confidence **High** · Static

After landing, it executes a PowerShell command that calls Add-MpPreference to add C:\ProgramData\Windows\Microsoft and C:\ProgramData\Microsoft\Windows to the Defender exclusion paths, and runs gpupdate /force to refresh policy.

> **Evidence**: narrow-string decryption RVA 0x2d859=powershell -Command "Add-MpPreference -ExclusionPath ..." && gpupdate /force
> 
> **Source**: `ref:672b25f1d4`

### 7. AMSI bypass

`T1562.001` · Confidence **Medium** · Static

It loads amsi.dll and resolves the AmsiOpenSession address, patching the AMSI session in memory to evade script-content scanning.

> **Evidence**: decrypted strings RVA 0x2cb24/0x2dd24=amsi.dll, RVA 0x2dd36=AmsiOpenSession
> 
> **Source**: `ref:672b25f1d4`

### 8. Inject into system processes

`T1055` · Confidence **Medium** · Static

It resolves ntdll's NtAllocateVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx/NtQueryInformationProcess to implement remote injection, requests SeDebugPrivilege, SeAssignPrimaryTokenPrivilege, and SeIncreaseQuotaPrivilege, and takes system processes such as winlogon and smartscreen as candidate targets; the code also contains manual PE mapping logic with MZ/e_lfanew/PE\0\0 checks and section-table parsing.

> **Evidence**: ntdll API strings RVA 0x2e1fc-0x2e2c2; winlogon/smartscreen RVA 0x2dc20/0x2dc32; PE header parsing @RVA 0x5faa (cmp dword ptr [rax],0x4550)
> 
> **Source**: `ref:672b25f1d4` · `ref:9c938cad85`

### 9. Scheduled task persistence

`T1053.005` · Confidence **Medium** · Static

It registers scheduled tasks disguised as system maintenance (SvcRestartTaskWindowsLogins, ProgramDataUpdate, ScheduledDef, MicrosoftUpdaterMachineCore), triggered with BootTrigger/TimeRepetition, with task descriptions disguised as "Updates compatibility database", "Handles restoring settings from the cloud", and so on.

> **Evidence**: decrypted strings RVA 0x2dd4c-0x2df9a: task names/descriptions/BootTrigger/TimeRepetition
> 
> **Source**: `ref:672b25f1d4`

### 10. Anti-VM checks

`T1497.001` · Confidence **High** · Static

It enumerates VBox/QEMU/VMware/Parallels/Xen driver file names (VBoxMouse.sys, qemupci.sys, vmci.sys, prl_*.sys, xen.sys, etc.), device objects (\\.\VBoxMiniRdrDN, \\.\HGFS, \\.\prl_usb_mouse), CPUID vendor strings (KVMKVMKVM/VMwareVMware/XenVMMXenVMM/VBoxVBoxVBox), CPU models, and graphics adapter names, exiting on a match; it also calls RtlSetProcessIsCritical to raise the process's survival priority.

> **Evidence**: string table RVA 0x2d3ad-0x2d6c1; static anti-debug identification hit rdtsc/cpuid/int 2Dh
> 
> **Source**: `ref:672b25f1d4` · `ref:b1272492b2`

### 11. Self-terminates on run

`T1497.001` · Confidence **High** · Dynamic

In the dynamic sandbox the sample process was created (pid 6852, parent powershell.exe) and soon disappeared: the timeline records gone=true, and the early t0 memory image of 8,541,500 bytes contains no plaintext 145.63.134[.]94, duckdns, or RuntimeBroker configuration, indicating the anti-analysis check terminated execution before the configuration was decrypted.

> **Evidence**: dynamic sandbox timeline pid 6852 first_seen->gone; no C2/path strings in the 8.5MB early.t0.dmp
> 
> **Source**: `ref:2e8750b91e` · `ref:572b1b9f91`

### 12. No C2 outbound observed

`T1497.001` · Confidence **Medium** · Dynamic

Within the sample's run window, the dynamic sandbox network monitoring log (about 29KB) recorded no TCP/UDP connection for this pid and no DNS query for 145.63.134[.]94 or duckdns; the before/after telemetry comparison also shows no sample-related changes to Run keys, services, scheduled tasks, or Defender configuration, so no actual outbound connection or persistence was observed.

> **Evidence**: no 6852/145.63/duckdns hits in the network diversion log; run_keys/defender identical in before/after telemetry
> 
> **Source**: `ref:572b1b9f91` · `ref:75b90cd8cd`


## IOC (Defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic Observation" column marks whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `145[.]63[.]134[.]94` | 406 | c2 | Static | ⏳ Not observed |
| tcp | `145[.]63[.]134[.]94` | 408 | c2 | Static | ⏳ Not observed |
| dns | `system[.]duckdns[.]org` | - | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `Global\RuntimeBrokerAds` (high confidence)

**Drop paths**

- `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe` (high confidence)
- `%ProgramData%\Microsoft\Windows` (high confidence)
- `C:\Windows\System32\cmd.exe` (high confidence)

**Registry**

- `HKCU\Software\WinRAR\Libs` (high confidence)
- `HKCU\Software\Microsoft\EventSystem` (high confidence)

**Scheduled tasks**

- `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins` (high confidence)
- `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate` (high confidence)
- `\Microsoft\Windows\EDP\ScheduledDef` (high confidence)
- `\Microsoft\Location\MicrosoftUpdaterMachineCore` (high confidence)

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `145.63.134[.]94` | Yes | Static |
| `c2_port` | `406,408` | Yes | Static |
| `c2_domain` | `system[.]duckdns[.]org (concatenated from the two strings "System" and ".duckdns[.]org"; the concatenation method was not dynamically verified)` | No | Static |
| `install_path` | `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe` | Yes | Static |
| `mutex` | `Global\RuntimeBrokerAds` | Yes | Static |
| `agent_id` | `6148190542` | No | Static |
| `version` | `1.0.0` | No | Static |
| `protocol_tokens` | `task;/task_id;/createtask;/type;/version;/param;/update;/task_done;/closetask;/checkserver;/getinfo;/info;/ping;/pong` | Yes | Static |
| `encryption_algo` | `built-in string table custom per-byte encryption: plaintext = ROR(cipher,(i%7)+1) XOR ((0xd0+13*i)&0xff); communication protocol encryption unconfirmed` | No | Static |
| `uac_bypass` | `Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7} (CoGetObject/CMSTPLUA)` | No | Static |
| `defender_exclusion` | `powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'" && gpupdate /force` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `145[.]63[.]134[.]94`, `system[.]duckdns[.]org` (ports 406, 408); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: Investigate the creation/writes and parent-process chains of `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe`, `%ProgramData%\Microsoft\Windows`, `C:\Windows\System32\cmd.exe` to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: Check the registry keys `HKCU\Software\WinRAR\Libs`, `HKCU\Software\Microsoft\EventSystem`; the scheduled tasks `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`, `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`; and compare against the host's service/scheduled-task baseline.
- **Detection clue**: Use the mutex `Global\RuntimeBrokerAds` as a process/memory scanning signature.

> The above is a draft response recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **prone to misinterpretation**; please note them when citing this report.

- Do not assert the sample successfully connected to 145.63.134[.]94 or system[.]duckdns[.]org: no connection or DNS query initiated by this sample was observed in the sandbox; the C2 is only a static decryption result.
- Do not assert scheduled tasks, services, or Defender exclusions were created: no sample-triggered events appeared in telemetry, and the disabled Defender protection is part of the sandbox baseline configuration.
- Do not assert it has ransomware or credential-stealing capability: no file encryption, browser credential reading, or wallet-related code/string evidence was found.
- Do not assert the exact spelling of the DuckDNS hostname: only the two strings "System" and ".duckdns[.]org" were decrypted separately; the concatenation and usage were not dynamically verified.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. In the dynamic sandbox the sample process disappeared soon after creation, and network monitoring captured no connection/query for 145.63.134[.]94 or duckdns; the C2 and ports are both static decryption results, marked pending_dynamic_verify.
2. Telemetry found no sample-triggered registry, service, scheduled-task, or Defender changes (Defender real-time protection being off is the sandbox baseline); persistence behavior is inferred from strings and code.
3. The main logic resides in an unnamed executable section with instruction-level obfuscation/junk-byte insertion and was not fully decompiled; the injection and manual PE mapping conclusions rest on API strings, PE header parsing code, and privilege strings, and were not dynamically verified.
4. The family naming lacks vendor/YARA cross-confirmation; it is given only as a task-oriented remote-control candidate and marked uncertain.
5. Ports 406/408 come from separate decrypted strings, and which one is actually used was not dynamically confirmed; the registry root key (HKCU/HKLM) is inferred from strings.

## Evidence Index

<details>
<summary>Expand 12 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=fc5b616b...; md5=93a3b8b45fe89e194a3add0e1e88577e; imphash=7f972135e4ef2afd8f6b7ede6e0f3f09 |
| `ev-000003` | scan.rich | Rich header with 7 MSVC toolchain records, confirming MSVC compilation |
| `ev-000011` | String extraction | Only 481 ASCII strings, mostly code noise, suggesting the strings are encrypted |
| `ev-000012` | decompile.ghidra | FUN_140001110 decrypts a string into a TLS slot and returns the pointer |
| `ev-000014` | decompile.ghidra | FUN_140018fb0 loops with length 0x33 calling FUN_140019050 to decrypt wide characters |
| `ev-000015` | decompile.ghidra | FUN_140019050 per-byte linear transform (ROR+XOR key) |
| `ev-000019` | decompile.ghidra | FUN_140019b50 narrow-character decryption, length 4 |
| `ev-000020` | decompile.ghidra | FUN_14001a220 narrow-character decryption, length 0xb (ws2_32.dll etc.) |
| `ev-000021` | evidence.record | Self-written decryptor reproduces the algorithm and batch-decrypts the C2/paths/mutex/tasks/API lists (self-reported evidence) |
| `ev-000022` | evidence.record | Reads sandbox watch artifacts: process creation, 8.5MB memory dump, network monitoring with no connections, telemetry unchanged (self-reported evidence) |
| `telemetry:fc5b616b` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 104; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:fc5b616b:6852` | Process event monitoring | Short-lived process event: fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691.exe (pid 6852; MD5=93A3B8B45FE89E194A3ADD0E1E88577E,SHA256=FC5B616B0A71C5A5AD9B87DC21630790661697A0AF758B7E2E0F4896F52E9691,IMPHASH=7F972135E4EF2AFD8F6B7EDE6E0F3F09) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
