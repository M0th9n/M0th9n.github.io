---
title: "Malware Sample Analysis: Unnamed Loader/RAT (Disguised as RuntimeBroker) · (PE · exe · 6e125cb2)"
listTitle: "loader/rat/injector · 6e125cb2"
published: 2026-12-07
draft: false
description: "Malicious (low confidence): Unnamed Loader/RAT (Disguised as RuntimeBroker) · loader/rat/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader", "rat", "injector", "PE"]
behaviors: ["loader", "rat", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-未定名加载器-RAT-伪装-RuntimeBroker-6e125cb2"
---

> [!WARNING]
> **Verdict: malicious** · Family **Unnamed Loader/RAT (Disguised as RuntimeBroker)** (uncertain) · Confidence **low**
> 
> Decompilation confirms the sample is a dropper/remote-control component with string encryption: it embeds an anti-VM checklist, uses the CMSTPLUA elevated COM interface to bypass UAC, pulls commands over raw sockets with the "GET /task/%s" protocol, writes the payload in chunks named "%s_%s_chunk_%d" to C:\ProgramData\Windows\Microsoft\dwm.exe, and adds a Defender exclusion directory via PowerShell, enumerates AV products, and prepares injection into explorer.exe/winlogon plus registration of disguised scheduled tasks. In the dynamic sandbox the process was successfully detonated and an early memory dump was captured.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unnamed Loader/RAT (Disguised as RuntimeBroker)** · _uncertain_ |
| Confidence | **low** |
| Behavior class | loader · rat · injector |
| Difficulty | hard |
| First seen | 2026-12-06 19:48:30 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Probes the virtual machine environment</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Finishes silently in the sandbox</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decrypts embedded strings</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Pulls tasks over HTTP</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Drops payload in chunks</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf` |
| MD5 | _Not recorded_ |
| Size | 18,745,522 bytes (17.9 MB) |
| Type | PE · `exe` |
| IMPHASH | `694a10f92efdb5ba9c32ad08fff67a41` |
| TLSH | `T1A41712556F82E581DC73743CBA8E4B875C6A2742408DB7A2315BFA1B712037BCC5FA86` |
| Compile time | 2026-12-04 14:30:50 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.29 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**11** behaviors in total, each with attached evidence; **9** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Probes the virtual machine environment

`T1497.001` · confidence **high** · dynamic

Embeds a detection checklist targeting VirtualBox/VMware/QEMU/KVM/Xen/Parallels/Hyper-V/Citrix: driver filenames (VBoxMouse.sys, vmmouse.sys, vmci.sys, qemupci.sys, prl_boot.sys, xen.sys, etc.), device names (\\.\VBoxMiniRdrDN, \\.\HGFS, \\.\prl_usb_mouse), CPUID vendor strings (KVMKVMKVM, VMwareVMware, VBoxVBoxVBox, XenVMMXenVMM), graphics adapters (VMware SVGA II, VirtualBox Graphics Adapter, QXL, Virtio GPU, anyrun GPU), and CPU models (Broadwell, EPYC).

> **Evidence**: decrypted strings rva 0xA7143-0xA744D; dynamic observation KERNEL32.LoadLibraryA("user32.dll") + GetProcAddress("EnumDisplaySettingsW") + Sleep(0x1f4) @ pc 0x140001544/0x1400046e7
> 
> **Source**: `ref:ab50c269ac` · `ref:7c5acff60e` · `ev-000127`

### 2. Finishes silently in the sandbox

`T1497.001` · confidence **medium** · dynamic

In the isolated sandbox, process pid 1532 started at 01:18:13 and was captured in an early memory dump (25 MB); afterward no child process, file write, or network request appeared, and the process vanished within the observation window, consistent with exiting after failing the virtualization checks above.

> **Evidence**: watch timeline pid=1532 born 01:18:13, memory dump early.t0.dmp 25,494,844 bytes; network monitoring records contain no request from this process to mooooooooooooops[.]cv:408; 43 memory-region dumps show no decrypted configuration strings
> 
> **Source**: `ref:5c27b3cc15`

### 3. Decrypts embedded strings

`T1140` · confidence **high** · static

At startup it decrypts the ciphertext string table in the .rdata 0xA7000 region character by character into thread-local storage: out = ROR8(cipher, i%7+1) XOR ((i*13-13)&0xFF); the decrypted results include the C2 domain, port, commands, and registry/scheduled task names.

> **Evidence**: decryption routines rva 0xA4530 (wide chars, 41 chars), 0xA4640 (19 chars), 0xA46A0 etc.; key routine rva 0xA4620 = i*13-13; ciphertext sources rva 0xA7064 / 0xA70B6
> 
> **Source**: `ref:7c5acff60e` · `ref:c88a7a88d2` · `ref:43acddc3f3`

### 4. Pulls tasks over HTTP

`T1071.001` · confidence **high** · static

FUN_14001fb30 resolves the configured host with getaddrinfo(AF_INET/SOCK_STREAM/TCP), sends "GET /task/<id> HTTP/1.1 Host: ... User-Agent: ... Connection: close" after socket/connect, reads the response in a recv loop and parses Content-Length to retrieve the task/payload body (capped at 3 MB), then self-decodes it.

> **Evidence**: call chain getaddrinfo/socket/connect/send/recv/shutdown/WSACleanup in FUN_14001fb30 @0x14001FB30; request template rva 0xA7856; response header parsing based on "\r\n\r\n" and "Content-Length"
> 
> **Source**: `ref:238e25c0e0` · `ref:7c5acff60e`

### 5. Drops the payload in chunks

`T1105` · confidence **high** · static

Writes the downloaded content as temporary chunks named "%s_%s_tempchunk_%d" and "%s_%s_chunk_%d", finally forming the drop file C:\ProgramData\Windows\Microsoft\dwm.exe, with CreateFileW/ReadFile/WriteFile completing the write to disk.

> **Evidence**: format strings rva 0xA8C48 / 0xA8C5B / 0xA8C6E; CreateFileW handle, heap allocation, chunk read/write and write calls in FUN_14001fb30 (0x140020582 branch)
> 
> **Source**: `ref:238e25c0e0` · `ref:7c5acff60e`

### 6. CMSTPLUA elevation bypass

`T1548.002` · confidence **high** · static

Builds an elevated COM object with CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7} and "Elevation:Administrator!new:", then calls the ICMLuaUtil interface to perform operations with administrator rights without a UAC prompt.

> **Evidence**: CLSID string rva 0xA8C82 (reference point 0x3E835); elevation prefix rva 0xA8CF2 (reference point 0x3E154, function FUN_14003E150)
> 
> **Source**: `ref:ba4f42b744` · `ref:7c5acff60e`

### 7. Writes scheduled tasks for persistence

`T1053.005` · confidence **medium** · static

Embeds a set of scheduled task/directory names disguised as Microsoft components (SoftwareProtectionPlatform, RegisterDeviceAccountChange, EDP, Microsoft\Location, Updates compatibility database, SvcRestartTaskWindowsLogins, ProgramDataUpdate, MicrosoftUpdaterMachineCore), combined with BootTrigger/TimeRepetition strings to register boot, logon, and timed triggers.

> **Evidence**: decrypted strings rva 0xA7AE2/0xA7B20/0xA7B8C/0xA7BAA/0xA7C3E/0xA7C9C/0xA7CC0/0xA7D30
> 
> **Source**: `ref:7c5acff60e`

### 8. Adds a Defender exclusion

`T1562.001` · confidence **medium** · static

Calls PowerShell to execute "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft',...", excluding the drop directory from Microsoft Defender scanning.

> **Evidence**: powershell command string rva 0xA75EF
> 
> **Source**: `ref:7c5acff60e`

### 9. Evades AMSI and injects

`T1055` · confidence **medium** · static

Dynamically resolves advapi32/amsi.dll and AmsiOpenSession, enables SeDebugPrivilege, SeAssignPrimaryTokenPrivilege, and SeIncreaseQuotaPrivilege, and prepares explorer.exe/winlogon as target processes, completing injection with memory writes and page-protection changes.

> **Evidence**: amsi.dll rva 0xA7ABA; AmsiOpenSession rva 0xA7ACC; SeDebugPrivilege rva 0xA7926; WriteProcessMemory call sites 0x5620B; VirtualProtect call sites 0x55725/0x57492; target strings rva 0xA79B6(winlogon)/0xA7A9E(\explorer.exe)
> 
> **Source**: `ref:7c5acff60e` · `ref:f3d8842145`

### 10. Enumerates AV products and the system

`T1518.001` · confidence **medium** · static

Queries AntiVirusProduct and AntiSpywareProduct in ROOT\SecurityCenter2 / ROOT\SecurityCenter through WMI, and reads values such as ProductName from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, building a system/AV profile to decide follow-up actions.

> **Evidence**: WQL strings rva 0xA76B3/0xA76DC; WMI namespaces rva 0xA7686/0xA769B; version keys rva 0xA7728; advapi32 registry API names rva 0xA7523-0xA75D0
> 
> **Source**: `ref:7c5acff60e`

### 11. Masquerades as Microsoft program information

`T1036.005` · confidence **high** · static

The resource version information is forged as Microsoft Corporation / Operating System Service Module / RuntimeBroker.exe / Microsoft Runtime Service / 1.3.20837.294, and the entry point uses CreateMutexA to create Global\RuntimeBrokerAds as a single-instance marker, enhancing stealth.

> **Evidence**: CreateMutexA @0x8A53D in entry 0x8A0F0 (mutex name decrypted from 0xA7E30); .rsrc version resource off 704614-705322; function signature RuntimeBroker
> 
> **Source**: `ref:30933e28fb` · `ref:7c5acff60e`


## IOC (Defanged)

### Network

> Grading criteria: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `moooooooooooops[.]cv` | 408 | c2 | Static | ⏳ not observed |
| http | `hxxp://moooooooooooops[.]cv/task/%s` | 408 | c2 | Static | ⏳ not observed |
| other | `hxxp://moooooooooooops[.]cv/ (WebSocket Upgrade)` | 408 | c2 | Static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `Global\RuntimeBrokerAds` (high confidence)

**Drop paths**

- `C:\ProgramData\Windows\Microsoft\dwm.exe` (high confidence)
- `C:\ProgramData\Windows\Microsoft` (high confidence)
- `C:\Windows\System32\cmd.exe` (high confidence)

**Registry**

- `HKCU\Software\WinRAR\Libs` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (high confidence)
- `HKCU\Software\Microsoft\EventSystem` (high confidence)

**Scheduled tasks**

- `Updates compatibility database` (high confidence)
- `SvcRestartTaskWindowsLogins` (high confidence)
- `ProgramDataUpdate` (high confidence)
- `MicrosoftUpdaterMachineCore` (high confidence)
- `\Microsoft\Windows\SoftwareProtectionPlatform` (high confidence)
- `\Microsoft\Windows\RegisterDeviceAccountChange` (high confidence)
- `\Microsoft\Windows\EDP` (high confidence)
- `\Microsoft\Location` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `moooooooooooops[.]cv` | Yes | Static |
| `c2_port` | `408` | Yes | Static |
| `http_task_uri` | `/task/%s` | Yes | Static |
| `http_request_format` | `GET /task/%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n` | Yes | Static |
| `websocket_handshake` | `GET / HTTP/1.1\r\nHost: <host>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13` | No | Static |
| `mutex` | `Global\RuntimeBrokerAds` | No | Static |
| `install_path` | `C:\ProgramData\Windows\Microsoft\dwm.exe` | Yes | Static |
| `campaign_id` | `8684738013` | No | Static |
| `protocol_version` | `1.0.0` | No | Static |
| `commands` | `ping; pong; getinfo; info;; task; ready;; checkserver;` | No | Static |
| `string_encryption_algo` | `Per-index ROR8(cipher, i%7+1) XOR ((i*13-13)&0xFF), decrypted results written to the TLS block` | Yes | Static |
| `defender_exclusion_path` | `C:\ProgramData\Windows\Microsoft;C:\ProgramData\Microsoft\Window... (PowerShell Add-MpPreference -ExclusionPath)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `moooooooooooops[.]cv`, `hxxp://moooooooooooops[.]cv/task/%s`, and `hxxp://moooooooooooops[.]cv/ (WebSocket Upgrade)` (port 408); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writes and parent process chain of `C:\ProgramData\Windows\Microsoft\dwm.exe`, `C:\ProgramData\Windows\Microsoft`, and `C:\Windows\System32\cmd.exe`, confirming whether they are sample drop or persistence locations.
- **Persistence check**: inspect the registry `HKCU\Software\WinRAR\Libs` and `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` and the scheduled tasks `Updates compatibility database` and `SvcRestartTaskWindowsLogins`, comparing them against the host service/scheduled task baseline.
- **Detection clues**: use the mutex `Global\RuntimeBrokerAds` as a process/memory scanning signature.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- Do not classify this sample as ransomware: no file encryption, extension rewriting, or ransom note behavior/strings were found.
- Do not describe the roughly 18 MB of appended data at the end of the file as an encrypted second-stage payload: the byte distribution in that region is nearly uniformly random, no code references or decryption path were found, and it looks more like size inflation/decoy data.
- Do not claim a link to the C2 was successfully established or tasks were obtained: in the dynamic window network monitoring recorded no DNS/HTTP/TCP sessions to mooooooooooooops[.]cv, and all C2-related fields are static recovery.
- Do not assert a specific family attribution: cross-evidence such as multi-engine results, digital signatures, or public reports is missing, and family is only a candidate.
- Do not mistake the VM detection strings embedded in the sample for a description of the host environment: they are the sample's own anti-analysis logic.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. In the dynamic sandbox the process was dumped early after starting, network monitoring recorded no DNS/HTTP/TCP requests from the sample to mooooooooooooops[.]cv:408, the C2 session was not confirmed at runtime, and all C2 fields are marked static + pending_dynamic_verify.
2. The sandbox runs on VMware, and the sample embeds anti-virtualization checks for VMware/VirtualBox/QEMU and others; no child processes, file writes, or persistence changes were observed, so early termination due to environment checks cannot be ruled out.
3. Comparison of the early memory dump (43 memory regions) with the disk image found no decrypted configuration strings, indicating that string decryption/configuration loading may not yet have happened at dump time or may reside in uncaptured pages.
4. The injection chain for WriteProcessMemory/VirtualProtect and the like is only statically correlated from the import table, decrypted API names, and call sites; no actual injection behavior was observed dynamically.
5. The scheduled task names and registry paths come from decrypted strings, with no actual task/registry creation records in the sandbox telemetry.
6. The 18 MB of appended tail data consists of nearly uniformly random bytes, and no code path referencing it was located, so read/decryption logic not covered by this report cannot be ruled out.
7. The sample uses extensive control-flow flattening and per-index string encryption, some functions (such as FUN_140052940) decompile poorly, and the resolution order of a few APIs could not be fully reconstructed.

## Evidence Index

<details>
<summary>Show 15 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:477e9d8c16` | sample triage | sha256=6e125c...caf, imphash=694a10f92efdb5ba9c32ad08fff67a41, 10 sections, only KERNEL32 imports, packing.score=0 |
| `ref:e1f0a707cc` | PE structure parse | PE32+ AMD64 GUI, entry RVA 0x8A0F0, .strenc section present, TLS directory RVA 0xA8C20, unsigned |
| `ref:f3d8842145` | import table parse | Only 64 KERNEL32 imports, including VirtualAlloc/VirtualProtect/WriteProcessMemory/CreateProcessA/W/OpenProcess etc. |
| `ref:7de9849148` | unpack.detect | No known packer identified, strategy=none |
| `ref:033f30518c` | string extraction | Plaintext strings include %s_%s_tempchunk_%d, CMSTPLUA CLSID, Elevation:Administrator!new:, KERNEL32 import names |
| `ref:238e25c0e0` | decompile.function | FUN_14001FB30: getaddrinfo/socket/connect/send/recv + Content-Length parsing + chunked disk writes |
| `ref:ba4f42b744` | decompile.function | FUN_14003E150: copies L"Elevation:Administrator!new:" |
| `ref:30933e28fb` | decompile.function | entry: CreateMutexA creates the mutex, many obfuscated constants and initialization |
| `ref:c88a7a88d2` | decompile.function | FUN_1400A4530: per-index ROR/XOR string decryption (41-char wide string) |
| `ref:43acddc3f3` | decompile.function | FUN_1400A4620: key function i*13-13 |
| `ev-000127` | evidence.record | Restored the .rdata string table via the decryption algorithm: C2 host/port, chunk naming, scheduled tasks, anti-VM checklist, Defender exclusion command, mutex, etc. |
| `ref:ab50c269ac` | dyn.run | Speakeasy emulation observation: Sleep(0x1f4), LoadLibraryA(user32.dll), GetProcAddress(EnumDisplaySettingsW) |
| `ref:5c27b3cc15` | dynamic analysis platform | Isolated sandbox detonation: pid 1532 started, early 25 MB memory dump, no child processes, watch timeline and network monitoring logs packaged |
| `telemetry:6e125cb2` | dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 105; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:6e125cb2:1532` | process event monitoring | Short-lived process event: 6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf.exe (pid 1532; MD5=003EEAAB67490AD364D3D93FAB3BE4AB,SHA256=6E125CB2AE5FA58F71D341A057309C027630000D5A7E98911E9E2EBAF7031CAF,IMPHASH=694A10F92EFDB5BA9C32AD08FFF67A41) |

</details>

---

_This sample is not shared; IOCs are defanged. For security research only._
