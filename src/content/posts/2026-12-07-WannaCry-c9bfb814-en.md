---
title: "Malware Sample Analysis: WannaCry (PE · exe · c9bfb814)"
listTitle: "WannaCry · c9bfb814"
published: 2026-12-07
draft: false
description: "Malicious (high confidence): WannaCry · ransomware/dropper/botnet · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["WannaCry", "ransomware", "dropper", "botnet", "PE"]
family: "WannaCry"
behaviors: ["ransomware", "dropper", "botnet"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-WannaCry-c9bfb814"
---

> [!WARNING]
> **Verdict: malicious** · Family **WannaCry** · Confidence **high**
> 
> Aliases: WanaCrypt0r 2.0, WanaCrypt0r, WCry, WannaCrypt, Wana Decrypt0r
> 
> The outer sample is a DLL-form launcher with an exported function PlayGame; static disassembly confirms that it extracts 0x38D000 bytes from resource type "W" id 101, writes them to %WINDIR%\mssecsvc.exe, and executes the file with CreateProcessA; the inner mssecsvc.exe then drops tasksche.exe and installs the mssecsvc2.0 service; tasksche.exe contains the WANACRY! file header, AES S-boxes, CryptGenKey/CryptEncrypt, Global\MsWinZonesCacheCounterMutexA, three Bitcoin ransom addresses, and the t.wnry encrypted archive. Multiple strings and code paths match the WannaCry/WanaCrypt0r 2.0 ransomware worm, and the malicious intent is clear.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **WannaCry** · aliases WanaCrypt0r 2.0, WanaCrypt0r, WCry, WannaCrypt, Wana Decrypt0r |
| Confidence | **high** |
| Behavior class | ransomware · dropper · botnet |
| Difficulty | medium |
| First seen | 2026-12-06 21:15:28 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c9bfb814fd2ef4e30eb14a7e1af2eb86f3e0559c19edfab0b69876d9d00be0f3/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Extracts and drops payload from resources</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as a system directory file</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Creates a process to run the payload</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Installs a disguised system service</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Drops the encryption module</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c9bfb814fd2ef4e30eb14a7e1af2eb86f3e0559c19edfab0b69876d9d00be0f3` |
| MD5 | _Not recorded_ |
| Size | 5,298,176 bytes (5.1 MB) |
| Type | PE · `exe` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T14E363354626CA1BCE0510E7484B38D2AF7B37C6A97BA4F1F47C0876B0E53B97AB90741` |
| Compile time | 2017-05-11 12:20:57 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.32 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**11** behaviors in total, each with attached evidence, and all are statically obtainable.

### 1. Extracts and drops payload from resources

`T1027.009` · confidence **high** · static

The exported function PlayGame calls FindResourceA(hMod, 101, "W"), reads the first DWORD of the resource as length 0x38D000, and writes the 3,723,264 bytes following resource +4 to disk.

> **Evidence**: rva 0x11A4 lea r9/r8/rdx/rcx point to mssecsvc.exe/WINDOWS/C:\%s\%s; rva 0x1014 call FindResourceA@0x1016, SizeofResource, LockResource, CreateFileA@0x10A7, WriteFile@0x10CD; resource type "W" id 101 raw offset 51364, prefix 0x38D000
> 
> **Source**: `ref:d6a5f154c1` · `ref:4fb3d477e6` · `ref:995b511937` · `ev-000030`

### 2. Masquerades as a system directory file

`T1036` · confidence **high** · static

The drop path is assembled from "C:\%s\%s", "WINDOWS", and "mssecsvc.exe", writing to %WINDIR%\mssecsvc.exe under the filename of a Windows service component.

> **Evidence**: rdata off 33464/33480/33488 three strings; rva 0x11A4 passes rdx="C:\%s\%s", r8="WINDOWS", r9="mssecsvc.exe"
> 
> **Source**: `ref:4fb3d477e6` · `ref:d6a5f154c1`

### 3. Creates a process to run the payload

`T1105` · confidence **high** · static

After the drop completes, the function at 0x10F8 fills in STARTUPINFO(cb=0x68, wShowWindow=0x81) and calls CreateProcessA to start %WINDIR%\mssecsvc.exe.

> **Evidence**: rva 0x10F8: mov dword [rsp+0x70],0x68; mov dword [rsp+0xac],0x81; call CreateProcessA@rva 0x1178 (0x180001178)
> 
> **Source**: `ref:d6a5f154c1` · `ref:eb49822e6e`

### 4. Installs a disguised system service

`T1543.003` · confidence **high** · static

stage2 uses OpenSCManagerA/CreateServiceA/StartServiceA to install a service named mssecsvc2.0 with display name Microsoft Security Center (2.0) Service, and starts its own logic in the form "%s -m security".

> **Evidence**: stage2 .data off 201468 "mssecsvc2.0", 201480 "Microsoft Security Center (2.0) Service", 201520 "%s -m security"; imports ADVAPI32 CreateServiceA/StartServiceA/OpenSCManagerA
> 
> **Source**: `ev-000030` · `ref:cc45502329` · `ref:ced2f3fc82`

### 5. Drops the encryption module

`T1027.009` · confidence **high** · static

stage2 extracts 3,514,368 bytes of tasksche.exe from resource type "R" id 1831, writes it to %WINDIR%\tasksche.exe (related path templates C:\%s\tasksche.exe and C:\%s\qeriuwjhrf), and executes it.

> **Evidence**: stage2 .data off 201580 "tasksche.exe", 201540 "C:\%s\qeriuwjhrf", 201572 "WINDOWS"; extracted resource R/1831 file md5 859247a278ed27743c5dd9c8134c25fc
> 
> **Source**: `ev-000030` · `ref:ced2f3fc82`

### 6. Decrypts the embedded encrypted archive

`T1140` · confidence **high** · static

tasksche.exe uses FindResourceA(2058, "XIA") to fetch t.wnry and, with the hardcoded password string WNcry@2ol7, follows the built-in unzip/inflate path to release b.wnry, c.wnry, 28 msg/*.wnry entries, r.wnry, and s.wnry.

> **Evidence**: rva 0x1DAB: push 0x80A; push 0x40F43C("XIA"); call FindResourceA@0x408100; rva 0x20C8 mov [esp],0x40F52C("WNcry@2ol7"); strings "inflate 1.1.3", "unzip 0.15"; t.wnry entry table
> 
> **Source**: `ev-000030` · `ref:0ac2e2d3de` · `ref:43c6a84b5b`

### 7. Hides the directory and loosens permissions

`T1564.001` · confidence **high** · static

Executes cmd.exe /c "attrib +h ." to hide the working directory, runs icacls . /grant Everyone:F /T /C /Q to grant everyone full control, and then drops t.wnry into the working directory.

> **Evidence**: stage3 .data off 62716 "icacls . /grant Everyone:F /T /C /Q", 62752 "attrib +h .", 62708 "t.wnry", 62508 "cmd.exe /c \"%s\""; rva 0x20DA push 0x40F520/0x40F4FC then call 0x401064
> 
> **Source**: `ev-000030` · `ref:43c6a84b5b` · `ref:0ac2e2d3de`

### 8. Encrypts user files with AES

`T1486` · confidence **high** · static

Uses the Microsoft Enhanced RSA and AES Cryptographic Provider, encrypts files through CryptGenKey/CryptImportKey/CryptEncrypt, writes a WANACRY! header, and completes file encryption with the built-in AES forward/inverse S-boxes.

> **Evidence**: stage3 off 60284 "WANACRY!"; off 61580 provider name; off 61636-61712 CryptGenKey/CryptDecrypt/CryptEncrypt/CryptDestroyKey/CryptImportKey/CryptAcquireContextA; AES S-box @off 0x89FC, inverse S-box @0x8AFC
> 
> **Source**: `ev-000030` · `ref:43c6a84b5b` · `ref:0ac2e2d3de`

### 9. Randomly selects a ransom address

`T1486` · confidence **high** · static

After calling rand it performs idiv 3 and randomly picks one of three hardcoded Bitcoin addresses to write into the global configuration, presenting the payment demand with ransom notes in 28 languages.

> **Evidence**: rva 0x1E9E: call [0x408120](rand); idiv 3; push [ebp+edx*4-0xC]; the three addresses are at off 62528/62564/62600; t.wnry contains msg/m_*.wnry, 28 language entries
> 
> **Source**: `ev-000030` · `ref:43c6a84b5b`

### 10. SMB lateral movement

`T1210` · confidence **high** · static

stage2 embeds MS17-010/EternalBlue-related placeholder strings and SMB negotiation strings (__TREEID__PLACEHOLDER__, \\%s\IPC$, NT LM 0.12, etc.) and initiates network propagation through WS2_32.

> **Evidence**: stage2 .data off 201312 "__TREEID__PLACEHOLDER__", 201400 "\\%s\IPC$", 174572/174804 "PC NETWORK PROGRAM 1.0", 174658/174766 "NT LM 0.12"; imports 13 WS2_32 functions
> 
> **Source**: `ev-000030` · `ref:cc45502329` · `ref:ced2f3fc82`

### 11. Mutex prevents duplicate execution

`T1480` · confidence **high** · static

Generates the mutex name with sprintf("%s%d", "Global\\MsWinZonesCacheCounterMutexA", n) and checks it with OpenMutexA, preventing the encryption flow from running twice on the same host.

> **Evidence**: rva 0x1EFF: push 0x40F4B4("Global\\MsWinZonesCacheCounterMutexA"), 0x40F4AC("%s%d"); rva 0x1F31 call OpenMutexA@0x408080
> 
> **Source**: `ev-000030` · `ref:43c6a84b5b`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Mutex**

- `Global\MsWinZonesCacheCounterMutexA` (high confidence)

**Drop paths**

- `%WINDIR%\mssecsvc.exe` (high confidence)
- `%WINDIR%\tasksche.exe` (high confidence)
- `%WINDIR%\qeriuwjhrf` (high confidence)
- `%WINDIR%\t.wnry` (high confidence)

**Services**

- `mssecsvc2.0` (high confidence)
- `Microsoft Security Center (2.0) Service` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `payment_addresses` | `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn; 12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw; 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94` | Yes | Static |
| `mutex` | `Global\MsWinZonesCacheCounterMutexA` | Yes | Static |
| `install_path` | `%WINDIR%\mssecsvc.exe; %WINDIR%\tasksche.exe` | Yes | Static |
| `service_name` | `mssecsvc2.0` | Yes | Static |
| `service_display_name` | `Microsoft Security Center (2.0) Service` | Yes | Static |
| `payload_resource` | `stage1: type W id 101 (0x38D000 bytes); stage2: type R id 1831; stage3: type XIA id 2058 = t.wnry` | Yes | Static |
| `encryption_algo` | `AES (WANACRY! header, AES forward/inverse S-boxes, CryptImportKey/CryptEncrypt) + Microsoft Enhanced RSA and AES Cryptographic Provider` | Yes | Static |
| `c2_hosts` | `-` | Yes | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes and parent process chain of `%WINDIR%\mssecsvc.exe`, `%WINDIR%\tasksche.exe`, and `%WINDIR%\qeriuwjhrf`, confirming whether they are sample drop or persistence locations.
- **Persistence check**: inspect the services `mssecsvc2.0` and `Microsoft Security Center (2.0) Service`, and compare them against the host service/scheduled task baseline.
- **Detection clues**: use the mutex `Global\MsWinZonesCacheCounterMutexA` as a process/memory scanning signature.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- Do not judge the sample harmless just because running the .exe directly produced no behavior: the drop logic lives in the exported function PlayGame, and executing the EXE entry point directly does not call that export; this is a host invocation gate, not benign evidence.
- Do not claim that a Tor .onion C2 or the full c.wnry configuration was recovered: t.wnry entries use custom encryption, and ZipCrypto(WNcry@2ol7) plus several AES/RC4/XOR combinations all failed the CRC check.
- Do not treat this sample as merely a game launcher: the embedded mssecsvc.exe, tasksche.exe, and WANACRY!/AES/Bitcoin addresses form a complete WannaCry ransomware chain.
- Do not generalize to "some AES ransomware family" from the AES S-box alone; the co-occurring mssecsvc2.0 service, t.wnry, Global\MsWinZonesCacheCounterMutexA, and ransom addresses are the decisive evidence for family attribution.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | Yes (stage2 `00e05c486d9cee95688d455692db044524b467c0e472d03fce1f4d0a4e8cf0d2`) |

**Limitations and pending verification**

1. During direct detonation of the outer .exe in the sandbox (585 process polls) no new process, file, or network event appeared, and the watch timeline was empty; the reason is that the drop logic exists only in the exported function PlayGame, which the host must call explicitly, so dynamic behavior could not be obtained.
2. t.wnry (stage3 resource XIA/2058) is a custom-encrypted archive; ZipCrypto(WNcry@2ol7) and AES/RC4/XOR combinations with MD5/SHA-derived keys all failed the entry CRC, so the Tor .onion C2 and full ransom configuration in c.wnry could not be decrypted, and the related fields are marked as not recovered.
3. No actual writes to the registry, scheduled tasks, or certificate store were observed; the report lists only items provable from static imports and strings, and API imports are not treated as behaviors that occurred.
4. The OffsetToData field of the resource data directory in the outer sample and stage2 is interpreted as an RVA rather than a file offset (likely a memory dump/non-standard build), so extraction requires RVA-to-file-offset conversion; this is a build characteristic of the sample and does not affect the payload bytes themselves.
5. No real outbound connection was made this time; there was no network monitoring session, so C2 recoverability can only be marked static, and in fact nothing was recovered.

## Evidence Index

<details>
<summary>Show 16 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | hash and fingerprint | sha256=c9bfb814fd2ef4e30eb14a7e1af2eb86f3e0559c19edfab0b69876d9d00be0f3, md5=0685ff21cc2ee67e5b34601225344b2d, imphash=0cdadfa1098d845dd3b4cf92625b5f04 |
| `ref:995b511937` | PE structure parse | Outer 64-bit DLL/EXE, 1 export table entry, .rsrc 5,243,392 bytes, entry rva 0x15EC |
| `ref:c591a52ce1` | pe.exports | dll_name=launcher.dll, exports PlayGame @rva 0x11A4 |
| `ref:eb49822e6e` | import table parse | Only 71 KERNEL32 imports, including FindResourceA/SizeofResource/LoadResource/LockResource/CreateFileA/WriteFile/CreateProcessA |
| `ref:4fb3d477e6` | string extraction | Outer rdata off 33464/33480/33488 contain C:\%s\%s / WINDOWS / mssecsvc.exe, resource type string W at off 33456 |
| `ref:d6a5f154c1` | disasm.function | rva 0x11A4 export PlayGame calls 0x12DC, 0x1014, 0x10F8; 0x1014 performs FindResourceA→LockResource→CreateFileA→WriteFile; 0x10F8 calls CreateProcessA |
| `ref:641992f04d` | PE structure parse | stage2 mssecsvc.exe: I386 GUI, 4 sections, 7 DLLs 91 imports, entry rva 0x9A16, timestamp 2010-11-20 |
| `ref:cc45502329` | import table parse | stage2 imports 11 ADVAPI32 service-control entries, 13 WS2_32, 3 WININET, 2 iphlpapi, CryptGenRandom |
| `ref:ced2f3fc82` | string extraction | stage2 strings include launcher.dll/PlayGame/C:\%s\%s/WINDOWS/mssecsvc.exe, __TREEID__PLACEHOLDER__, \\%s\IPC$, mssecsvc2.0, Microsoft Security Center (2.0) Service, tasksche.exe |
| `ref:93deb6a465` | PE structure parse | stage3 tasksche.exe: I386 GUI, 4 sections, .rsrc 3,448,832 bytes, entry rva 0x77BA |
| `ref:e9cc3bedae` | import table parse | stage3 imports service control, registry, CryptReleaseContext, FindResourceA/LoadResource/LockResource/VirtualAlloc/VirtualProtect, MSVCRT inflate/unzip related |
| `ref:43c6a84b5b` | string extraction | stage3 strings include inflate 1.1.3 / unzip 0.15, imported name list and service/resource APIs |
| `ref:0ac2e2d3de` | crypto constant scan | stage3 AES forward S-box @0x89FC, inverse S-box @0x8AFC, CRC32 table |
| `ev-000030` | evidence.record | Scripted extraction of stage2/stage3/t.wnry, recording key string offsets, the three Bitcoin addresses, 28 language entries, and the conclusion that c.wnry was not decrypted |
| `ref:f093a85f03` | dynamic analysis platform | Isolated environment rolled back and then the outer sample deployed with 585 polls: candidates=0, dumped_pids=[], ransom_notes=0, empty timeline, finally rolled back |
| `telemetry:c9bfb814` | dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 92; filtered tool/system noise 23 |

</details>

---

_This sample is not shared; IOCs are defanged. For security research only._
