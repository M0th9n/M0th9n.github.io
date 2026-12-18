---
title: "Malware Sample Analysis: DarkComet (PE · exe · e62b248d)"
listTitle: "DarkComet · e62b248d"
published: 2026-12-17
draft: false
description: "Malicious (high confidence): DarkComet · rat/backdoor/stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["DarkComet", "rat", "backdoor", "stealer", "PE"]
family: "DarkComet"
behaviors: ["rat", "backdoor", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-DarkComet-e62b248d"
---

> [!WARNING]
> **Verdict: Malicious** · Family **DarkComet** · Confidence **high**
> 
> Aliases: DarkComet RAT, DarkComet 5.3.0, DC RAT
> 
> The sample is a Delphi-written DarkComet 5.3.0 RAT server. On the static side, RC4 (key #KCMDDC51#-890) decrypts a plaintext configuration from the RT_RCDATA/DCDATA resource, containing the C2 address cw8e5rgx1o[.]localto[.]net:3907, mutex DC_MUTEX-292B98C, install path MSDCSC\msdcsc.exe, persistence key name MicroUpdate, and keylogger/BIND switches. In the dynamic sandbox the sample actually runs: it drops and launches an embedded legitimate 64-bit WinRAR program, copies itself to the user's Documents\MSDCSC\msdcsc.exe and runs it, writes the HKCU Run\MicroUpdate persistence entry, resolves the configured domain and attempts to connect to TCP port 3907.

## Overview

| Item | Content |
|:--|:--|
| Family | **DarkComet** · aliases DarkComet RAT, DarkComet 5.3.0, DC RAT |
| Confidence | **high** |
| Behavior class | rat · backdoor · stealer |
| Difficulty | medium |
| First seen | 2026-12-17 13:58:49 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e62b248d1dab0ee19cc57182864ad1d7bf0e34aef9dc5a3db525dbdbeb91da0d/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">RC4-decrypt built-in config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Drop and launch WinRAR</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Self-copy and run msdcsc</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Persist via Run key</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Resolve and connect C2:3907</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `e62b248d1dab0ee19cc57182864ad1d7bf0e34aef9dc5a3db525dbdbeb91da0d` |
| MD5 | _not recorded_ |
| Size | 4,039,168 bytes (3.9 MB) |
| Type | PE · `exe` |
| IMPHASH | `9d617e643d715888a08eb0e79581244c` |
| TLSH | `T14716AE1AB3E446BCE0B7C679CE96C553DB36B8090B70B68F06D0995A4F772609E39313` |
| Compile time | 2012-06-07 15:59:53 UTC |
| Digital signature | No signature table |
| Section max entropy | 6.83 (`.rsrc`) |
| PDB path | _not recorded_ |

## Behavior analysis

**11** behaviors in total, each backed by evidence; **7** are statically recoverable and **4** were obtained through dynamic analysis.

### 1. RC4-decrypt built-in config

`T1140` · Confidence **high** · static

The program entry 0x48f888 calls 0x48df60 to read the RT_RCDATA/DCDATA resource, and at 0x4616b4 performs RC4 decryption with the constant #KCMDDC51#-890, yielding a plaintext configuration beginning with #BEGIN DARKCOMET DATA --.

> **Evidence**: 0x48df60 FindResourceA/LoadResource reads DCDATA; 0x4616b4 is RC4 KSA/PRGA; the key constant is at 0x46d1c0(#KCMDDC51#-) plus the string "890"; the plaintext contains NETDATA/MUTEX/GENCODE.
> 
> **Source**: `ev-000027` · `ev-000040` · `ev-000048`

### 2. Drop and launch WinRAR

`T1027.009` · Confidence **high** · dynamic

The sample enumerates DBIND resources, writes the embedded 64-bit executable named WINRAR.EXE to a temporary directory and launches it with open.

> **Evidence**: 0x48bee4 calls EnumResourceNamesA(0,"DBIND",0x48bdd4,0), and callback 0x48bdd4 uses FindResourceA to extract the resource and ShellExecuteA("open"); dynamic observation saw pid 3524 start the child process C:\Users\analyst\AppData\Local\Temp\WINRAR.EXE (pid 1284), whose SHA256=ab727aec... matches the DBIND resource.
> 
> **Source**: `ev-000049` · `ev-000050`

### 3. Self-copy and run msdcsc

`T1036.005` · Confidence **high** · dynamic

According to the configuration EDTPATH=MSDCSC\msdcsc.exe and INSTALL=1, the sample copies itself to the user's Documents directory and launches the new copy.

> **Evidence**: configuration EDTPATH=MSDCSC\msdcsc.exe, INSTALL=1, PERSINST=1; dynamic observation saw the process C:\Users\analyst\Documents\MSDCSC\msdcsc.exe (pid 3920) running.
> 
> **Source**: `ev-000048` · `ev-000050`

### 4. Persist via Run key

`T1547.001` · Confidence **high** · dynamic

The sample writes an autostart entry named MicroUpdate under HKCU\Software\Microsoft\Windows\CurrentVersion\Run, pointing to the copied msdcsc.exe.

> **Evidence**: configuration KEYNAME=MicroUpdate, PERS=1; dynamic system telemetry shows msdcsc.exe(pid 3920) repeatedly writing Run\MicroUpdate=C:\Users\analyst\Documents\MSDCSC\msdcsc.exe, and a Run-key diff before and after execution confirms the new entry.
> 
> **Source**: `ev-000048` · `ev-000050`

### 5. Resolve and connect C2 port 3907

`T1095` · Confidence **high** · dynamic

The copied msdcsc.exe uses the domain and port in the NETDATA configuration to attempt a C2 connection.

> **Evidence**: configuration NETDATA=cw8e5rgx1o[.]localto[.]net:3907; the dynamic network log records msdcsc.exe(pid 3920) resolving this domain and requesting TCP 192.0.2[.]123:3907; no complete request/response session was captured.
> 
> **Source**: `ev-000048` · `ev-000050`

### 6. Hook and record keystrokes

`T1056.001` · Confidence **medium** · static

The RAT module installs a keyboard hook and logs online/offline keystrokes to the dclogs directory.

> **Evidence**: imports SetWindowsHookExA, GetKeyboardState, ToAscii, GetKeyState; PACKAGEINFO contains UntKeylogger; strings ActiveOnlineKeylogger/ActiveOfflineKeylogger/dclogs\; configuration OFFLINEK=1.
> 
> **Source**: `ev-000051` · `ev-000048`

### 7. Capture screen and desktop

`T1113` · Confidence **medium** · static

The sample includes screen-capture and remote-desktop modules that can grab the desktop screen and send it back.

> **Evidence**: PACKAGEINFO contains UntScreenCapture, UntRemoteDesktop, UntScreenThumb; imports BitBlt, GetDC, CreateDIBSection and GDI+ image-encoding interfaces.
> 
> **Source**: `ev-000051`

### 8. Collect webcam and microphone

`T1125` · Confidence **medium** · static

The sample has webcam video and microphone audio capture modules.

> **Evidence**: PACKAGEINFO contains UntCaptureWebcam, UntWebCam, UntSoundCaptureThread; imports AVICAP32.capGetDriverDescriptionA, waveInOpen/waveInStart; strings WEBCAMLIVE/WEBCAMSTOP.
> 
> **Source**: `ev-000051`

### 9. Remote command execution

`T1059.003` · Confidence **medium** · static

The RAT module executes commands issued by the attacker through cmd.exe and pipes and returns the output.

> **Evidence**: PACKAGEINFO contains UntRemoteShell; strings cmd.exe, "/k "; imports CreateProcessA, CreatePipe, PeekNamedPipe, ReadFile, WriteFile.
> 
> **Source**: `ev-000051`

### 10. Masquerade as Microsoft service information

`T1036.005` · Confidence **high** · static

The sample's version information is disguised as Microsoft Corp.'s Remote Service Application (internal name MSRSAAPP).

> **Evidence**: RT_VERSION: FileDescription=Remote Service Application, CompanyName=Microsoft Corp., InternalName=MSRSAAPP, OriginalFilename=MSRSAAP.EXE, FileVersion=1,0,0,1.
> 
> **Source**: `ev-000049`

### 11. Anti-debugging and anti-VM detection

`T1497.001` · Confidence **medium** · static

The sample contains anti-debugging and anti-VM detection branches and takes an exit path when an anomaly is detected.

> **Evidence**: unpack.antidebug: high_confidence_evasion (GetThreadContext, NtQuerySystemInformation, CPUID, RDTSC, anti_vm_exit_branch/xen); imports NtQuerySystemInformation, GetThreadContext.
> 
> **Source**: `ev-000051`


## IOC (defanged)

### Network

> Grading policy: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the isolated analysis network, so the real C2 responses and payloads remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `cw8e5rgx1o[.]localto[.]net` | 3907 | c2 | static | ⏳ not observed |

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for triage reference only.

**Mutex**

- `DC_MUTEX-292B98C` (high confidence)

**Dropped paths**

- `%USERPROFILE%\Documents\MSDCSC\msdcsc.exe` (context)
- `%USERPROFILE%\Documents\MSDCSC\` (context)
- `%TEMP%\WINRAR.EXE` (high confidence)
- `dclogs\` (high confidence)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicroUpdate` (high confidence)
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\MicroUpdate` (high confidence)

### Config

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `cw8e5rgx1o[.]localto[.]net:3907` | yes | static |
| `c2_port` | `3907` | yes | static |
| `mutex` | `DC_MUTEX-292B98C` | yes | static |
| `install_path` | `Documents\MSDCSC\msdcsc.exe` | yes | static |
| `registry_run_key` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | yes | static |
| `keyname` | `MicroUpdate` | yes | static |
| `install_flag` | `1` | yes | static |
| `persist_install` | `1` | yes | static |
| `offline_keylogger` | `1` | yes | static |
| `bind` | `1` | yes | static |
| `gencode` | `n3lMF5WLMnqP` | no | static |
| `sid` | `Guest16` | no | static |
| `combopath` | `7` | no | static |
| `edition_date` | `16/04/2007` | no | static |
| `encryption_algo` | `RC4` | no | static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `cw8e5rgx1o[.]localto[.]net` (port 3907); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: check for creation/writes of `%TEMP%\WINRAR.EXE` and `dclogs\` and their parent process chain, to confirm whether they are sample drop or persistence locations.
- **Persistence check**: inspect the registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicroUpdate`, `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\MicroUpdate` and compare against the host service/scheduled-task baseline.
- **Detection clue**: use the mutex `DC_MUTEX-292B98C` as a process/memory scanning signature.

> The above are draft handling recommendations based on this report's evidence; blocking/alerting rules need validation in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not assert from the import table alone that the sample actually performed process injection or privilege escalation; memory scanning within the dynamic window observed no hooks or injection, and the related APIs are recorded only as static capability surface.
- The embedded WINRAR.EXE is the legitimately digitally signed WinRAR program and must not be called a malicious WinRAR trojan; the maliciousness lies in the sample dropping and launching this file per the BIND configuration.
- Network monitoring recorded only DNS resolution and TCP 3907 connection attempts and captured no complete C2 request/response session, so one must not claim confirmed C2 protocol interaction or successful data exfiltration.
- GENCODE and SID in the configuration are RAT configuration items and should not be interpreted as confirmed third-party platform credentials or leaked keys.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. Network monitoring captured only DNS resolution and TCP 3907 connection attempts and obtained no complete C2 session or response, so the C2 entry is recorded as statically recovered and marked pending dynamic verification.
2. Memory scanning within the dynamic window found no hooks or injection (0 suspicious items); process injection, rootkit, etc. are inferred only from the import surface and unit names and are not treated as observed behavior.
3. The candidate process list once contained cmd.exe (pid 7796), but no direct parent-child process creation event attributes it to the sample, so it is not counted as proven behavior.
4. WinDivert1.3 and PROCMON25 added in the runtime environment telemetry are components of the analysis environment itself and are not counted as sample behavior.

## Evidence index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | hashing and fingerprinting | sample MD5/SHA1/SHA256 and imphash/size |
| `ev-000019` | string extraction | string extraction: ASCII 11320 / UTF16LE 2934 |
| `ev-000026` | decompile.function | entry 0x48f888 decompilation: read DCDATA, concatenate GENCODE/.dcp, check files |
| `ev-000027` | decompile.function | 0x48df60 decompilation: read resource and call RC4 decryption |
| `ev-000040` | decompile.function | 0x4616b4 decompilation: standard RC4 KSA/PRGA |
| `ev-000047` | decompile.function | 0x4079e0 EnumResourceNamesA wrapper |
| `ev-000048` | evidence.record | DCDATA RC4 decryption script output: DarkComet 5.3.0 configuration |
| `ev-000049` | evidence.record | parse PE resources/version info/DBIND embedded WINRAR.EXE |
| `ev-000050` | evidence.record | dynamic observation: child process WINRAR.EXE, msdcsc.exe, Run key, C2 DNS/TCP connection attempts |
| `ev-000051` | evidence.record | static capability surface summary: unit names/strings/imported APIs/anti-debug signals |
| `dynamic_plan:e62b248d` | PE structure parsing | pure-byte precheck type pe_exe, suggested tier static_only, anti-debug grade high_confidence_evasion |
| `telemetry:e62b248d` | dynamic telemetry | dynamic telemetry recorded: Run key added 1, modified 0; monitoring component registry events 23; monitoring component process/file events 128; ETW short-lived process events 2; filtered tool/system noise 25 |
| `etw:e62b248d:3524` | process event monitoring | short-lived process event: e62b248d1dab0ee19cc57182864ad1d7bf0e34aef9dc5a3db525dbdbeb91da0d.exe (pid 3524; MD5=7436D67A299ECD7E0A5189BA8C9219FD,SHA256=E62B248D1DAB0EE19CC57182864AD1D7BF0E34AEF9DC5A3DB525DBDBEB91DA0D,IMPHASH=00000000000000000000000000000000) |
| `etw:e62b248d:1284` | process event monitoring | short-lived process event: WINRAR.EXE (pid 1284; MD5=51F6A6E10DCB9452F7357AA7AEF19BB1,SHA256=AB727AEC2418A942A1ADF5295EFB9C676EEBA39D16F7C2443E3F873FE2DFCA14,IMPHASH=854045D722DB41742DAD5D3CC864718B) |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
