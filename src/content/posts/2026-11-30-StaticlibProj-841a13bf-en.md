---
title: "Malware Sample Analysis: StaticlibProj (PE · exe · 841a13bf)"
published: 2026-11-30
draft: false
description: "Malicious (low confidence): StaticlibProj · loader/dropper/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["StaticlibProj","loader","dropper","downloader","PE"]
family: "StaticlibProj"
behaviors: ["loader","dropper","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-StaticlibProj-841a13bf"
---

> [!WARNING]
> **Verdict: malicious** · Family **StaticlibProj** (doubtful) · Confidence **low**
> 
> This sample disguises itself as a Notepad++ PE shell; at runtime it drops sim.dll, ChatGPT.exe and 98BD.bat into the user's temporary directory and executes the batch file via cmd /c. The batch file plans to copy the payload to %APPDATA%\Microsoft\Runtime and then call the DLL export Str_int via rundll32. The embedded 64-bit DLL imports WinHTTP and CreateProcessA and contains a base64-hidden C2 domain tech1[.]help, the path /page.php and a hidden PowerShell command line, giving it delivery, stealthy execution and remote-control capability.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **StaticlibProj** · _doubtful_ |
| Confidence | **Low** |
| Behavior class | loader · dropper · downloader |
| Difficulty | medium |
| First seen | 2026-11-30 02:39:22 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguised as Notepad++ metadata</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Enumerate resources, decrypt embedded files</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drop three files to temp dir</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">cmd runs dropped batch file</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Move payload, dual launch</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d` |
| MD5 | _Not recorded_ |
| Size | 2,756,608 bytes (2.6 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**8** behaviors in total, each backed by evidence; **5** are statically obtainable and **3** were obtained through dynamic analysis.

### 1. Disguised as Notepad++ metadata

`T1036.005` · Confidence **High** · Dynamic

The version information resource is forged as ProductName/FileDescription/OriginalFilename="Notepad ++", CompanyName="Tefch Zone Ltd", FileVersion=2.0.0; the same disguise information also appears in process-creation telemetry, showing a clear intent to spoof the file name and description.

> **Evidence**: version resource strings located in .rsrc; dynamic process-creation event Description=Notepad ++, Company=Tefch Zone Ltd
> 
> **Source**: `ref:9dcb224fd5` · `ref:c5848cb0d1`

### 2. Enumerate resources and decrypt embedded files

`T1140` · Confidence **High** · Static

The program enumerates embedded resources as RCDATA(type=10), reads them one by one, decrypts them with RC4 and performs zlib inflate when necessary, using the result as the content of the file to be dropped; the decryption function is a standard RC4 KSA/PRGA.

> **Evidence**: 0x402664 LoadResource/SizeofResource; 0x4026c7 iterates resources and calls 0x4011ef(RC4); 0x4011ef contains a 256-byte KSA and PRGA swap
> 
> **Source**: `ev-000016` · `ev-000014` · `ev-000017`

### 3. Drop three files to the temp directory

`T1105` · Confidence **High** · Dynamic

During the run the sample process creates three files, %TEMP%\984D.tmp\sim.dll, %TEMP%\984D.tmp\ChatGPT.exe and %TEMP%\984D.tmp\987D.tmp\98BD.bat; the file names and script content come from embedded resources.

> **Evidence**: file-creation telemetry: ProcessId 2776 → TargetFilename ...\984D.tmp\sim.dll / ChatGPT.exe / 987D.tmp\98BD.bat
> 
> **Source**: `ref:c5848cb0d1` · `ev-000026`

### 4. cmd executes the dropped batch file

`T1059.003` · Confidence **High** · Dynamic

The sample creates a cmd.exe child process with a command line like "C:\Windows\sysnative\cmd" /c "...\984D.tmp\987D.tmp\98BD.bat <original sample path>", handing execution to the dropped batch file.

> **Evidence**: process-creation telemetry: PID 716 cmd.exe /c ...\98BD.bat ...; the same command line is kept in memory
> 
> **Source**: `ref:c5848cb0d1` · `ev-000026`

### 5. Move payload and dual launch

`T1218.011` · Confidence **High** · Static

The batch file copies sim.dll and ChatGPT.exe to %APPDATA%\Microsoft\Runtime, then runs start ChatGPT.exe and calls the sim.dll export Str_int via rundll32.exe, forming a "normal program + side-loaded DLL" launch combination.

> **Evidence**: plaintext 98BD.bat recovered from the memory dump: copy sim.dll/ChatGPT.exe → start ChatGPT.exe / start rundll32.exe "%EXTRACT_PATH%\sim.dll",Str_int
> 
> **Source**: `ev-000026`

### 6. WinHTTP callback to C2

`T1071.001` · Confidence **High** · Static

The payload DLL connects to tech1[.]help via WinHTTP, requests /page.php, and carries the host name/user name and other information in the query string via the ?tynor= parameter, used to retrieve follow-up commands or payloads.

> **Evidence**: base64 in sim.dll .rdata "dGVjaDEuaGVscA=="→tech1[.]help, "L3BhZ2UucGhw"→/page.php, "?tynor="; imports WinHttpConnect/OpenRequest/SendRequest/ReadData
> 
> **Source**: `ev-000025` · `ev-000027`

### 7. Hidden PowerShell execution

`T1059.001` · Confidence **Medium** · Static

The DLL embeds a base64-hidden command prefix powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command and executes it with CreateProcessA, running the content returned by the server as commands.

> **Evidence**: base64 in sim.dll→"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command"; CreateProcessA call chain in Str_int
> 
> **Source**: `ev-000025` · `ev-000027`

### 8. Delay 5/3 minutes before coming online

`T1497.003` · Confidence **High** · Static

The DLL first sleeps Sleep(300000) ms, and only after a subsequent Sleep(180000) ms collects the computer name/user name and calls back, lengthening the analysis window and evading short-term sandbox monitoring.

> **Evidence**: Str_int decompiled: Sleep(300000); then a Sleep(180000) loop, followed by GetComputerNameA/GetUserNameA
> 
> **Source**: `ev-000025`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; under the isolated analysis network no successful connection or session was observed, so the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://tech1[.]help/page[.]php` | 80 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `%TEMP%\984D.tmp\sim.dll`
- `%TEMP%\984D.tmp\ChatGPT.exe`
- `%TEMP%\984D.tmp\987D.tmp\98BD.bat`
- `%APPDATA%\Microsoft\Runtime\sim.dll`
- `%APPDATA%\Microsoft\Runtime\ChatGPT.exe`
- `C:\Users\lalu\Desktop\C++ Code\StaticlibProj_6Min_2hours - Copy\x64\Release\StaticlibProj.pdb`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `tech1[.]help` | Yes | Static |
| `c2_port` | `80` | No | Static |
| `c2_uri` | `/page.php` | Yes | Static |
| `c2_query_key` | `?tynor=` | No | Static |
| `user_agent` | `-` | No | Static |
| `dll_export` | `Str_int` | Yes | Dynamic |
| `install_path` | `%APPDATA%\Microsoft\Runtime` | Yes | Static |
| `launch_command` | `rundll32.exe "%EXTRACT_PATH%\sim.dll",Str_int` | Yes | Static |
| `beacon_delay_ms` | `300000 (first) / 180000 (subsequent)` | No | Static |
| `exec_chain` | `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command` | Yes | Static |
| `resource_protection` | `RCDATA(type 10) + RC4 + zlib inflate` | No | Static |

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not assert that the sample has data-theft or ransomware behavior: no browser credential, wallet or file-encryption operations were observed.
- Do not assert that persistence was established: no registry Run key, service or scheduled-task writes were observed, and the batch file's copy to %APPDATA% did not actually land on disk in this run either.
- Do not assert that the C2 actually communicated or downloaded successfully: neither network monitoring nor system telemetry shows any DNS/HTTP request to tech1[.]help.
- Do not assert the purpose or safety of ChatGPT.exe: it is only known to be dropped to the temp directory and referenced by the batch file; its content was not obtained.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `2aff9d5319ffcbac4173465d1e67fea3707c7210dd8045c24d25fd46c412a9c4`) |

**Limitations and pending verification**

1. The payload DLL was reconstructed from a process memory dump; missing page boundaries left the first 6 bytes of the DOS header incomplete, so they were filled in per a standard DOS header; its functional conclusions are based on disassembly and have not been verified by independent execution.
2. In the sandbox only the file drops and the cmd launch were observed; no rundll32 or ChatGPT.exe process appeared, so the C2 port, HTTP method and downloaded content were not dynamically confirmed.
3. The C2 port is recorded as HTTP default 80; it may actually use HTTPS or another port and needs dynamic verification.
4. The roughly 2.57 MB encrypted RCDATA resource corresponding to ChatGPT.exe could not be decrypted (the resource RC4 key is generated by the stub at runtime); its nature is unconfirmed.
5. Some system telemetry event texts are truncated and only the command-line prefix is visible; the batch file content in the memory dump is a static recovery result.
6. The sample's version information contradicts the "PKCert analyst … authorised testing" decoy string, so its origin or authorization nature cannot be determined from it.

## Evidence Index

<details>
<summary>Expand 18 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1/imphash and file size |
| `ref:76f6b006ba` | PE structure parsing | PE32 i386 GUI program, 5 sections, .rsrc 2.67MB high entropy, entry RVA 0x1000 |
| `ref:864281476f` | Import table parsing | Imports EnumResourceTypesW/EnumResourceNamesW/FindResourceW/LoadResource/GetTempFileNameW/CreateProcessW/SHGetKnownFolderPath and others |
| `ev-000009` | String extraction | Strings include InputRequester, inflate 1.2.11, Downloads\, sysnative and others |
| `ref:9dcb224fd5` | decompile.symbols | Version info disguised as Notepad ++ / Tefch Zone Ltd / 2.0.0 |
| `ev-000013` | decompile.function | 0x40196c generates multiple temp file names (GetTempFileNameW/PathRenameExtensionW) |
| `ev-000014` | decompile.function | 0x4026c7 walks the resource table item by item with FindResourceW(type 10), decrypts, writes files and optionally executes |
| `ev-000015` | decompile.function | 0x401511 parses the embedded config/entry table (b2e key) |
| `ev-000016` | decompile.function | 0x4011ef standard RC4 KSA/PRGA, used for resource decryption |
| `ev-000017` | decompile.function | 0x402664 LoadResource/SizeofResource copies the resource to the heap |
| `ev-000019` | decompile.function | 0x401ba0 LoadLibraryExW + EnumResourceTypesW enumerates resource names |
| `ev-000025` | decompile.function | sim.dll Str_int: base64 tech1[.]help / page.php, Sleep 300s/180s, GetComputerNameA/GetUserNameA, WinHTTP, CreateProcessA |
| `ev-000027` | evidence.record | Rebuilds sim.dll from the memory dump (sha256 2aff9d…), including C2, query key, PDB path and decoy string |
| `ev-000026` | evidence.record | Plaintext 98BD.bat in the memory dump: copies sim.dll/ChatGPT.exe to %APPDATA%\Microsoft\Runtime and dual-launches |
| `ref:61edf37079` | Dynamic analysis platform | Real dynamic detonation: sample process alive, 6 memory dumps generated, no new child-process candidate seen |
| `ref:a8aa0dd6d9` | dyn.run | Emulation only advanced to CRT initialization (LoadLibraryW/GetProcAddress) and produced no file/network behavior |
| `telemetry:841a13bf` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 115; ETW short-lived process events 1; filtered tool/system noise 22 |
| `etw:841a13bf:2776` | Process event monitoring | Short-lived process event: 841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d.exe (pid 2776; MD5=8668D72CCED67886005DF07520AEB2C3,SHA256=841A13BF83CC45EAAA0D090F8F699E494E357F936B156D4CA66381D625C4FE8D,IMPHASH=2C5F2513605E48F2D8EA5440A870CB9E) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
