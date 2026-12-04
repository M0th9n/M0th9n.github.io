---
title: "Malware Sample Analysis: Janet/LuaJIT Donut Loader (other · bat · 983995d1)"
listTitle: "Janet/LuaJIT Donut 加载器 · 983995d1"
published: 2026-12-03
draft: false
description: "Malicious (medium confidence): Janet/LuaJIT Donut Loader · loader/dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Janet/LuaJIT Donut 加载器", "loader", "dropper", "Script"]
family: "Janet/LuaJIT Donut 加载器"
behaviors: ["loader", "dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Script host dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-Janet-LuaJIT-Donut-加载器-983995d1"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Janet/LuaJIT Donut Loader** (doubtful) · Confidence **Medium**
> 
> Aliases: JanetLoader, LuaJIT FFI loader, Donut loader
> 
> After deobfuscation the batch script reveals a complete malicious loading chain: it self-copies to %APPDATA%\SystemUpdate\SystemUpdate.bat, writes HKCU\Environment\UserInitMprLogonScript for logon autostart, then relaunches itself hidden via a temporary VBS; it then extracts three base64 segments from the script body, drops the Janet interpreter, a Janet script and a LuaJIT library disguised as chrome_elf.dll, and finally decrypts and executes a Donut-style .NET loader in memory. The dynamic sandbox actually observed file drops, registry writes and the hidden cscript relaunch, and static and dynamic evidence are consistent.

## Overview

| Item | Content |
|:--|:--|
| Family | **Janet/LuaJIT Donut Loader** · aliases JanetLoader, LuaJIT FFI loader, Donut loader · _doubtful_ |
| Confidence | **Medium** |
| Behaviors | loader · dropper |
| Difficulty | medium |
| First seen | 2026-12-03 09:00:55 |
| Analysis method | Script host dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/983995d1244705e312ad774a2fb716eba45adb33bc9e8b33468a086b9df69b7c/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-copy to AppData</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Logon script persistence</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Hidden VBS self-relaunch</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Extract three embedded blobs</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Drop disguised LuaJIT library</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `983995d1244705e312ad774a2fb716eba45adb33bc9e8b33468a086b9df69b7c` |
| MD5 | _Not recorded_ |
| Size | 2,211,827 bytes (2.1 MB) |
| Type | other · `bat` |
| TLSH | `T1BFA5C03A8E6B69F91DAC2F4281083D064D1C174703625097FBD054F86FB9E766F2E8B9` |

## Behavior Analysis

There are **9** behaviors in total, each backed by evidence; **6** are statically available and **3** were obtained through dynamic analysis.

### 1. Self-copy to AppData

`T1036.005` · Confidence **High** · Dynamic

The script creates the %APPDATA%\SystemUpdate directory and copies itself as SystemUpdate.bat; the sandbox timeline records the actual creation of this file.

> **Evidence**: dynamic timeline 20:09:37.149 file creation C:\Users\analyst\AppData\Roaming\SystemUpdate\SystemUpdate.bat; script set DEST_DIR=%APPDATA%\SystemUpdate / copy /y "%~f0" "%DEST_PATH%"
> 
> **Sources**: `ref:420fbc85c6` · `ref:efb0a13b79`

### 2. Logon script persistence

`T1037.001` · Confidence **High** · Dynamic

Sets HKCU\Environment\UserInitMprLogonScript to the dropped copy's path via reg add, so it executes automatically at logon.

> **Evidence**: dynamic timeline 20:09:37.560 reg.exe add "HKCU\Environment" /v UserInitMprLogonScript /d "C:\Users\analyst\AppData\Roaming\SystemUpdate\SystemUpdate.bat"; registry event Details same value
> 
> **Sources**: `ref:420fbc85c6` · `ref:efb0a13b79`

### 3. Hidden VBS self-relaunch

`T1059.005` · Confidence **High** · Dynamic

On the first-run branch it writes %TEMP%\~run.vbs containing WScript.Shell.Run "cmd /c ""%~f0"" hidden",0,False, and executes it with cscript //nologo to relaunch the script in a hidden window.

> **Evidence**: dynamic timeline 20:09:37.665 creates ~run.vbs, 20:09:37.704 launches cscript.exe //nologo ...\~run.vbs; script echo CreateObject("WScript.Shell").Run ...
> 
> **Sources**: `ref:420fbc85c6` · `ref:efb0a13b79`

### 4. Extract three embedded blobs

`T1140` · Confidence **High** · Static

Uses the :ExtractData subroutine with for /f to extract three base64 segments from the script itself by the BEGIN_F1/END_F1, F2 and F3 markers, and decodes them with certutil -decode or PowerShell FromBase64String.

> **Evidence**: deobfuscated script lines 37/43/49 call :ExtractData ...; line 38 certutil -decode, line 40 PowerShell [Convert]::FromBase64String
> 
> **Sources**: `ref:efb0a13b79`

### 5. Drop disguised LuaJIT library

`T1036.005` · Confidence **High** · Static

F3 decompresses to chrome_elf.dll and vcruntime140.dll; the former's export-table DLL name is LuaJIT.dll, a disguise that borrows a Chrome component name, reserved for later FFI calls.

> **Evidence**: chrome_elf.dll exports dll_name=LuaJIT.dll, 325 lua_* exports; ZIP entry chrome_elf.dll 815616B
> 
> **Sources**: `ref:9f26d01a4f` · `ref:efb0a13b79`

### 6. Execute the script with Janet

`T1059` · Confidence **High** · Static

The randomly named .EXE is actually janet.exe (436 janet_* symbols exported); the script uses this interpreter to execute the same-directory .ini (actually Janet source code), and the interpreter reads the file path passed on the command line.

> **Evidence**: janet.exe export table dll_name=janet.exe, count=436; script tail "%MY_ZIP%" "%OUT1%" passes the ini path
> 
> **Sources**: `ref:e245837a64` · `ref:cf77f61daf` · `ref:efb0a13b79`

### 7. Decrypt the Donut loader

`T1055` · Confidence **High** · Static

The Janet script binds luaL_newstate/luaL_loadstring/luaL_pcall via ffi/context "chrome_elf.dll" and runs the embedded Lua; the Lua decrypts 92784 bytes of shellcode with a 3-byte rolling XOR (18,52,86), then calls VirtualAlloc(RWX) and invokes it through a function pointer.

> **Evidence**: F2 first 7 lines ffi/defbind; in Lua embedded_base64 and y={18;52,86}, t.C.VirtualAlloc(nil,D,0x3000,0x40), t.cast("void __stdcall*(void)",P)
> 
> **Sources**: `ref:efb0a13b79` · `ref:9f26d01a4f`

### 8. Execute the .NET payload in memory

`T1620` · Confidence **Medium** · Static

The decrypted payload carries an 'ole32;oleaut32;wininet;mscoree;shell32' module table and CLR version v4.0.30319, plus BYTE*/SIZE_T/VirtualAlloc type-resolution strings; it is a Donut-style in-memory reflective loader used to load .NET assemblies inside the process.

> **Evidence**: module-table string at shellcode offset 0x249; the same region contains 'v4.0.30319' and type names such as 'PVOID'/'uintptr_t'/'ULONG[1]'
> 
> **Sources**: `ref:efb0a13b79`

### 9. Clean up temporary files

`T1070.004` · Confidence **Medium** · Static

After decoding and execution the script deletes temp1/temp2/temp3 and the .zip, and uses start /b cmd /c "ping -n 4 127.0.0[.]1 & del ..." to delete the ini file after a delay.

> **Evidence**: script del /f /q "%TEMP_DIR%\temp*.txt" and start "" /b cmd /c "ping -n 4 127.0.0[.]1 >nul & del /f /q ""%OUT1%"""
> 
> **Sources**: `ref:efb0a13b79`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%APPDATA%\SystemUpdate\SystemUpdate.bat` (context)
- `%TEMP%\~run.vbs` (high confidence)
- `%TEMP%\temp1.txt` (high confidence)
- `%TEMP%\temp2.txt` (high confidence)
- `%TEMP%\temp3.txt` (high confidence)
- `%TEMP%\<20 random uppercase letters>.EXE` (high confidence)
- `%TEMP%\<20 random uppercase letters>.ini` (high confidence)
- `%TEMP%\<20 random uppercase letters>.zip` (high confidence)

**Registry**

- `HKCU\Environment\UserInitMprLogonScript` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `install_path` | `%APPDATA%\SystemUpdate\SystemUpdate.bat` | yes | dynamic |
| `persistence_registry` | `HKCU\Environment\UserInitMprLogonScript = %APPDATA%\SystemUpdate\SystemUpdate.bat` | yes | dynamic |
| `loader_executable` | `janet.exe (sha256 3b6dc3deb0255964c04831fbd1008cf79f230c304b32d9f830a0a083224aeb54)` | yes | static |
| `sidecar_library` | `chrome_elf.dll = LuaJIT.dll (sha256 recorded in provenance)` | yes | static |
| `encryption_algo` | `the embedded Lua payload uses a 3-byte rolling XOR, key = 18,52,86` | yes | static |
| `payload_loader` | `Donut-style shellcode, CLR v4.0.30319, modules ole32;oleaut32;wininet;mscoree;shell32` | yes | static |
| `c2_hosts` | `-` | yes | static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes of `%TEMP%\~run.vbs`, `%TEMP%\temp1.txt`, `%TEMP%\temp2.txt` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence check**: inspect the registry `HKCU\Environment\UserInitMprLogonScript` and compare it against the host's service/scheduled-task baseline.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- It cannot be classified as ransomware/wiper: the final .NET payload was not decrypted, and no file encryption or destruction behavior occurred during the observation window.
- It cannot be claimed that a confirmed C2 or outbound connection exists: network monitoring shows no requests or sessions from the sample process, only background system update traffic.
- It should not be called a fileless attack: files such as SystemUpdate.bat, ~run.vbs, chrome_elf.dll and vcruntime140.dll were actually dropped to disk.
- janet.exe or chrome_elf.dll should not be treated as malicious build artifacts: both are legitimate runtimes (Janet / LuaJIT); the maliciousness lies in renaming them and using them to load an encrypted payload.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Script host dynamic analysis + static decompilation |
| Unpacking | Yes |

**Limitations and pending verification**

1. Embedded-data extraction processes the 2.21MB script line by line with for /f and is very slow; the observation window remained at this stage, so actual execution of janet.exe/LuaJIT/shellcode was not observed.
2. The final .NET assembly is still encapsulated in a Donut encrypted instance and no plaintext was obtained, so its specific functionality (stealer, RAT or other) cannot be confirmed.
3. Network monitoring shows no DNS/HTTP/TCP sessions from the sample process; the C2 address cannot be confirmed, and c2_hosts in the configuration is left empty.
4. No Defender/AMSI alerts were recorded in security-product telemetry, so the detection outcome cannot be judged from it.
5. The family name is based on the loader's technical characteristics; due to the lack of the final payload and vendor-naming corroboration, family.uncertain is true.

## Evidence Index

<details>
<summary>Expand 7 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:cf77f61daf` | sample triage | f1.exe triage: sha256 3b6dc3de…, 6 sections, no packing signals, 436 exports |
| `ref:9858e7ebbb` | import-table parsing | f1.exe imports 15 DLLs/230 symbols, including VirtualAlloc/VirtualProtect/LoadLibraryA/CreateProcessA |
| `ref:e245837a64` | pe.exports | f1.exe export-table DLL name is janet.exe, 436 janet_* symbols, confirming the Janet runtime |
| `ref:9f26d01a4f` | pe.exports | chrome_elf.dll export-table DLL name is LuaJIT.dll, containing 325 exports such as luaL_newstate/luaL_loadstring/luaL_pcall |
| `ref:420fbc85c6` | dynamic analysis platform | real sandbox detonation of the cmd /c sample: timeline contains SystemUpdate.bat creation, reg add UserInitMprLogonScript, ~run.vbs and the hidden cscript relaunch |
| `ref:efb0a13b79` | evidence.record | scripted deobfuscation and three base64 decodes: yields janet.exe/Janet script/LuaJIT ZIP; XOR(18,52,86) decrypts a 92784B Donut payload and its hashes |
| `telemetry:983995d1` | dynamic telemetry | dynamic telemetry recorded: monitoring component registry events 1; monitoring component process/file events 111; tool/system noise filtered 22 |

</details>

---

_This report's sample is not public; IOCs are defanged and are for security research only._
