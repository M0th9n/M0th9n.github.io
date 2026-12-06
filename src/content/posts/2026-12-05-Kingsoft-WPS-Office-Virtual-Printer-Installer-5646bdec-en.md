---
title: "Malware Sample Analysis: Kingsoft WPS Office Virtual Printer Installer (PE · exe · 5646bdec)"
listTitle: "Kingsoft WPS Office Virtual Printer Installer · 5646bdec"
published: 2026-12-05
draft: false
description: "Benign (high confidence): Kingsoft WPS Office Virtual Printer Installer · benign · difficulty easy · dynamic sandbox + static decompilation"
tags: ["Kingsoft WPS Office Virtual Printer Installer", "PE"]
family: "Kingsoft WPS Office Virtual Printer Installer"
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-05-Kingsoft-WPS-Office-Virtual-Printer-Installer-5646bdec"
---

> [!NOTE]
> **Verdict: Benign** · Family **Kingsoft WPS Office Virtual Printer Installer** · Confidence **High**
> 
> Aliases: WPS Office virtual printer installation component, kvpins64.exe, Kvpins
> 
> The sample is kvpins64.exe, the virtual printer install/uninstall component of Kingsoft WPS Office: its version resource declares the company as Zhuhai Kingsoft Office Software and the product as WPS Office, and its Authenticode signature verifies as valid with a DigiCert timestamp; decompilation shows the command line accepts only /i, /u, /f, self-elevates via runas when not administrator, then starts the Print Spooler, copies driver files, calls AddPrinterDriverW/AddPrinterW to create the virtual printer, and copies or deletes kvpet.exe through an embedded VBScript. No network outbound, process injection, persistence autostart, or data theft logic was found. Dynamic execution only showed loader initialization, with no malicious behavior.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Kingsoft WPS Office Virtual Printer Installer** · Aliases WPS Office virtual printer installation component, kvpins64.exe, Kvpins |
| Confidence | **High** |
| Behaviors | benign |
| Difficulty | easy |
| First seen | 2026-12-04 23:34:31 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Execute embedded VBScript</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Copy driver files to print directory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Register virtual printer driver</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Create virtual printer</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Runtime only completes loading</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic observation</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568` |
| MD5 | _Not recorded_ |
| Size | 361,976 bytes (353.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `414fa1b73bd09571e84d9fcc476f07e6` |
| TLSH | `T19E74AE56B3A81CE9E837C1388D529A16E7B27C510720D7DF1364876AAF736E0AD3DB10` |
| Compile time | 2026-04-23 05:11:53 UTC |
| Digital signature | Contains signature table (unverified) |
| Highest section entropy | 7.63 (`.data`) · **high entropy** |
| PDB path | `H:\pub_18tol\master_kso_v12\Build\Release_x64\WPSOffice\office6\kvprinter\kvpins64.pdb` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **7** are obtainable statically and **2** were obtained through dynamic analysis.

### 1. Execute embedded VBScript

`T1059.005` · Confidence **High** · Static

Executes the embedded VBScript through the statically imported kvpvbsext64.dll!ScriptInterpreter::RunScript; the Install function copies kvpet.exe to the driver directory, and the Uninstall function deletes that file.

> **Evidence**: embedded script strings at off 0x2a793 (Function Install) and off 0x2a8c8 (Function Uninstall); import table iat_rva 0x2b400 points to kvpvbsext64.dll!RunScript; UninstallRoutine @0x140009440 calls FUN_140001220 to execute the script.
> 
> **Source**: `ref:8a2db14cd5` · `ref:b2a85a1e49` · `ref:2d140bdb26`

### 2. Copy driver files to print directory

`T1543` · Confidence **High** · Static

FUN_140005c40 copies driver-related files to the Spooler driver directory, covering both x64 and w32x86 branches and handling retries after target files are in use.

> **Evidence**: FUN_140005c40 @0x140005c40 calls CopyFileW; driver directory strings at off 0x29c60 (spool\DRIVERS\x64) and off 0x29c88 (spool\DRIVERS\w32x86).
> 
> **Source**: `ref:0d2013fd17` · `ref:b2a85a1e49` · `ref:a78579a2b7`

### 3. Register virtual printer driver

`T1543` · Confidence **High** · Static

After building PRINTER_INFO/DRIVER_INFO data, calls AddPrinterDriverW to register the WinPrint driver with the Print Spooler.

> **Evidence**: the AddPrinterDriverW call inside FUN_140005c40 is at 0x14000604b; WINSPOOL.DRV delayed imports include AddPrinterDriverW/GetPrinterDriverDirectoryW.
> 
> **Source**: `ref:0d2013fd17` · `ref:a78579a2b7`

### 4. Create virtual printer

`T1543` · Confidence **High** · Static

FUN_140006160 assembles PRINTER_INFO_2W and calls AddPrinterW to create a virtual printer with data type NT EMF 1.006 and print processor WinPrint; if it already exists, error code 0x70a is returned.

> **Evidence**: FUN_140006160 @0x140006160 contains L"NT EMF 1.006", L"WinPrint", and the AddPrinterW call (0x14000645b).
> 
> **Source**: `ref:4599d75c8c` · `ref:a78579a2b7`

### 5. Start print spooler service

`T1543.003` · Confidence **High** · Static

Queries and starts the Spooler service through OpenSCManagerW/OpenServiceW/StartServiceW, then enumerates existing printers to determine whether the printer is already installed.

> **Evidence**: at the start of UninstallRoutine, FUN_1400031f0 is called to start the print service; ADVAPI32 OpenServiceW/StartServiceW cross-references are at 0x3244–0x3323.
> 
> **Source**: `ref:8a2db14cd5` · `ref:a78579a2b7`

### 6. Write Kingsoft print configuration

`T1112` · Confidence **High** · Static

Writes installation state values such as virtualprinterversion and installresult to HKLM\SOFTWARE\Kingsoft\Kvp\<product>.

> **Evidence**: registry path string at off 0x29ce0; RegCreateKeyExW/RegSetValueExW cross-references at 0xeabf, 0xc0a5–0xc313; value names virtualprinterversion/installresult at off 0x2b210/0x2b228.
> 
> **Source**: `ref:b2a85a1e49` · `ref:a78579a2b7`

### 7. Administrator privilege self-elevation

`T1548.002` · Confidence **High** · Static

The command line accepts /i, /u, /f; it first uses AllocateAndInitializeSid and CheckTokenMembership to determine Administrators group membership, and when not administrator relaunches itself with ShellExecuteExW + lpVerb="runas" and waits for the exit code.

> **Evidence**: FUN_140009460 @0x140009460: AllocateAndInitializeSid(0x20,0x220), CheckTokenMembership, ShellExecuteExW("runas"), WaitForSingleObject.
> 
> **Source**: `ref:2c5fba2e52` · `ref:2d140bdb26`

### 8. Runtime only completes loading

`T1204.002` · Confidence **High** · Dynamic

In the isolated environment, the process starts with a new PID and loads only five modules: itself, ntdll, kernel32, KERNELBASE, and apphelp; kvpvbsext64.dll is not loaded, no child processes are spawned, and memory scanning found no injection, IAT hooks, or tampering.

> **Evidence**: the dynamic timeline records candidate PID 8136; the memory scan summary shows Total suspicious 0, Hooked 0, Implanted 0; the module list contains only 5 entries.
> 
> **Source**: `ref:374a168e43` · `ref:eafec03f79`

### 9. No network outbound at runtime

`T1071` · Confidence **High** · Dynamic

The network monitoring log contains no connection records for the sample PID or sample hash, and the sample itself issued no DNS/HTTP/TCP requests; all traffic in the log comes from system processes such as Windows Update and Edge.

> **Evidence**: the match count for 8136 and the sample hash in the network monitoring log is 0; process events include only startup and two memory dumps, with no sample network activity.
> 
> **Source**: `ref:374a168e43` · `ref:eafec03f79`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason in "Analysis Method and Limitations" at the end).
:::

### Host

> Auto-grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Dropped paths**

- `%WINDIR%\System32\spool\drivers\x64\3\kvpet<product_postfix>.exe` (high confidence)
- `%WINDIR%\System32\spool\drivers\x64\3\kvpdrv.dll` (high confidence)
- `%WINDIR%\System32\spool\drivers\x64\3\kvpui.dll` (high confidence)

**Registry**

- `HKLM\SOFTWARE\Kingsoft\Kvp\<product>` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print\Printers\<printer>` (high confidence)

**Services**

- `Spooler` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `install_path` | `%WINDIR%\System32\spool\drivers\x64\3` | Yes | Static |
| `driver_files` | `kvpdrv.dll, kvpui.dll, kvpet.exe` | Yes | Static |
| `script_engine` | `kvpvbsext64.dll (ScriptInterpreter::RunScript)` | Yes | Static |
| `registry_key` | `HKLM\SOFTWARE\Kingsoft\Kvp\<product>` | No | Static |
| `printer_datatype` | `NT EMF 1.006 / WinPrint` | No | Static |
| `command_line` | `/i install, /u uninstall, /f force; relaunch itself with runas when not administrator` | No | Static |
| `encryption_algo` | `none` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes and parent process chains of `%WINDIR%\System32\spool\drivers\x64\3\kvpet<product_postfix>.exe`, `%WINDIR%\System32\spool\drivers\x64\3\kvpdrv.dll`, and `%WINDIR%\System32\spool\drivers\x64\3\kvpui.dll` to determine whether they are sample drop or persistence locations.
- **Persistence check**: check registry `HKLM\SOFTWARE\Kingsoft\Kvp\<product>` and `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print\Printers\<printer>`; service `Spooler`, and compare with the host's service/scheduled task baseline.

> The above is a draft of handling recommendations based on the evidence in this report; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not judge it as a malicious driver dropper merely because of the .data section entropy of 7.634 or the presence of AddPrinterDriverW/AddPrinterW; that section is actually an embedded GIF89a image, and the related APIs are used to install the WPS virtual printer.
- Do not judge the RunScript of kvpvbsext64.dll and the embedded VBScript as a script trojan; the script only copies and deletes kvpet.exe.
- Do not regard the signing subject Kingsoft as signature theft or a white-plus-black sample; the signature verifies as Valid, the certificate chain reaches DigiCert, and it includes a timestamp.
- Do not attribute the Windows Update/Edge traffic in the network monitoring log to the sample; the log contains neither the sample PID nor its hash.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and To Be Verified**

1. The isolated environment lacks the kvpvbsext64.dll, kvpet.exe, and driver files that sit alongside WPS, so the sample stopped at the loader stage, and the AddPrinterDriverW/AddPrinterW and VBScript installation flow could not be reproduced.
2. Installation side effects such as actual printer creation, registry writes, or service starts were not observed; the related behaviors are derived from decompilation and string cross-references and are marked static.
3. The signature and behavior of the driver binaries themselves were not verified; this report covers only the current executable and does not include the external drivers and script components it copies/loads.
4. The embedded GIF image causes the elevated .data section entropy; encrypted payloads cannot be inferred from it.
5. The ATT&CK IDs describe generic installation and execution patterns and do not indicate malicious intent by the sample.

## Evidence Index

<details>
<summary>Expand 22 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568, md5=ce9ae6eb53bedb8e6457f404e574b1cd |
| `ev-000002` | scan.imphash | imphash=414fa1b73bd09571e84d9fcc476f07e6 |
| `ev-000003` | scan.rich | Rich header with 16 MSVC toolchain records, richhash=19479e9b883e78c3931847029cab89c7 |
| `ev-000006` | scan.entropy | .data section entropy 7.634 (high); later parsing confirmed it as an embedded GIF89a image |
| `ev-000015` | decompile.function | Decompiled UninstallRoutine @0x140009440: starts the print service, enumerates/deletes printers and drivers, deletes ports, runs the uninstall script |
| `ev-000016` | decompile.function | Decompiled FUN_140005c40 @0x140005c40: copies driver files and calls AddPrinterDriverW |
| `ev-000017` | decompile.function | Decompiled FUN_140006160 @0x140006160: calls AddPrinterW with NT EMF 1.006/WinPrint to create the virtual printer |
| `ev-000018` | decompile.function | Decompiled FUN_140009460 @0x140009460: parses /i, /u, /f, checks the administrators group, and self-elevates with runas when not administrator |
| `ev-000019` | decompile.function | Decompiled FUN_14000f710 @0x14000f710: launches an external program with the Open verb and waits for the exit code |
| `ev-000020` | evidence.record | Parsed the version resource, PDB, embedded VBScript, and .data GIF89a start marker |
| `ev-000021` | evidence.record | Parsed the dynamic timeline and memory/network artifacts: PID 8136, 5 modules, suspicious=0, no child processes, no sample network records |
| `ev-000022` | evidence.record | capstone import thunk cross-references: WINSPOOL/ADVAPI32 print and registry calls, no network or injection APIs |
| `34ae3a9d2b` | PE structure parsing | PE64 GUI executable, 8 sections, entry 0x1564c, 1 export, 2 imported DLLs, no structural anomalies |
| `2d140bdb26` | Import table parsing | Statically imports kvpvbsext64.dll!ScriptInterpreter::RunScript and 127 KERNEL32 functions; delayed imports WINSPOOL/ADVAPI32/SHELL32, etc. |
| `1d18c10aa5` | pe.exports | Export UninstallRoutine (ordinal 1, RVA 0x9440), DLL name kvpins64.exe |
| `ae3b493989` | String extraction | 1753 ASCII / 486 UTF16 strings; hits are only alphabet sequences, not flags |
| `e673b2ddd3` | Cryptographic constant identification | No AES/SHA/MD5/TEA/CRC/base64 constants found |
| `fcf01657c0` | dyn.run | Emulation only performed CRT initialization and gdiplus loading, with no file/network/registry behavior |
| `0395cddfd9` | authenticode | Get-AuthenticodeSignature: Status=Valid, signer Zhuhai Kingsoft Office Software Co., Ltd., issuer DigiCert, timestamped certificate |
| `eafec03f79` | Dynamic analysis platform | Dynamic timeline: PID 8136 started, no child processes; two memory dump rounds completed; no hollows; rolled back |
| `telemetry:5646bdec` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 110; ETW short-lived process events 1; tool/system noise filtered 24 |
| `etw:5646bdec:8136` | Process event monitoring | Short-lived process event: 5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568.exe (pid 8136; MD5=CE9AE6EB53BEDB8E6457F404E574B1CD,SHA256=5646BDECEE120F0A84B53BA7DE1657559EA033FD74BF00116F41DF72DDC08568,IMPHASH=414FA1B73BD09571E84D9FCC476F07E6) |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
