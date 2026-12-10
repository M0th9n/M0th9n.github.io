---
title: "Malware Sample Analysis: Unknown BITS-based MSI downloader (other · msi · 79ebfe54)"
listTitle: "dropper/downloader · 79ebfe54"
published: 2026-12-09
draft: false
description: "Malicious (low confidence): Unknown BITS-based MSI downloader · dropper/downloader · difficulty medium · static decompilation (dynamic execution produced no runtime behavior)"
tags: ["dropper", "downloader", "MSI"]
behaviors: ["dropper", "downloader"]
formats: ["MSI"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static decompilation (dynamic execution produced no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Unknown-BITS-based-MSI-downloader-79ebfe54"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unknown BITS-based MSI downloader** (uncertain) · Confidence **Low**
> 
> The MSI installer uses a custom action to drop and run Cons.exe; Cons.exe hides API calls through PEB traversal and export-name hashing, uses the BITS component (CLSID 4991d34b-80a1-4291-83b6-3328366b9097) to download MicrosoftUpdate.exe and msys-2.0.dll from hxxp://139[.]155[.]15[.]230:10004 into C:\Windows\Tasks, then launches the downloaded files via COM and generates a self-deleting batch file to clean up traces. Strings are XOR-encrypted byte by byte with a key derived from a custom PRNG, and all logic was directly confirmed by decompilation.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unknown BITS-based MSI downloader** · _uncertain_ |
| Confidence | **Low** |
| Behavior class | dropper · downloader |
| Difficulty | medium |
| First seen | 2026-12-09 14:49:47 |
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/79ebfe5431810ff1c8dd68e2fcb9b0d4a79da2b3b3425f2ac17847bdf42c0715/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">MSI launches payload after install</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Hash-resolved hidden APIs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decrypts embedded C2 config</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Probes for dropped payload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">BITS downloads payload in background</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1197</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `79ebfe5431810ff1c8dd68e2fcb9b0d4a79da2b3b3425f2ac17847bdf42c0715` |
| MD5 | _Not recorded_ |
| Size | 98,304 bytes (96.0 KB) |
| Type | other · `msi` |

## Behavioral Analysis

**8** behaviors in total, each backed by evidence, and all are statically available.

### 1. MSI launches payload after install

`T1218.007` · Confidence **High** · Static

The MSI's CustomAction LaunchApplication (Type 210, source = installed file ConsExeFile) executes after InstallFinalize with the condition NOT Installed AND LAUNCHAPP=1, meaning Cons.exe runs on first install.

> **Evidence**: MSI CustomAction table LaunchApplication=210/ConsExeFile; InstallExecuteSequence sequence number 6601
> 
> **Source**: `ref:5b2a82e043`

### 2. Hash-resolved hidden APIs

`T1027` · Confidence **High** · Static

Cons.exe does not rely on the import table for sensitive APIs; instead it walks the PEB's InLoadOrderModuleList, parses each module's export table and computes a custom hash over function names, taking the function address when it matches a constant (for example ExitProcess, FindFirstFileA, CoCreateInstance, CoUninitialize).

> **Evidence**: FUN_1400010a0 @0x1400010a0 PEB/Ldr traversal; FUN_140001000 @0x140001000 name hashing
> 
> **Source**: `ref:814867aeae` · `ref:7213d3dc90` · `ref:48fc01df40`

### 3. Decrypts embedded C2 configuration

`T1027` · Confidence **High** · Static

The program uses a 16-element constant array on the stack with a custom PRNG to XOR-decrypt word by word, recovering two download URLs, the drop directory and the command line: hxxp://139[.]155[.]15[.]230:10004/.../MicrosoftUpdate.exe, .../msys-2.0.dll, C:\Windows\Tasks.

> **Evidence**: main @0x140005760 calls FUN_140007460/74e0/7560; see the trace output for the decryption results
> 
> **Source**: `ref:59cd7d54f3` · `ref:9ca4dcfb38` · `ref:d85ac40eb5`

### 4. Probes for dropped payload

`T1083` · Confidence **High** · Static

Uses FindFirstFileA/FindNextFileA/FindClose to enumerate C:\Windows\Tasks\*, computes the same hash over file names, and exits immediately when two preset hashes match, considering the payload already present to avoid duplicate downloads.

> **Evidence**: FUN_140001450 @0x140001450; hashes 0x88dce94d/0x680699eb/0xf52d3a3f correspond to FindFirstFileA/FindNextFileA/FindClose
> 
> **Source**: `ref:da42235f78` · `ref:48fc01df40`

### 5. BITS downloads payload in background

`T1197` · Confidence **High** · Static

Creates a BITS job via CoCreateInstance(CLSID_BackgroundCopyManager, IID_IBackgroundCopyManager) with the display name BitsDownload, calls AddFile to download both URLs to C:\Windows\Tasks, then Resume and polls GetState until 6 (TRANSFERRED) before Complete.

> **Evidence**: FUN_140001a20 @0x140001a20; CLSID 4991d34b-80a1-4291-83b6-3328366b9097; embedded string BitsDownload
> 
> **Source**: `ref:9853f0710a` · `ref:9ca4dcfb38`

### 6. Masquerades as Microsoft update files

`T1036.005` · Confidence **High** · Static

The downloads are named MicrosoftUpdate.exe and msys-2.0.dll and land in the system tasks directory C:\Windows\Tasks, using a system directory and Microsoft-style file names to lower suspicion.

> **Evidence**: decrypted URL tail segments MicrosoftUpdate.exe / msys-2.0.dll; drop directory C:\Windows\Tasks
> 
> **Source**: `ref:9ca4dcfb38` · `ref:a5d825e5e3`

### 7. COM launches the downloaded payload

`T1204.002` · Confidence **Medium** · Static

After parsing the command line, it creates a ShellWindows object through the ole32-loaded and hash-resolved COM interface (CLSID 9ba05972-f6a8-11cf-a442-00a0c90a8f39 / IID 85cb6900-4d95-11cf-960c-0080c7f4ee85), finally launching the second-stage payload as "C:\Windows\Tasks\MicrosoftUpdate.exe" ConsoleApplication.

> **Evidence**: FUN_140004250 @0x140004250; CLSID/IID located at 0x140009b18/0x140009b08; the command line is decrypted at 0x14000660f and then invoked
> 
> **Source**: `ref:5476c25db5` · `ref:73b2758737` · `ref:a5d825e5e3`

### 8. Self-deleting script removes traces

`T1070.004` · Confidence **High** · Static

Decrypts shell32.dll- and delself.bat-related commands (@echo off, timeout /t 2 /nobreak >nul, del "...", del("%~f0")), writes the batch file to the temp directory and executes it via ShellExecute to delete its own file.

> **Evidence**: FUN_140004d20 @0x140004d20; FUN_140006e60/6ee0/7060/70e0/7160/71e0/7260/72e0/7360/73e0 decrypted strings
> 
> **Source**: `ref:ba23d90674` · `ref:5737ab4e45`


## IOC (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/MicrosoftUpdate.exe` | 10004 | download | Static | ⏳ Not observed |
| http | `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/msys-2.0.dll` | 10004 | download | Static | ⏳ Not observed |

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `C:\Windows\Tasks\MicrosoftUpdate.exe` (high confidence)
- `C:\Windows\Tasks\msys-2.0.dll` (high confidence)
- `%TEMP%\delself.bat` (high confidence)
- `C:\Program Files\YourCompany\Cons\Cons.exe` (high confidence)

**Registry**

- `HKCU\Software\YourCompany\Cons\InstallFolder` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `139.155.15[.]230` | Yes | Static |
| `c2_port` | `10004` | Yes | Static |
| `c2_uri` | `/qwoiruoiusafllqwrou/MicrosoftUpdate.exe;/qwoiruoiusafllqwrou/msys-2.0.dll` | Yes | Static |
| `download_path` | `C:\Windows\Tasks` | Yes | Static |
| `install_path` | `C:\Program Files\YourCompany\Cons\Cons.exe` | Yes | Static |
| `encryption_algo` | `Byte-wise XOR; the key is derived from a custom PRNG (seed ^ index*0x2c9277b5, obfuscated through 0x58a2d3eb, then high bits taken)` | Yes | Static |
| `launch_argument` | `ConsoleApplication` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/MicrosoftUpdate.exe`, `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/msys-2.0.dll` (port 10004); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writes of `C:\Windows\Tasks\MicrosoftUpdate.exe`, `C:\Windows\Tasks\msys-2.0.dll` and `%TEMP%\delself.bat` and their parent process chains to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: inspect registry `HKCU\Software\YourCompany\Cons\InstallFolder` and compare against the host's service/scheduled-task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not classify it as ransomware or an infostealer: decompilation shows no file encryption, browser credential/wallet reading, or keylogging logic.
- Do not claim that BITS downloads or a C2 session were actually observed in the dynamic sandbox: the dynamic channel timed out this time, no timeline or network logs were obtained, and all network items are statically recovered.
- Do not directly call routine MSI install items such as Registry/Shortcut entries a persistent backdoor: they are normal installer writes, and the real execution chain is LaunchApplication plus the downloaded payload.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Unpacking | No |

**Reason not reproduced**: the delay exceeded the observation window.

**Limitations and pending verification**

1. The dynamic sandbox trigger request timed out (-32001), and artifact collection then hit the task deadline; no process tree, network monitoring logs or install logs were obtained, so reproduced=false.
2. Therefore both download URLs are marked recoverability=static + pending_dynamic_verify=true; no C2 request/response session was observed.
3. The second-stage MicrosoftUpdate.exe and msys-2.0.dll were not retrieved, so their final functionality cannot be analyzed.
4. Some decrypted embedded strings show single-byte drift (for example a first-byte deviation when decrypting shell32.dll, and a last-byte deviation for delself.bat), but context and adjacent constants confirm the semantics, so these were not used as the basis for independent conclusions.

## Evidence Index

<details>
<summary>Expand 16 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:5b2a82e043` | msilib/table-dump | MSI tables: CustomAction LaunchApplication Type210, File Cons.exe, Media cab1.cab, Registry/Environment |
| `ref:9d0de7d2e6` | PE structure parsing | Cons.exe PE profile: AMD64, GUI, 6 sections, entry 0x7950 |
| `ref:0001a144af` | Import table parsing | Cons.exe imports only a few CRT/KERNEL32 functions, with no sensitive network/process/file APIs |
| `ref:59cd7d54f3` | decompile.function | main @0x5760: decrypts the URL/path/command line and calls the BITS download and subsequent execution |
| `ref:da42235f78` | decompile.function | FUN_140001450: enumerates C:\Windows\Tasks and compares file-name hashes |
| `ref:9853f0710a` | decompile.function | FUN_140001a20: IBackgroundCopyManager creates the BitsDownload job and AddFile/Resume/Complete |
| `ref:814867aeae` | decompile.function | FUN_1400010a0: PEB module traversal + export-name hash API resolution |
| `ref:7213d3dc90` | decompile.function | FUN_140001000: export-name/file-name hashing algorithm |
| `ref:5476c25db5` | decompile.function | FUN_140004250: ole32/ShellWindows COM launches the downloaded payload |
| `ref:ba23d90674` | decompile.function | FUN_140004d20: writes the delself batch file and ShellExecute self-deletes |
| `ref:9ca4dcfb38` | script | PRNG-decrypts the strings embedded in main, recovering both URLs and C:\Windows\Tasks |
| `ref:a5d825e5e3` | script | decrypts the command line: C:\Windows\Tasks\MicrosoftUpdate.exe ConsoleApplication |
| `ref:48fc01df40` | script | hash reverse lookup: ExitProcess/FindFirstFileA/FindNextFileA/FindClose |
| `ref:5737ab4e45` | script | decrypts auxiliary strings such as ole32.dll/shell32.dll/delself.bat/@echo off |
| `ref:73b2758737` | script | reads GUIDs: CLSID_ShellWindows and IID_IShellWindows |
| `ref:d85ac40eb5` | String extraction | Cons.exe has no readable plaintext IOCs (the configuration is an encrypted string) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
