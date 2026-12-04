---
title: "Malware Sample Analysis: FakeUpdate-Sideloader (PE · exe · a191d805)"
listTitle: "FakeUpdate-Sideloader · a191d805"
published: 2026-12-03
draft: false
description: "Malicious (confidence medium): FakeUpdate-Sideloader · dropper/loader/stealer · difficulty hard · dynamic sandbox + static decompilation"
tags: ["FakeUpdate-Sideloader", "dropper", "loader", "stealer", "PE"]
family: "FakeUpdate-Sideloader"
behaviors: ["dropper", "loader", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-FakeUpdate-Sideloader-a191d805"
---

> [!WARNING]
> **Verdict: Malicious** · Family **FakeUpdate-Sideloader** (doubtful) · Confidence **medium**
> 
> Aliases: Fake Google Update, Fake Firefox Update, GoogleCrashHandler sideloading
> 
> The sample is a 7z self-extracting package disguised as Google Update Setup; it drops a signed host program together with an unsigned hijacking DLL in the same directory. In the isolated dynamic environment, WinRAR-encrypted document packing, netstat host reconnaissance, and curl uploading of the reconnaissance results as multipart to hxxps://intranet[.]gov[.]mn/upload.php were actually observed. Static code and dynamic behavior are consistent; this is a targeted infostealer implant.

## At a Glance

| Item | Value |
|:--|:--|
| Family | **FakeUpdate-Sideloader** · aliases Fake Google Update, Fake Firefox Update, GoogleCrashHandler sideloading · _doubtful_ |
| Confidence | **medium** |
| Behavior class | dropper · loader · stealer |
| Difficulty | hard |
| First seen | 2026-12-03 10:08:42 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drop 7z SFX package</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Sideload unsigned vmtools</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Sideload unsigned jli</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Copy payload to public directory</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write Run key persistence</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e` |
| MD5 | _not recorded_ |
| Size | 4,301,294 bytes (4.1 MB) |
| Type | PE · `exe` |
| IMPHASH | `a1a66d588dcf1394354ebf6ec400c223` |
| TLSH | `T1A1163300BFBD84FBC4A315711889770A72B2EE996FF45AD7178236074E635D2EA768C0` |
| Compile time | 2016-04-02 22:14:34 UTC |
| Digital signature | Contains signature table (unverified) |
| Highest section entropy | 6.71 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

There are **11** behaviors in total, each backed by evidence; **3** are available statically and **8** were obtained through dynamic analysis.

### 1. Drop 7z SFX package

`T1027` · Confidence **high** · Dynamic

The outer layer is a 7z SFX (disguised as Google Update Setup) that drops 81 files into C:\\Intel\\Packages\\tmp and executes GoogleCrashHandler.exe as configured.

> **Evidence**: scan_strings off=120892 "7z SFX", off=116444 "InstallPath"; dynamic events show the sample process creating CURL.EXE and other files under C:\\Intel\\Packages\\tmp
> 
> **Source**: `ref:fcb9d42e5c` · `ref:edfc488719`

### 2. Sideload unsigned vmtools

`T1574.002` · Confidence **high** · Dynamic

VMware-signed vmtoolsd.exe was renamed to GoogleCrashHandler.exe and loads the unsigned vmtools.dll from the same directory; all 420 exports of that DLL are forwarded to vmtools_c.dll to maintain the disguise, and the malicious logic executes in static initializers during DLL load.

> **Evidence**: GoogleCrashHandler.exe imports 27 functions from vmtools.dll (imphash e1ce1b04...), and vmtools.dll exports are vmtools_c.* forwarders; dynamic process creation of GoogleCrashHandler.exe (pid 7856)
> 
> **Source**: `ref:51fcd660cd` · `ref:2780679583` · `ref:5ecdc6dd4c`

### 3. Sideload unsigned jli

`T1574.002` · Confidence **high** · Dynamic

Sun-signed jconsole.exe was renamed to FirefoxCrashHandler.exe and loads the unsigned x64 jli.dll; jli.dll imports DDE and injection APIs such as VirtualAllocEx/WriteProcessMemory/ReadProcessMemory/CreateToolhelp32Snapshot.

> **Evidence**: FirefoxCrashHandler.exe imports 9 JLI_* exports from jli.dll; the jli.dll import table contains DDE and process-injection APIs; dynamic process creation of FirefoxCrashHandler.exe (pid 2612)
> 
> **Source**: `ref:ea519a2246` · `ref:6ef34b5f35` · `ref:5ecdc6dd4c`

### 4. Copy payload to public directory

`T1074.001` · Confidence **high** · Dynamic

Runs cmd to copy iconcaches.mui to %PUBLIC%\\iconcaches.mui and %PUBLIC%\\Videos\\iconcaches.mui for later loading.

> **Evidence**: dynamic cmd process command line "Cmd.exe /C copy C:\\Intel\\Packages\\tmp\\iconcaches.mui ..."; corresponding strings at off=0x9ef0 and 0x9f48 inside vmtools.dll
> 
> **Source**: `ref:5ecdc6dd4c` · `ref:8251ddeb53`

### 5. Write Run key persistence

`T1547.001` · Confidence **medium** · Static

The vmtools.dll code path builds the HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ key name and calls RegSetValueExA to write an autostart entry.

> **Evidence**: vmtools.dll at 0x100015e8 and 0x1000162e push 0x1000b110 (the Run key string) and imports RegSetValueExA; no corresponding registry write event was seen in the dynamic window
> 
> **Source**: `ref:fdc021d71a` · `ref:fb260c6157`

### 6. Encrypted document packing

`T1560.001` · Confidence **high** · Dynamic

Uses KES.EXE (a renamed WinRAR command-line build) to password-compress files modified after 2022-03-01 matching *.doc/*.docx/*.pdf/*.xls/*.xlsx/*.ppt/*.pptx/*.pfx on drives C/D/E, outputting to C:\\Intel\\DESKTOP-%COMPUTERNAME%c.sys/d.sys/e.sys.

> **Evidence**: dynamic 16:23:05-07 shows cmd.exe /C KES.EXE a C:\\Intel\\DESKTOP-7QK4M2P*.sys -r -ta"20220301" -hp"xxxx0xxt@xxxxxxxS" c:/d:/e:\\*.doc ...; and creation of DESKTOP-7QK4M2Pd.sys/e.sys
> 
> **Source**: `ref:1ef6c62cc1` · `ref:e9e890b9cc` · `ref:8251ddeb53`

### 7. netstat reconnaissance staged to disk

`T1016` · Confidence **high** · Dynamic

Runs netstat -ano and redirects the output to C:\\Intel\\Packages\\tmp\\%COMPUTERNAME%.FLAG.

> **Evidence**: dynamic cmd process (pid 7368) command line "Cmd.exe /C netstat -ano >C:\\Intel\\Packages\\tmp\\DESKTOP-7QK4M2P.FLAG"
> 
> **Source**: `ref:1ef6c62cc1` · `ref:b8a44919b0`

### 8. curl uploads reconnaissance results

`T1041` · Confidence **high** · Dynamic

Uses the signed curl delivered with the package to upload the .FLAG via multipart/form-data to hxxps://intranet[.]gov[.]mn/upload.php, spoofing a drive[.]google[.]com referer, a Chrome UA, and a fixed Cookie.

> **Evidence**: dynamic network log: POST /upload.php, Host intranet[.]gov[.]mn, filename DESKTOP-7QK4M2P.FLAG, Content-Length 5904; an earlier 471-byte WindowsUpdate.log trial upload also occurred
> 
> **Source**: `ref:b8a44919b0` · `ref:46a6fc112b` · `ref:1f0835ce3a`

### 9. Masquerade as Google Update installation

`T1036.005` · Confidence **high** · Dynamic

Runs the signed GoogleUpdateSetup.exe to install Google Update/Chrome and register the gupdate/gupdatem services as cover.

> **Evidence**: dynamic process creation GoogleUpdateSetup.exe (pid 980) -> GoogleUpdate.exe (pid 5520); system service installation events record gupdate/gupdatem pointing to C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe
> 
> **Source**: `ref:5ecdc6dd4c` · `ref:edfc488719`

### 10. Reflective loading of x64 payload

`T1620` · Confidence **medium** · Static

iconcaches.mui is x64 position-independent loader shellcode with a 4-byte length header; it constructs strings such as GetModuleHandleA/GetProcAddress/LdrLoadDll on the stack and resolves APIs manually, contains CLR/_CorExeMain-related data, and is used to reflectively load a follow-on .NET payload.

> **Evidence**: disasm.bytes(base=0) shows API name construction such as mov [rsp+0x48],0x4d746547 ("GetM"); strings include LdrGetProcedureAddress/LdrLoadDll/_CorExeMain; the first DWORD of the file is 0x896, the length header
> 
> **Source**: `ref:ce1327f0ae` · `ref:55817f6cbd`

### 11. Implant process-injection capability

`T1055` · Confidence **medium** · Static

The jli.dll code performs file enumeration/read-write against %PUBLIC%\\Videos and %PUBLIC%\\thumtais2.dat, and combined with DDE and remote process memory-writing APIs it is capable of delivering a payload into other processes.

> **Evidence**: jli.dll strings "c:\\users\\public\\videos\\*." and "c:\\users\\public\\thumtais2.dat"; imports VirtualAllocEx/WriteProcessMemory/ReadProcessMemory/DdeConnectList; the function near 0x180001900 enumerates files and writes into a buffer
> 
> **Source**: `ref:30f9d81684` · `ref:a75a7056a0` · `ref:6ef34b5f35`


## IOCs (defanged)

### Network

> Grading: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamically observed |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://intranet[.]gov[.]mn/upload.php` | 443 | exfil | Dynamic | Observed |

### Host

> Auto-grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environmental dependencies, for investigation reference only.

**Dropped paths**

- `C:\\Intel\\Packages\\tmp\\` (high confidence)
- `C:\\Intel\\Packages\\tmp\\GoogleCrashHandler.exe` (high confidence)
- `C:\\Intel\\Packages\\tmp\\FirefoxCrashHandler.exe` (high confidence)
- `C:\\Intel\\Packages\\tmp\\GoogleUpdateSetup.exe` (high confidence)
- `C:\\Intel\\Packages\\tmp\\iconcaches.mui` (high confidence)
- `C:\\Intel\\Packages\\tmp\\KES.EXE` (high confidence)
- `C:\\Intel\\Packages\\tmp\\CURL.EXE` (high confidence)
- `%PUBLIC%\\iconcaches.mui` (high confidence)
- `%PUBLIC%\\Videos\\iconcaches.mui` (high confidence)
- `%PUBLIC%\\thumtais2.dat` (high confidence)
- `C:\\Intel\\DESKTOP-%COMPUTERNAME%.FLAG` (high confidence)
- `C:\\Intel\\DESKTOP-%COMPUTERNAME%c.sys` (high confidence)
- `C:\\Intel\\DESKTOP-%COMPUTERNAME%d.sys` (high confidence)
- `C:\\Intel\\DESKTOP-%COMPUTERNAME%e.sys` (high confidence)

**Registry**

- `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\` (high confidence)

**Services**

- `gupdate` (high confidence)
- `gupdatem` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `intranet[.]gov[.]mn` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/upload.php` | Yes | Dynamic |
| `http_method` | `POST multipart/form-data` | Yes | Dynamic |
| `upload_field` | `file (Content-Type: image/jpeg)` | No | Dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3487.100 Safari/537.36` | No | Static |
| `cookie` | `Secure-SSID=5ece19b4-94de-4428-ab5e-d5f22aaf3788` | No | Static |
| `referer` | `drive[.]google[.]com` | No | Static |
| `exfil_password` | `xxxx0xxt@xxxxxxxS` | Yes | Static |
| `exfil_file_patterns` | `*.doc;*.docx;*.pdf;*.xls;*.xlsx;*.ppt;*.pptx;*.pfx (modified after 2022-03-01)` | Yes | Static |
| `archive_tool` | `KES.EXE (WinRAR command-line RAR renamed)` | Yes | Dynamic |
| `install_path` | `C:\\Intel\\Packages\\tmp` | Yes | Static |
| `run_program` | `GoogleCrashHandler.exe` | Yes | Static |
| `persistence_run_key` | `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\` | No | Static |
| `staging_flag` | `%s%s.FLAG` | No | Static |
| `stage2_payload` | `iconcaches.mui (x64 PIE loader shellcode)` | Yes | Static |

## Detection and Mitigation Recommendations

- **Network**: Block or closely monitor `hxxps://intranet[.]gov[.]mn/upload.php` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host**: Investigate the creation/writes of `C:\\Intel\\Packages\\tmp\\`, `C:\\Intel\\Packages\\tmp\\GoogleCrashHandler.exe`, and `C:\\Intel\\Packages\\tmp\\FirefoxCrashHandler.exe` and their parent process chains, to determine whether they are the sample's drop or persistence locations.
- **Persistence checks**: Check the registry key `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\`; the services `gupdate` and `gupdatem`; and compare them against the host's service/scheduled-task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not classify this as ransomware: no encryption/deletion of user files was observed; RAR is used only to pack stolen documents with a decompression password.
- Do not treat the signed Google/VMware/Sun programs inside the package as malicious payloads themselves: they are legitimate signed hosts, and the maliciousness comes from the unsigned vmtools.dll and jli.dll in the same directory.
- Do not assume persistence succeeded: the Run key write is confirmed only by static strings and code paths; no corresponding registry write event appeared in the dynamic window.
- Do not take the netstat reconnaissance upload as the entirety of the exfiltration results: the dynamic window captured only two uploads (WindowsUpdate.log and .FLAG), and the encrypted document archive was not uploaded within the window.
:::

## Analysis Method and Limitations

| Item | Value |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `e858a7a4e5dd8f127c2049dd67f89c9e608f86229afcd47a036434d395902453`) |

**Limitations and pending verification**

1. Only two uploads were captured during the dynamic window (WindowsUpdate.log and the netstat output); the c.sys/d.sys/e.sys encrypted document archive was not seen being uploaded, possibly because archiving takes time or a later stage was not triggered.
2. HKCU Run key persistence is confirmed only by static strings and code paths; dynamic telemetry did not record the corresponding registry write event.
3. iconcaches.mui is confirmed only to be x64 PIE loader shellcode containing CLR-related data; the embedded .NET payload was not fully recovered and its specific functionality was not analyzed.
4. The DDE/injection path in jli.dll produced no visible child process in the dynamic window; the injection target and the specific contents of thumtais2.dat were not confirmed.
5. The C2 session came from fake-network responses in the isolated environment; no real external callback was performed, and the real resolution and server behavior of intranet[.]gov[.]mn remain unverified.
6. The dynamic host is a virtualized environment; the behavior of the signed vmtoolsd host there may differ from that on a real endpoint.

## Evidence Index

<details>
<summary>Expand 26 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:9642db374a` | Sample triage | Sample hash/imphash, 4 low-entropy sections, no packing signs; total size 4,301,294 bytes |
| `ref:686064b8dd` | PE structure parsing | PE32 GUI, image only 180KB, about 4.1MB of overlay data present |
| `ref:224d493846` | Import table parsing | Outer layer imports ShellExecute/COMCTL32/resource APIs, consistent with an installer/SFX |
| `ref:fcb9d42e5c` | String extraction | Outer layer contains configuration strings such as 7z SFX, InstallPath, RunProgram |
| `ref:51fcd660cd` | Import table parsing | GoogleCrashHandler.exe imports 27 exports from vmtools.dll |
| `ref:2780679583` | pe.exports | All 420 exports of vmtools.dll are forwarded to vmtools_c.* |
| `ref:ea519a2246` | Import table parsing | FirefoxCrashHandler.exe imports 9 JLI_* exports from jli.dll |
| `ref:6ef34b5f35` | Import table parsing | jli.dll imports DDE and injection APIs such as VirtualAllocEx/WriteProcessMemory |
| `ref:fdc021d71a` | disasm.function | vmtools.dll region at 0x100012d0 references strings such as the Run key, rar, curl, intranet[.]gov[.]mn |
| `ref:8251ddeb53` | script | Maps 0x1000b*** references in vmtools.dll to plaintext command strings |
| `ref:ce1327f0ae` | disasm.bytes | iconcaches.mui starts with x64 loader code constructing API names such as GetModuleHandleA |
| `ref:55817f6cbd` | String extraction | iconcaches.mui contains CLR loading traces such as LdrLoadDll/_CorExeMain |
| `ref:40ff963d03` | script | Signature verification: GoogleCrashHandler.exe=VMware, FirefoxCrashHandler.exe=Sun, KES.EXE=win.rar GmbH; vmtools.dll/jli.dll unsigned |
| `ref:edfc488719` | dynamic.sandbox | Isolated dynamic detonation completed; timeline, memory dumps, network and telemetry artifacts obtained |
| `ref:0f5f0b5bad` | dynamic.sandbox | Telemetry records the sample process and the GoogleUpdate.exe child process with memory dumps |
| `ref:5ecdc6dd4c` | dynamic.sandbox | Process creation events: GoogleCrashHandler.exe/vmtools chain, cmd copy, FirefoxCrashHandler.exe |
| `ref:1ef6c62cc1` | dynamic.sandbox | Process creation events: netstat, curl, KES.EXE (RAR) command lines |
| `ref:e9e890b9cc` | dynamic.sandbox | KES.EXE creates DESKTOP-*.sys and password-packs documents from drives C/D/E |
| `ref:b8a44919b0` | dynamic.sandbox | HTTP upload body is netstat output, POST /upload.php to intranet[.]gov[.]mn |
| `ref:46a6fc112b` | dynamic.sandbox | Network log shows resolution of intranet[.]gov[.]mn and CURL.EXE's 443 connection |
| `ref:1f0835ce3a` | dynamic.sandbox | curl command line for the first upload of c:\windows\WindowsUpdate.log |
| `ref:889764f37f` | script | Extracts the full SHA-256 of each stage2 file |
| `c2_evidence:a191d805` | Connection evidence extraction | Dynamic network monitoring recorded 2 connection attempts to intranet[.]gov[.]mn:443; the full session was not captured |
| `telemetry:a191d805` | Dynamic telemetry | Dynamic telemetry recorded: 2 new services (gupdatem, gupdate); monitored component registry events 23; monitored component process/file events 370; ETW short-lived process events 2; system service events 2; filtered tool/system noise 20 |
| `etw:a191d805:6004` | Process event monitoring | Short-lived process event: a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e.exe (pid 6004; MD5=8270168D2D0D7ADC047E7761B29A4C76,SHA256=A191D8059E93C0AB479DE45CDD91C41B985F9BCCD7B2CAD9F171FEA1C5F19E2E,IMPHASH=A1A66D588DCF1394354EBF6EC400C223) |
| `etw:a191d805:5520` | Process event monitoring | Short-lived process event: GoogleUpdate.exe (pid 5520; MD5=54A010C60BE10B65EEE5506720FCCABB,SHA256=9A4B728A0B652056CBD312DD917ADC08C72C89B6F666472F4E3D59A1B8039D89,IMPHASH=B696542CADE53789C2CBED09CE287013) |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
