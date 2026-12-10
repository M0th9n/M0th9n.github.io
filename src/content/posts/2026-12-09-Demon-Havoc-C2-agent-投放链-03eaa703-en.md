---
title: "Malware Sample Analysis: Demon (Havoc C2 agent) delivery chain (other · msi · 03eaa703)"
listTitle: "Demon (Havoc C2 agent) 投放链 · 03eaa703"
published: 2026-12-09
draft: false
description: "Malicious (medium confidence): Demon (Havoc C2 agent) delivery chain · backdoor/loader/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Demon (Havoc C2 agent) 投放链", "backdoor", "loader", "downloader", "MSI"]
family: "Demon (Havoc C2 agent) 投放链"
behaviors: ["backdoor", "loader", "downloader"]
formats: ["MSI"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Installer dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Demon-Havoc-C2-agent-投放链-03eaa703"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Demon (Havoc C2 agent) delivery chain** (uncertain) · Confidence **Medium**
> 
> Aliases: C12 StaticMesh beacon, C12R093, Havox/Demon loader
> 
> The MSI masquerades as the Microsoft Edge WebView2 Runtime but was actually built with msitools; it installs Python 3.11 and pywin32 into %APPDATA%\paldzg8q5le, and uses a custom action to create a scheduled task that launches a Python beacon. In the dynamic sandbox, pythonw.exe was actually observed running mwktqrxfk.py --install, python.exe running 9g24evr9.py, telemetry sent to a Cloudflare Worker at /exec/C12R093, DoH queries for staticmesh-cdn[.]com, and the creation of the CiscoWebexUpdateTaskf6b480 scheduled task to relaunch the beacon. The beacon code has remote PowerShell execution and reflective loading of a Demon payload.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Demon (Havoc C2 agent) delivery chain** · alias C12 StaticMesh beacon, C12R093, Havox/Demon loader · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | backdoor · loader · downloader |
| Difficulty | medium |
| First seen | 2026-12-07 12:03:17 |
| Analysis method | Installer dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/03eaa703febbb5fe9f8d8242922220318c164ae9cbdde36f9a99353b9b3c310b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as WebView2 installer</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Drops Python beacon components</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Custom action launches beacon</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Sends install telemetry</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">DoH tunnel polls C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `03eaa703febbb5fe9f8d8242922220318c164ae9cbdde36f9a99353b9b3c310b` |
| MD5 | _Not recorded_ |
| Size | 13,501,952 bytes (12.9 MB) |
| Type | other · `msi` |
| TLSH | `T18ED63395F43B5733D15EBC7BD4E10B29C3112A6A6449186F9E30F86D0CBEAE024EC697` |

## Behavioral Analysis

**9** behaviors in total, each backed by evidence; **4** are statically available and **5** were obtained through dynamic analysis.

### 1. Masquerades as WebView2 installer

`T1036.005` · Confidence **High** · Static

Both the MSI SummaryInformation and ProductName claim Microsoft Edge WebView2 Runtime, but the Creating Application is msitools 0.106 and the actual install directory is under the user's AppData rather than a Microsoft update component path.

> **Evidence**: MSI Property ProductName=Microsoft Edge WebView2 Runtime; SummaryInformation Name of Creating Application=msitools 0.106; INSTALLDIR=C:\Users\analyst\AppData\Roaming\paldzg8q5le
> 
> **Source**: `ev-000004` · `ref:1fb5409c19` · `ref:7a0b95fce1`

### 2. Drops Python beacon components

`T1059.006` · Confidence **High** · Dynamic

The MSI drops Python 3.11, the pywin32 runtime and three attack scripts (9g24evr9.py, mwktqrxfk.py, dld_qlnblq.py) into %APPDATA%\paldzg8q5le, along with a decoy python.cat file.

> **Evidence**: msi_install.log: File: C:\Users\analyst\AppData\Roaming\paldzg8q5le\... To be installed; File table maps 9g24evr9.py/mwktqrxfk.py/dld_qlnblq.py
> 
> **Source**: `ev-000004` · `ref:1fb5409c19` · `ref:460f23cc02`

### 3. Custom action launches beacon

`T1053.005` · Confidence **High** · Dynamic

The custom action A5HXCRIHZHUIB at the end of InstallExecuteSequence calls InstallPLJ0SHVVSB; the DLL retrieves INSTALLDIR/UserSID/OriginalDatabase via MsiGetPropertyW, uses COM to create a scheduled task and runs pythonw.exe mwktqrxfk.py --install. Dynamically, pythonw.exe(7844) was subsequently launched by the Task Scheduler service.

> **Evidence**: CustomAction A5HXCRIHZHUIB -> InstallPLJ0SHVVSB @ rva 0x1540; monitoring component EID 1: pythonw.exe "...\mwktqrxfk.py" --install (parent svchost.exe PID 1252)
> 
> **Source**: `ref:14bcf5c148` · `ref:6325be92cd` · `ref:0de13828a8` · `ref:1fb5409c19`

### 4. Sends install telemetry request

`T1071.001` · Confidence **High** · Dynamic

On startup, mwktqrxfk.py sends a GET request to hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093 with the User-Agent masquerading as Windows Installer, then launches python.exe 9g24evr9.py with DETACHED_PROCESS|CREATE_NO_WINDOW.

> **Evidence**: Network monitoring: pythonw.exe(7844) TCP 192.0.2[.]123:443 GET /exec/C12R093 Host: nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev; ETW: python.exe 9g24evr9.py parent pythonw.exe
> 
> **Source**: `ref:8cf0c418b3` · `ref:6325be92cd` · `ev-000004`

### 5. DoH tunnel polls C2

`T1071.004` · Confidence **High** · Dynamic

python.exe(7324) sequentially sends DoH /dns-query requests to 1.0.0[.]1, 8.8.8[.]8, 76.76.2[.]11, 76.76.10[.]11 and 1.1.1[.]1 on port 443, querying TXT records for i<bot>.bC12R093.a3.dC12R093.<hosthex>.staticmesh-cdn[.]com; on failure it falls back to UDP 8.8.8[.]8:53 and retries after two minutes.

> **Evidence**: Network monitoring: GET /dns-query?dns=... Host: 1.0.0[.]1/8.8.8[.]8/76.76.2[.]11/76.76.10[.]11/1.1.1[.]1 (python.exe PID 7324); UDP TXT request i2be7ea89.bC12R093.a3.dC12R093.4445534b544f502d37514b34.4d3250.staticmesh-cdn[.]com
> 
> **Source**: `ref:8cf0c418b3` · `ev-000003`

### 6. Establishes dual scheduled-task persistence

`T1053.005` · Confidence **High** · Dynamic

The install phase writes Tasks\UserTask_Z8QM4MSEMHXY55; on the beacon's second poll it writes Tasks\CiscoWebexUpdateTaskf6b480, after which the Task Scheduler service runs 9g24evr9.py again via pythonw.exe at 04:40:29, confirming the persistence took effect.

> **Evidence**: Monitoring component EID 11: svchost.exe(1252) created C:\Windows\System32\Tasks\UserTask_Z8QM4MSEMHXY55 (04:36:20) and Tasks\CiscoWebexUpdateTaskf6b480 (04:38:29); ETW 04:40:29 pythonw.exe 9g24evr9.py parent svchost.exe
> 
> **Source**: `ref:148dcd14a4` · `ref:0de13828a8` · `ref:6325be92cd`

### 7. Remote PowerShell execution

`T1059.001` · Confidence **High** · Static

The beacon parses cmd1:CID:TYPE:BASE64 commands, supporting EXEC/CMD as well as KR_EXEC and WIPE/DIE; EXEC decodes the base64 content and feeds it through stdin to powershell -NoProfile -WindowStyle Hidden for execution, while WIPE uses schtasks/PowerShell to delete scheduled tasks and clean up the HKCU Run key.

> **Evidence**: 9g24evr9.py: _zmeilx Popen powershell -NoProfile -WindowStyle Hidden, stdin=cmd_text; _senbe accepts EXEC/CMD/KR_EXEC/WIPE; _bcu deletes tasks and Run values
> 
> **Source**: `ref:2ba7024693` · `ev-000003`

### 8. Reflective loading of the Demon payload

`T1620` · Confidence **High** · Static

dld_qlnblq.py downloads demon_C12R093.dat from zipdl[.]busykifukek2-8psk[.]workers[.]dev, skips the 8-byte header and RC4-decrypts it, patches @@HAVOX_CF_URL@@ with the C2 URL, then manually maps sections, fixes up relocations/imports and calls DllMain directly after VirtualProtect.

> **Evidence**: dld_qlnblq.py: PAYLOAD_URL=.../demon_C12R093.dat; _rc4; patch_cf_url->@@HAVOX_CF_URL@@; reflective_load; VirtualAlloc/VirtualProtect/GetProcAddress; DllMain(base, DLL_PROCESS_ATTACH)
> 
> **Source**: `ref:5f565cc8c5` · `ev-000004`

### 9. Hides local configuration and salt

`T1112` · Confidence **Medium** · Static

The beacon writes bot_id, seq and channel state to .403af4x6 in the install directory; it also derives an HMAC-SHA256 key from MachineGuid|COMPUTERNAME|InstallDate and creates a random CLSID and value name under HKCU\Software\Classes\CLSID to store the XOR salt, avoiding fixed registry signatures.

> **Evidence**: 9g24evr9.py _Cfg(path=.403af4x6), _zvunbu HMAC-SHA256, _bspo derives CLSID, _xwwsz/SetValueEx REG_BINARY
> 
> **Source**: `ref:93467ff299` · `ev-000003`


## IOC (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed against a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| dns | `staticmesh-cdn[.]com` | 53 | c2 | Static | ⏳ Not observed |
| http | `hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://zipdl[.]busykifukek2-8psk[.]workers[.]dev/payloads/demon_C12R093.dat` | 443 | download | Static | ⏳ Not observed |

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `%APPDATA%\paldzg8q5le\` (context)
- `%APPDATA%\paldzg8q5le\9g24evr9.py` (context)
- `%APPDATA%\paldzg8q5le\mwktqrxfk.py` (context)
- `%APPDATA%\paldzg8q5le\dld_qlnblq.py` (context)
- `%APPDATA%\paldzg8q5le\.403af4x6` (context)
- `%APPDATA%\paldzg8q5le\python.exe` (context)
- `%APPDATA%\paldzg8q5le\pythonw.exe` (context)
- `%APPDATA%\paldzg8q5le\dld.log` (context)

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate (persistence fallback, value name EdgeUpdate)` (high confidence)
- `HKCU\Software\Classes\CLSID\{<CLSID derived from SHA256(MachineGuid|ComputerName|InstallDate|salt)>}\<derived value name> (XOR salt storage)` (high confidence)

**Scheduled tasks**

- `UserTask_Z8QM4MSEMHXY55` (high confidence)
- `CiscoWebexUpdateTaskf6b480` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `staticmesh-cdn[.]com; nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev; zipdl[.]busykifukek2-8psk[.]workers[.]dev` | Yes | Static |
| `c2_port` | `443 (DoH/HTTPS); 53 (UDP DNS fallback)` | Yes | Static |
| `c2_uri` | `/exec/C12R093; /dns-query; /payloads/demon_C12R093.dat` | Yes | Static |
| `doh_resolvers` | `1.1.1[.]1, 1.0.0[.]1, 8.8.8[.]8, 8.8.4[.]4, 76.76.2[.]11, 76.76.10[.]11` | Yes | Static |
| `build_id` | `C12R093` | Yes | Static |
| `install_path` | `%APPDATA%\paldzg8q5le` | Yes | Dynamic |
| `config_name` | `.403af4x6` | No | Static |
| `persistence_task` | `UserTask_Z8QM4MSEMHXY55; CiscoWebexUpdateTaskf6b480; other masquerading prefix + 6-character random suffix` | Yes | Dynamic |
| `persistence_run_key` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate` | No | Static |
| `encryption_algo` | `RC4 (Demon payload); HMAC-SHA256 + XOR (beacon local salt/configuration)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `staticmesh-cdn[.]com`, `hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093`, `hxxps://zipdl[.]busykifukek2-8psk[.]workers[.]dev/payloads/demon_C12R093.dat` (ports 53, 443); use DNS/proxy logs to retro-hunt historical resolution and connections to the same targets.
- **Host side**: `%APPDATA%\paldzg8q5le\`, `%APPDATA%\paldzg8q5le\9g24evr9.py` and `%APPDATA%\paldzg8q5le\mwktqrxfk.py` are affected/environment paths, provided as investigation context only; correlate file timestamps and the process tree to confirm whether they were exploited.
- **Persistence checks**: inspect registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate (persistence fallback, value name EdgeUpdate)`, `HKCU\Software\Classes\CLSID\{<CLSID derived from SHA256(MachineGuid|ComputerName|InstallDate|salt)>}\<derived value name> (XOR salt storage)`; scheduled tasks `UserTask_Z8QM4MSEMHXY55`, `CiscoWebexUpdateTaskf6b480`, and compare against the host's service/scheduled-task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assume the MSI is a legitimate Microsoft component just because it claims Microsoft Edge WebView2 Runtime; its msitools build information, AppData install path and actual beacon behavior all say otherwise.
- Do not describe this analysis as successfully downloading or executing the Demon secondary payload; the C2 never issued a KR_EXEC command and demon_C12R093.dat was not retrieved.
- Do not state that PowerShell EXEC or WIPE was dynamically executed; the report only contains beacon source-code capability and command-parsing evidence.
- Do not treat the WinDivert1.3 service or the network-monitoring certificate writes as sample behavior; they are analysis environment components.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Installer dynamic analysis + static decompilation |
| Unpacking | Yes |

**Limitations and pending verification**

1. The C2's DoH queries and Worker GET requests were observed in the dynamic sandbox, but network monitoring did not return valid TXT/A instructions or business responses, so no complete command session formed; therefore c2 and configuration entries remain marked static + pending_dynamic_verify.
2. The full Demon payload download, RC4 decryption and reflective loading sequence was not observed; this behavior is inferred from the dld_qlnblq.py source code and strings and needs re-verification after a KR_EXEC command is obtained.
3. Actual PowerShell EXEC execution, WIPE or the Run-key fallback was not observed; these are capabilities present in the beacon code, not dynamic facts from this run.
4. The sandbox captured 6 memory dumps, but no Demon module was parsed out in this analysis; this cannot be used to claim Demon was present in memory.
5. The family name's relationship to publicly known Havoc/Demon was not compared against external intelligence; the missing inner payload results in uncertain=true.
6. No YARA or multi-engine scanning was used; the family confidence is medium.

## Evidence Index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000004` | olefile+msilib (script) | Read-only parsing of the MSI Property/CustomAction/File/Directory tables, confirming InstallPLJ0SHVVSB, INSTALLDIR and the mapping of the three attack scripts |
| `ev-000003` | xor-decode (script) | Decoded all 253 _dx strings in 9g24evr9.py, recovering staticmesh-cdn[.]com, C12R093, .403af4x6, the DoH endpoints and the command types |
| `ev-000001` | decompile.ghidra | Decompiled InstallPLJ0SHVVSB, confirming the MsiGetPropertyW/COM/scheduled task/pythonw launch chain |
| `ev-000002` | String extraction | CustomAction DLL strings: pythonw.exe, mwktqrxfk.py, UserTask_Z8QM4MSEMHXY55, task XML, --install --relay |
| `ref:6325be92cd` | Dynamic analysis platform | Dynamic timeline: msiexec install, pythonw(7844)/python.exe(7324) launch, later pythonw(5972) restart via scheduled task |
| `ref:8cf0c418b3` | Network monitoring log | Network observations: GET /exec/C12R093, DoH /dns-query to 5 resolvers, TXT query for staticmesh-cdn[.]com |
| `ref:148dcd14a4` | Monitoring component telemetry | Scheduled-task file creation for UserTask_Z8QM4MSEMHXY55 and CiscoWebexUpdateTaskf6b480 |
| `ref:1fb5409c19` | msi_install.log | Install directory, files dropped, CustomAction returned 1, install succeeded |
| `ref:460f23cc02` | 7z CAB listing | CAB contains 348 files, including the Python 3.11 runtime, pywin32 and the attack scripts |
| `c2_evidence:03eaa703` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev:443; the full session was not captured |
| `telemetry:03eaa703` | Dynamic telemetry | Dynamic telemetry recorded: 2 new certificate-store entries; 5 monitoring component registry events; 150 monitoring component process/file events; 3 ETW short-lived process events; 34 tool/system noise entries filtered out |
| `etw:03eaa703:7844` | Process event monitoring | Short-lived process event: pythonw.exe (pid 7844; MD5=B7FB4DD9BCDF787D4C1995037257984B,SHA256=D5355E1DE2A5195DCCB1BA524B146AA7705BE71AF18D876819756838251B37B3,IMPHASH=8E1E0D6C8FFE7F2996AB45C2C82CCB07) |
| `etw:03eaa703:7324` | Process event monitoring | Short-lived process event: python.exe (pid 7324; MD5=36C241133B4DBB462E256E1F71FD3978,SHA256=5F7B89A612C9B8AF1D6456CDFCD1DBE5CA630849E79AEBCED9BEE9A6694952EC,IMPHASH=752594E3AD2FFFFC53E7540C87D44150) |
| `etw:03eaa703:5972` | Process event monitoring | Short-lived process event: pythonw.exe (pid 5972; MD5=B7FB4DD9BCDF787D4C1995037257984B,SHA256=D5355E1DE2A5195DCCB1BA524B146AA7705BE71AF18D876819756838251B37B3,IMPHASH=8E1E0D6C8FFE7F2996AB45C2C82CCB07) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
