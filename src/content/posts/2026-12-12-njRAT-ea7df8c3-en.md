---
title: "Malware Sample Analysis: njRAT (PE · exe · ea7df8c3)"
listTitle: "njRAT · ea7df8c3"
published: 2026-12-12
draft: false
description: "Malicious (high confidence): njRAT · rat/backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["njRAT", "rat", "backdoor", "PE"]
family: "njRAT"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-12-njRAT-ea7df8c3"
---

> [!WARNING]
> **Verdict: Malicious** · Family **njRAT** · Confidence **High**
> 
> Aliases: Bladabindi, NJRAT, Njw0rm
> 
> The file is a VB.NET remote-access trojan stub (assembly name Stub, version 0.0.0[.]0); static analysis recovers the built-in C2 host, port, mutex, splitter and version number, and the code includes keylogging, screen capture, camera enumeration, remote shell, reflective plugin loading and self-deletion functions. After the managed entry point loaded in the dynamic sandbox, the program continuously performed DNS resolution of the built-in domain, HTTP GET check-ins and TCP 443 callback retries, which is malicious network behavior actually observed.

## At a glance

| Item | Content |
|:--|:--|
| Family | **njRAT** · Aliases Bladabindi, NJRAT, Njw0rm |
| Confidence | **High** |
| Behavior classes | rat · backdoor |
| Difficulty | medium |
| First seen | 2026-12-10 22:50:16 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ea7df8c34b162f03f74f4a37ec9d0f284c639e9f022bad1b7537c339f524c2ae/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Built-in config and mutex</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Bulk HTTP check-in domains</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Raw TCP C2 callback retries</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Host fingerprint collection</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Keylogging and keystroke exfil</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `ea7df8c34b162f03f74f4a37ec9d0f284c639e9f022bad1b7537c339f524c2ae` |
| MD5 | _Not recorded_ |
| Size | 23,040 bytes (22.5 KB) |
| Type | PE · `exe` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1FCA2F749B7A48209C2AE4AB848B3631887B1F2C7D981CB4B0DD640CE1F1B7D16516FFD` |
| Compile time | 2026-12-02 08:34:38 UTC |
| Digital signature | No signature table |
| Highest section entropy | 5.54 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **8** are statically available and **2** were obtained through dynamic analysis.

### 1. Built-in configuration and mutex

`T1027` · Confidence **High** · Static

The type's static constructor writes the C2 host bet[.]nnbetaq[.]com, port 443, mutex name 01ofy6ilxmz7, protocol splitter |'|'| and version 0.7d in one pass; the startup flow uses that mutex to create a single-instance lock and creates a subkey under HKCU\Software\ with that name to store runtime data.

> **Evidence**: MethodDef .cctor rva=0x4534 (comment offsets 12-67 are successive ldstr + stsfld); Start rva=0x297C offsets 56-69 construct the Mutex from the mutex string; SaveValueOnRegistry rva=0x2B40 concatenates "Software\" + mutex then CreateSubKey/SetValue
> 
> **Source**: `call:call_d46629c3d6c24165a5530c55` · `call:call_54c3d4dacfa74e2087859ee8` · `call:call_de2a1895e41b489ebec06138`

### 2. Bulk HTTP check-in domains

`T1071.001` · Confidence **High** · Dynamic

Main calls WebClient.DownloadString against 24 built-in URLs in turn (http/https and www/c2/backdoor variants of 3 domains) with a 100 ms interval between calls; on the dynamic side, process 5004 was recorded issuing DNS queries for every domain and GET / requests on ports 80/443 (with the matching domain as the Host header).

> **Evidence**: DownloadString loop in Main rva=0x24B0; network log 23:57:40-23:57:47 shows powershell.exe (5004) → TCP 192.0.2[.]123:80/443 and HTTPListener GET / + Host: bet[.]nnbetaq[.]com, etc.
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_b380ba0266ad40b086edfbe3` · `call:call_fbb863d75cdf4eec94a06d0c`

### 3. Raw TCP C2 callback retries

`T1095` · Confidence **High** · Dynamic

Connect uses TcpClient to connect to the configured host on port 443, sets a 204800-byte send/receive buffer and a 10-second timeout, and on failure sleeps about 2 seconds before looping; on the dynamic side the process was recorded repeatedly opening TCP 443 connections to bet[.]nnbetaq[.]com from 23:57:41 until the end of the observation window, without establishing a valid C2 session.

> **Evidence**: Connect rva=0x403C offsets 184-209 TcpClient(host,port).Connect; telemetry shows the same process 5004 issuing a DNS query for bet[.]nnbetaq[.]com every 2-3 seconds, with matching TCP 192.0.2[.]123:443 requests in the network log
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_672c6bb552c8412081952f39` · `call:call_b380ba0266ad40b086edfbe3` · `call:call_fbb863d75cdf4eec94a06d0c`

### 4. Host fingerprint collection

`T1082` · Confidence **High** · Static

GetInfo aggregates fields such as user name, machine name, OS version and Service Pack, process name, and antivirus/system identifiers, Base64-encodes them and assembles the check-in packet with the protocol splitter; it also generates a volume-serial-based HWID via GetVolumeInformation and a host hash via MD5.

> **Evidence**: GetInfo rva=0x2BE8 uses get_UserName/get_MachineName/get_OSFullName/get_ServicePack/LastAS/LastAV; GetHWID rva=0x30BC calls GetVolumeInformation; CreateHash rva=0x3EE4 uses MD5CryptoServiceProvider.ComputeHash
> 
> **Source**: `call:call_eb2f132497a742d896b18821` · `call:call_a5a99478794f4bdc8ce18b7e` · `call:call_54c3d4dacfa74e2087859ee8`

### 5. Keylogging and keystroke exfiltration

`T1056.001` · Confidence **High** · Static

The keylogging module polls keystrokes via GetAsyncKeyState/GetKeyboardState/ToUnicodeEx/VKCodeToUnicode, writes log lines with the [kl] prefix and converts the special [ENTER] and [TAP] keys into readable markers; results are packed with Base64 and the splitter before being sent.

> **Evidence**: AV rva=0x2080, VKCodeToUnicode rva=0x2160, Fix rva=0x21F0, WRK rva=0x2394; strings "[kl]", "[ENTER]", "[TAP]", "GetAsyncKeyState", "ToUnicodeEx"
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_d46629c3d6c24165a5530c55` · `call:call_eb2f132497a742d896b18821`

### 6. Screenshot exfiltration

`T1113` · Confidence **High** · Static

The screen-capture function takes the primary screen bounds and resolution, uses Graphics.CopyFromScreen to capture and scale, writes the result as JPEG into a memory stream, and sends it back in response to the CAP command.

> **Evidence**: get_PrimaryScreen/get_Bounds/CopyFromScreen/DrawImage/get_Jpeg in HandleData rva=0x3234; strings "CAP", "lastCapturedImage"
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_d46629c3d6c24165a5530c55`

### 7. Camera enumeration and capture

`T1125` · Confidence **Medium** · Static

Enumerates video drivers via capGetDriverDescriptionA from avicap32.dll; SearchForCam determines camera availability for later capture; avicap32.dll and wDriver remain in strings.

> **Evidence**: SearchForCam rva=0x2FF8 calls capGetDriverDescriptionA; import-table strings avicap32.dll, wDriver, cbName, lpszVer
> 
> **Source**: `call:call_a5a99478794f4bdc8ce18b7e` · `call:call_eb2f132497a742d896b18821`

### 8. Remote commands and shell execution

`T1059.003` · Confidence **High** · Static

HandleData parses C2 commands with the splitter (MSG/LL/kl/CAP/PLG/un/up/act/inf/prof and others) and can call Interaction.Shell to launch cmd.exe and execute arbitrary commands; when sending the result back fails it outputs Execute ERROR.

> **Evidence**: HandleData rva=0x3234 contains a Shell call; Uninstall rva=0x31A0 builds "cmd.exe /C Y /N /D Y /T 1 & Del "; strings "MSG", "Execute ERROR", "Download ERROR"
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_a5a99478794f4bdc8ce18b7e`

### 9. In-memory plugin assembly loading

`T1620` · Confidence **High** · Static

Plugin decompresses the byte stream delivered by C2 with GZip, then Assembly.Loads it in memory and executes it via CreateInstance, enabling hot plugin updates without dropping an executable to disk.

> **Evidence**: Plugin rva=0x3128 uses DecompressGzip + Assembly.Load + GetTypes/CreateInstance; strings "PLG", "currentPlugin", "Updating To"
> 
> **Source**: `call:call_54c3d4dacfa74e2087859ee8` · `call:call_d46629c3d6c24165a5530c55`

### 10. Unregisters the subkey and self-deletes

`T1070.004` · Confidence **High** · Static

The uninstall branch deletes the HKCU\Software\<mutex name> subkey tree and launches cmd.exe to remove its own file through delayed deletion.

> **Evidence**: Uninstall rva=0x31A0 calls DeleteSubKeyTree("Software", name) and Interaction.Shell("cmd.exe /C Y /N /D Y /T 1 & Del "...)
> 
> **Source**: `call:call_de2a1895e41b489ebec06138` · `call:call_54c3d4dacfa74e2087859ee8` · `call:call_a5a99478794f4bdc8ce18b7e`


## IOCs (defanged)

### Network

> Grading note: network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they were validated in the controlled environment.

:::note
**Connection observed dynamically**: the sample actually opened TCP connections to this target (retrying several times within a short period).
:::

:::caution
**Real server side still unverified**: the connections/handshakes above were completed against a locally controlled emulation service; the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `bet[.]nnbetaq[.]com` | 443 | c2 | Dynamic | Observed |
| http | `hxxp://bet[.]nnbetaq[.]com/` | 80 | download | Dynamic | Observed |
| http | `hxxps://bet[.]nnbetaq[.]com/` | 443 | download | Dynamic | Observed |
| http | `hxxp://hi88[.]life/` | 80 | download | Dynamic | Observed |
| http | `hxxp://m[.]freybet440[.]com/` | 80 | download | Dynamic | Observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for triage reference only.

**Mutex**

- `01ofy6ilxmz7` (high confidence)

**Drop paths**

- `HKCU\Software\01ofy6ilxmz7` (high confidence)
- `%TEMP%\<random name>.exe` (high confidence)

**Registry**

- `HKCU\Software\01ofy6ilxmz7` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `bet[.]nnbetaq[.]com; hi88[.]life; m[.]freybet440[.]com` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `24 http/https variants: bet[.]nnbetaq[.]com, hi88[.]life and m[.]freybet440[.]com with their www./c2./backdoor. prefixes` | No | Static |
| `mutex` | `01ofy6ilxmz7` | Yes | Static |
| `splitter` | `\|'\|'\|` | Yes | Static |
| `campaign_id` | `TllBTiBDQVQ= (Base64-decodes to NYAN CAT)` | No | Static |
| `version` | `0.7d` | No | Static |
| `registry_key` | `HKCU\Software\01ofy6ilxmz7` | No | Static |
| `encoding` | `Base64 message encoding; GZip compression for plugins/updates; MD5 for host fingerprint` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `bet[.]nnbetaq[.]com`, `hxxp://bet[.]nnbetaq[.]com/`, `hxxps://bet[.]nnbetaq[.]com/` and `hxxp://hi88[.]life/` (ports 443, 80); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `HKCU\Software\01ofy6ilxmz7` and `%TEMP%\<random name>.exe` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence triage**: check registry key `HKCU\Software\01ofy6ilxmz7`; compare against the host service/scheduled task baseline.
- **Detection clue**: use the mutex `01ofy6ilxmz7` as a process/memory scanning signature.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- No anti-debug/anti-VM call sites were found: NtSetInformationProcess is only a P/Invoke declaration with no IL call to the method anywhere, so anti-debugging cannot be inferred from it.
- The 12 clr.dll patches reported by the memory scan are normal .NET JIT compilation behavior and are not evidence of process injection, hollowing or code-cave exploitation.
- No HKCU Run key, scheduled task or service creation was observed in this run, so the sample cannot be claimed to have boot autostart or service persistence.
- Keylogging, screen capture, camera and plugin loading have only code-capability and string evidence, and no actual data exfiltration was observed, so data theft cannot be claimed to have occurred in this analysis.
- No C2 session or command exchange was obtained, so its follow-up payloads, command-set details or data-exfiltration format cannot be asserted.
:::

## Analysis method and limitations

| Item | Value |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. On the dynamic side only connections and HTTP check-in requests were obtained, with no C2 responses/commands, so the RAT protocol implementation and follow-up payload delivery cannot be confirmed.
2. Keylogging, screen capture, camera capture, plugin loading and self-deletion were confirmed only at the code level and were not triggered within the observation window.
3. System telemetry contains no registry-write event from the sample process; HKCU\Software\01ofy6ilxmz7 is inferred from static code paths and was not dynamically confirmed.
4. The sample is resident by design and the observation window is limited, so update/plugin-pull behavior after the timeout may not be covered.
5. C2 domain resolution was answered by the sandbox's network emulation; the real infrastructure's availability and attribution cannot be established in an isolated environment.

## Evidence index

<details>
<summary>Expand 25 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `call_30d37241f95540bb89198488` | Sample triage | Hash/section-table/entropy/import-surface triage: 1 import, entropy 5.538, no structural anomalies |
| `call_af681a7832ac4736b0d3a02a` | PE structure parsing | PE structure: I386, 3 sections, entry RVA 0x6FBA, CLR directory present, no exports |
| `call_a5a99478794f4bdc8ce18b7e` | String extraction | ASCII/UTF-16 strings: kl/CAP/PLG, avicap32, GetAsyncKeyState, cmd.exe self-delete string, etc. |
| `call_c1a092000a7f49bfb965eb3e` | script | Parsed CLR metadata streams (#~/#Strings/#US) to locate the configuration heap |
| `call_d46629c3d6c24165a5530c55` | script | Decoded the #US user-string heap: 24 URLs, bet[.]nnbetaq[.]com, 443, 01ofy6ilxmz7, \|'\|'\|, TllBTiBDQVQ=, 0.7d |
| `call_eb2f132497a742d896b18821` | script | Parsed #Strings/method names: Stub, Main, HandleData, Plugin, Uninstall, GetHWID, SearchForCam, etc. |
| `call_54c3d4dacfa74e2087859ee8` | script | dnfile/dncil-based IL disassembly: Main download loop, Connect TcpClient logic, .cctor configuration assignments |
| `call_672c6bb552c8412081952f39` | script | Instruction-by-instruction listing of Connect: TcpClient(host,443), buffer/timeout setup, connect and send flow |
| `call_de2a1895e41b489ebec06138` | script | Registry read/write method IL: HKCU\Software\ + mutex name, CreateSubKey/SetValue/DeleteSubKeyTree |
| `call_685bc99b19fe41d4b57a6efa` | script | Whole-method scan: no call site for the NtSetInformationProcess P/Invoke exists |
| `call_5a532cafa4da4b5585ec421e` | Dynamic analysis platform | Dynamic detonation: host process PID 5004, candidates=1, 12 memory dumps, timeline generated |
| `call_1af22e1ad91f4278b15cbf77` | Dynamic artifact collection | Loader record: mode=dotnet, load_ok=true, module=Stub 0.0.0[.]0, dotnet_entry_invoked=true, still_running=true |
| `call_ec87b0da373c48bd850f3964` | Dynamic artifact collection | Watch timeline: process 5004 generations, dump records and durations |
| `call_b380ba0266ad40b086edfbe3` | Dynamic artifact collection | Network log: powershell.exe(5004) DNS/TCP80/TCP443 and HTTP GET requests to bet[.]nnbetaq[.]com and 24 URLs |
| `call_fbb863d75cdf4eec94a06d0c` | Dynamic artifact collection | System telemetry: repeated Dns query events from PID 5004 for bet[.]nnbetaq[.]com and their results |
| `call_b08a50aaf53042a382f2216c` | Dynamic artifact collection | Memory scan report: 12 JIT patches in clr.dll, no implanted PE/shellcode; hollows results only hit the monitoring tool itself |
| `dynamic_plan:ea7df8c3` | PE structure parsing | Byte-only precheck type pe_dotnet_exe, recommended tier windows_sandbox, anti-debug grading none |
| `dll_loader:ea7df8c3` | Memory dump | Object loader record: load_ok=True, call_attempted=True, call_ok=True, mode=dotnet |
| `c2_evidence:ea7df8c3` | Connection evidence extraction | Dynamic network monitoring recorded 4 connection attempts to bet[.]nnbetaq[.]com:443, bet[.]nnbetaq[.]com:80, hi88[.]life:80, m[.]freybet440[.]com:80; no complete session captured |
| `telemetry:ea7df8c3` | Dynamic telemetry | Dynamic telemetry recorded: 235 process/file events from monitored components; 23 tool/system noise entries filtered |
| `replay:njrat:14555` | Protocol replay verification | Local loopback replay passed: njrat encode/decode self-consistent, C2=bet[.]nnbetaq[.]com:443 (not a real server handshake) |
| `replay:njrat:14557` | Protocol replay verification | Local loopback replay passed: njrat encode/decode self-consistent, C2=hxxp://bet[.]nnbetaq[.]com/:80 (not a real server handshake) |
| `replay:njrat:14559` | Protocol replay verification | Local loopback replay passed: njrat encode/decode self-consistent, C2=hxxps://bet[.]nnbetaq[.]com/:443 (not a real server handshake) |
| `replay:njrat:14561` | Protocol replay verification | Local loopback replay passed: njrat encode/decode self-consistent, C2=hxxp://hi88[.]life/:80 (not a real server handshake) |
| `replay:njrat:14563` | Protocol replay verification | Local loopback replay passed: njrat encode/decode self-consistent, C2=hxxp://m[.]freybet440[.]com/:80 (not a real server handshake) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
