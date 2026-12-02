---
title: "Malware Sample Analysis: Olympic (PE · exe · ce03e3f5)"
published: 2026-12-01
draft: false
description: "Malicious (confidence medium): Olympic · rat/backdoor/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["Olympic","rat","backdoor","implant","PE"]
family: "Olympic"
behaviors: ["rat","backdoor","implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-Olympic-ce03e3f5"
---

> [!WARNING]
> **Verdict: malicious** · Family **Olympic** (doubtful) · Confidence **medium**
> 
> Aliases: Olympic RAT, OlympicProject
> 
> The sample is a Windows x64 C++ program without a digital signature, with a built-in plaintext OCFG configuration pointing to a fixed public server; it has complete remote-control capabilities including WebRTC desktop video, hidden-desktop keyboard/mouse injection, keylogging, remote terminal, file/process management, clipboard, URL download, module directory delivery and in-memory loading, module autostart registry, and self-deletion. In the isolated Windows sandbox it actually runs and continuously reaches out to the hardcoded server, repeatedly initiating WebSocket publisher handshakes and reporting the device identifier, consistent with a remote-control implant, and is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Olympic** · aliases Olympic RAT, OlympicProject · _doubtful_ |
| Confidence | **medium** |
| Behavior class | rat · backdoor · implant |
| Difficulty | medium |
| First seen | 2026-12-01 12:28:32 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Parse embedded OCFG config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Register WebSocket publisher</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Query public IP geolocation</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1614</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Collect device/browser inventory</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Capture desktop, stream video</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd` |
| MD5 | _not recorded_ |
| Size | 8,458,752 bytes (8.1 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**11** behaviors in total, each backed by evidence; **9** are available statically and **2** were obtained through dynamic analysis.

### 1. Parse embedded OCFG configuration

`T1027` · Confidence **high** · static

At startup reads the plaintext OCFG configuration block from the .olcfg section, obtaining the server address, build tag and recovery flag as default parameters for subsequent network and module flows.

> **Evidence**: .olcfg RVA 0x808600 / file offset 0x7FD600: 'OCFG' + 'server=hxxp://193[.]32[.]204[.]47' + 'build-tag=blackboobie' + 'recovery-flags=1'; this section has entropy 0.2 and is unencrypted.
> 
> **Source**: `ev-000019` · `ev-000018`

### 2. Register WebSocket publisher

`T1071.001` · Confidence **high** · dynamic

After running, accesses port 8080 of the hardcoded server, initiates a /ws/publisher WebSocket handshake carrying the device ID and device name, and reconnects in a loop; request headers carry a dedicated UA and X-Device-Token.

> **Evidence**: dynamic network: from about 7 seconds after startup it repeatedly connects to TCP 193[.]32[.]204[.]47:8080, GET /ws/publisher?deviceId=d35ad1a2f56e2b2a6a0174d2a12b85a8&deviceName=Olympic-local, UA OlympicSignaling/0.1; process memory logs contain 'Publisher handshake HTTP 200', no 101 upgrade seen.
> 
> **Source**: `ev-000021` · `call:call_aaaedf537c634859b06f5977`

### 3. Query public IP geolocation

`T1614` · Confidence **high** · dynamic

After startup it makes an HTTPS geolocation query to ipwho[.]is with UA OlympicPackage/1; in the emulated network the returned content has no parsable fields and the sample memory log records geo-error, but the query action itself did occur.

> **Evidence**: dynamic network: DNS query ipwho[.]is → 192.0.2[.]123:443, GET / UA OlympicPackage/1; process memory log 'geo-error=geolocation response carried no usable fields'.
> 
> **Source**: `ev-000021` · `call:call_aaaedf537c634859b06f5977`

### 4. Collect device and browser inventory

`T1082` · Confidence **high** · static

Collects a device profile: reads MachineGuid, processor model, network adapters, graphics cards and computer name, and enumerates browser installation paths for Chrome, Edge, Firefox, Brave, Opera, Tor, assembling device-profile and browserInventory data.

> **Evidence**: strings device-profile / browserInventory, MachineGuid, ProcessorNameString, HARDWARE\DESCRIPTION\System\CentralProcessor\0, and Chrome/Edge/Firefox/Brave/Opera/Tor paths; imports GetAdaptersAddresses, CreateDXGIFactory1, GetComputerNameExW.
> 
> **Source**: `ev-000020` · `ev-000018`

### 5. Capture desktop and stream video

`T1113` · Confidence **high** · static

Enables H.264 desktop video streaming over a WebRTC data channel, providing screen-frame capture and bitstream-sending interfaces for the remote side to continuously view the victim host's desktop.

> **Evidence**: strings desktop-video, ScreenViewerCaptureFrame, ScreenViewerStreamBegin, h264, profile-level-id=42e01f, and libdatachannel/rtc::impl::Track related symbols.
> 
> **Source**: `ev-000020`

### 6. Inject hidden-desktop keyboard/mouse input

`T1021` · Confidence **high** · static

Provides remote keyboard/mouse input injection interfaces, including both host-desktop and hidden-desktop paths, and can park a hidden desktop window, enabling covert operations on the user's desktop.

> **Evidence**: strings desktop-input, ScreenViewerInputSubmit, HostDesktopInputSubmit, HiddenDesktopInputSubmit, HiddenDesktopParkWindow, ScreenViewerReleaseInput.
> 
> **Source**: `ev-000020` · `ev-000018`

### 7. Record and send back keyboard input

`T1056.001` · Confidence **high** · static

Built-in input logger polls, processes and flushes keystroke events according to configuration, places the input log into the outgoing queue, and can send it back over the control channel.

> **Evidence**: strings InputLoggerPoll, InputLoggerProcessRemote, InputLoggerFlush, InputLoggerConfigure, input-logger-control, device-input-log, InputLoggerAllowlist.
> 
> **Source**: `ev-000020`

### 8. Provide remote terminal and file management

`T1059` · Confidence **high** · static

Implements remote terminal control, file listing/upload/download/delete, and process and task management operations, forming a complete manual operation surface.

> **Evidence**: strings terminal-control, device-terminal, TerminalHandleControl, file-manager-list, FileManagerPerformAction, upload-chunk, file-download-chunk, ProcessManagerPerformAction, task-manager-action.
> 
> **Source**: `ev-000020`

### 9. Download and load modules in memory

`T1620` · Confidence **high** · static

Obtains the module list from the server directory and pin documents, verifies module ID, size and SHA256, then downloads the module image and loads and starts it via memory mapping, avoiding executable modules landing on disk.

> **Evidence**: strings /api/modules/catalog, /api/modules/pins, fetchPinnedModule, Module SHA256 mismatch, Module package downloaded and hash verified in memory, Image mapping backend unavailable, Image is not PE32+, ModuleExecutionController.
> 
> **Source**: `ev-000020` · `ev-000018`

### 10. Write module autostart configuration

`T1547.001` · Confidence **medium** · static

Maintains module autostart records, able to create, read, write, flush and delete module autostart entries under HKCU, so that delivered modules are reloaded at subsequent logons.

> **Evidence**: wide string HKCU\Software\OlympicProject\ModuleAutostart; log strings Module autostart registry create/read/write/flush/delete, Module autostart saved/loaded/cleared.
> 
> **Source**: `ev-000020` · `ev-000021`

### 11. Perform self-deletion cleanup

`T1070.004` · Confidence **high** · static

After receiving a self-deletion command, generates a batch script that first ends its own process, waits for handles to be released, then deletes the current executable and the script, completing trace cleanup.

> **Evidence**: strings SelfRemoveController, olympic-client-remove-, @echo off, taskkill /pid, timeout /t 2, del /f /q "%EXE%", CreateProcessW(cmd self-remove).
> 
> **Source**: `ev-000020`


## IOC (defanged)

### Network

:::note
**Connection observed dynamically**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://193[.]32[.]204[.]47:8080/ws/publisher` | 8080 | c2 | dynamic | observed |
| http | `hxxp://193[.]32[.]204[.]47:8787` | 8787 | exfil | static | ⏳ not observed |
| http | `hxxp://193[.]32[.]204[.]47:8080/api/modules/catalog` | 8080 | download | dynamic | observed |
| http | `hxxp://193[.]32[.]204[.]47:8080/api/modules/pins` | 8080 | download | dynamic | observed |

### Host

**Mutex**

- `Global\OlympicIdentity-<device-derived suffix>`

**Registry**

- `HKCU\Software\OlympicProject\Identity`
- `HKCU\Software\OlympicProject\ModuleAutostart`
- `HKCU\Software\DesktopStreamClient`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `193[.]32[.]204[.]47` | yes | static |
| `c2_port` | `8080` | yes | static |
| `c2_uri` | `/ws/publisher` | yes | static |
| `recovery_server` | `hxxp://193[.]32[.]204[.]47:8787` | yes | static |
| `module_catalog_uri` | `/api/modules/catalog` | yes | static |
| `module_pins_uri` | `/api/modules/pins` | yes | static |
| `build_tag` | `blackboobie` | yes | static |
| `recovery_flags` | `1` | yes | static |
| `device_name` | `Olympic-local` | yes | dynamic |
| `user_agent_signaling` | `OlympicSignaling/0.1` | yes | static |
| `user_agent_package` | `OlympicPackage/1` | yes | static |
| `geo_lookup_url` | `hxxps://ipwho[.]is/` | no | static |
| `identity_registry` | `HKCU\Software\OlympicProject\Identity` | yes | static |
| `module_autostart_registry` | `HKCU\Software\OlympicProject\ModuleAutostart` | yes | static |
| `mutex_prefix` | `Global\OlympicIdentity-` | yes | static |
| `transport_crypto` | `DTLS-SRTP (AES-GCM)` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- No file encryption, extension rewriting or ransom notes were observed, so it should not be judged as ransomware.
- Although the sample enumerates browser installation paths and uploads a browser inventory, no behavior of reading browser password stores, cookies or Local State was observed, so it should not be judged a stealer on this basis alone.
- The comsvcs.dll MiniDump process appearing within the run window belongs to analysis-side forensic dumping, should not be attributed to the sample, and cannot be used to claim that the sample dumped LSASS credentials.
- No actual behavior of service installation or scheduled task creation was observed, so the registry autostart capability should not be expanded into landed service/scheduled-task persistence.
- The server only returned HTTP 200 without completing the WebSocket 101 upgrade, and no modules or commands were received, so it should not be claimed that a complete C2 session was established or that a second-stage payload was delivered.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The network emulation layer only returned HTTP 200 to the WebSocket upgrade request and did not establish a 101 session, so capabilities such as module delivery, autostart writing, and terminal/file/desktop control only have static evidence, and no real C2 command stream was obtained.
2. Memory scanning found no injected PE or shellcode, the module download and memory-mapping flow was not triggered within the run window, and the 8787 recovery reporting endpoint appears only in the process memory configuration and was not connected to.
3. The creation/writing of HKCU\Software\OlympicProject\Identity and ModuleAutostart was not captured in system telemetry; their existence is inferred from strings, registry APIs and related log strings and still needs dynamic confirmation.
4. The geolocation query returned unparsable content, and the victim host's actual geolocation data could not be recovered.
5. The sample's behavior in the emulated network and controlled Windows 10 environment may differ from a real Internet environment; the server-side subsequent commands and module content are unknown.

## Evidence index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | SHA256/MD5/SHA1 and file size |
| `ev-000002` | scan.imphash | imphash=68a3be48eb9756abb32f10ec4fed68b2 |
| `ev-000018` | String extraction | 31,748 ASCII/UTF-16 strings, including Olympic project identifiers, capability strings and network endpoints |
| `ev-000019` | evidence.record | Parsed the plaintext configuration embedded in .olcfg: server/build-tag/recovery-flags |
| `ev-000020` | evidence.record | Capability strings and C++ namespace evidence summary: desktop/input/terminal/file/module/autostart/self-deletion |
| `ev-000021` | evidence.record | Sandbox run and memory forensics: WebSocket reconnection, GeoIP query, recovery reporting endpoint, no module downloaded |
| `call:call_8f955e6e41404a149320fb1a` | PE structure parsing | PE header/section table/data directories: AMD64 GUI, 10 sections, unsigned, entry RVA 0x5B3B50 |
| `call:call_dc54a7b2f52044bdb81ee6cb` | Import table parsing | 12 DLLs, 298 imports: WinHTTP/WebSocket, WS2_32, CRYPT32, ADVAPI32 registry, CreateProcessW, VirtualAlloc/Protect |
| `call:call_aaaedf537c634859b06f5977` | Dynamic analysis platform | Isolated Windows sandbox run: process 4228 started, network capture, memory dumps and telemetry artifacts |
| `c2_evidence:ce03e3f5` | Connection evidence extraction | Dynamic network monitoring recorded 6 connection attempts to 193.32.204[.]47:8080; no complete session captured |
| `telemetry:ce03e3f5` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 111; ETW short-lived process events 1; tool/system noise filtered 22 |
| `etw:ce03e3f5:4228` | Process event monitoring | Short-lived process event: ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd.exe (pid 4228; MD5=95108715D59B3904BCBFC339EBDBF002,SHA256=CE03E3F521E4FB79DEF19654A3D9B99119EC127004B7760927CC7D198161B7FD,IMPHASH=1637B8E12BF18A63470A7889FB2C8F9B) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
