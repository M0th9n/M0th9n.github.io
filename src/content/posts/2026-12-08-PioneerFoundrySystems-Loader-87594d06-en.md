---
title: "Malware Sample Analysis: PioneerFoundrySystems Loader (PE · exe · 87594d06)"
listTitle: "PioneerFoundrySystems Loader · 87594d06"
published: 2026-12-08
draft: false
description: "Malicious (low confidence): PioneerFoundrySystems Loader · loader/implant/spyware · difficulty hard · dynamic sandbox + static decompilation"
tags: ["PioneerFoundrySystems Loader", "loader", "implant", "spyware", "PE"]
family: "PioneerFoundrySystems Loader"
behaviors: ["loader", "implant", "spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-PioneerFoundrySystems-Loader-87594d06"
---

> [!WARNING]
> **Verdict: Malicious** · Family **PioneerFoundrySystems Loader** (uncertain) · Confidence **Low**
> 
> Aliases: PioneerFoundrySystems
> 
> The sample is a loader built with Go 1.21.9; at runtime it maps an embedded native PE into private executable memory at 0x140000000 (memory scanning identifies it as an implant PE), and that module has GDI screen capture, desktop/window enumeration, and WMI/COM capabilities; in the real dynamic environment the sample resolves blue07[.]tattoo and repeatedly POSTs to port 443 forms carrying an hwid/tag identifier and encrypted data. All these behaviors were directly confirmed by dynamic observation, so it is judged a malicious loader/spy module.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **PioneerFoundrySystems Loader** · alias PioneerFoundrySystems · _uncertain_ |
| Confidence | **Low** |
| Behavior class | loader · implant · spyware |
| Difficulty | hard |
| First seen | 2026-12-06 11:58:41 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Map native payload in memory</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Screen capture and window enumeration</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Callback to C2 and report fingerprint</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">ChaCha20-encrypted upload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1041</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Collect system info via WMI</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd` |
| MD5 | _Not recorded_ |
| Size | 12,061,632 bytes (11.5 MB) |
| Type | PE · `exe` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T156C62A27BBD501F8D496DA34C1B99327A620BD8D973037936E11EEB42E317C4A729F48` |
| Compile time | invalid (0) |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.01 (`.text`) |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**8** behaviors in total, each backed by evidence; **4** are statically available and **4** were obtained through dynamic analysis.

### 1. Memory-mapped native payload

`T1620` · Confidence **High** · Dynamic

The Go loader maps the embedded native PE inside its own process at 0x140000000 as MEM_PRIVATE/PAGE_EXECUTE_READWRITE, not registered as a loaded module; memory scanning identifies it as an implant PE and successfully dumped a 264769-byte executable module.

> **Evidence**: memory scan: module=140000000, size=40000, MEM_PRIVATE, protection=0x40, implanted_pe=1; dump sha256=12863d342906ebf94a9f6d7ff8cb5e31a95ddd77fff79479e7bbedfd8d28c4d8
> 
> **Source**: `ref:4c98a0e8a0` · `ref:40e11db720` · `ref:6898f09837`

### 2. Screen capture and window enumeration

`T1113` · Confidence **High** · Static

The mapped native module imports GDI32's BitBlt/GetDIBits/CreateCompatibleBitmap/CreateCompatibleDC and USER32's GetForegroundWindow/GetWindowRect/OpenDesktopW/EnumDisplaySettingsW, providing the ability to grab the screen and enumerate desktops/foreground windows; user32/gdi32 were indeed loaded while the process ran.

> **Evidence**: dump import table: gdi32.BitBlt/GetDIBits, user32.GetForegroundWindow/GetWindowRect/OpenDesktopW; process module list includes user32.dll/gdi32.dll
> 
> **Source**: `ref:6898f09837` · `ref:7529e89572` · `ref:1c0b2473fe`

### 3. Callback to C2 and fingerprint reporting

`T1071.001` · Confidence **High** · Dynamic

The sample process resolved blue07[.]tattoo and established a TCP connection to 192.0.2[.]123:443, sending a POST form with a Chrome browser User-Agent: tag=f26332d3a0491d80f0849eb8805eb1a7&exp=1796267644&hwid=0137dfff850f0689d389fd2b7a15aa35; all three requests came from the same process.

> **Evidence**: network monitoring: DNS A blue07[.]tattoo; TCP 443; Host: blue07[.]tattoo; POST form contains tag/exp/hwid
> 
> **Source**: `ref:147b33285c` · `ref:e82f3005d4` · `ref:4c98a0e8a0`

### 4. ChaCha20-encrypted upload

`T1041` · Confidence **High** · Dynamic

The next two POSTs used multipart/form-data (access_token, type=0, file=data, about 1252 bytes) and application/octet-stream to upload encrypted data; the dumped module contains the ChaCha20 constant "expand 32-byte k", indicating the uploaded content is encrypted with ChaCha20.

> **Evidence**: network monitoring: multipart POST file=data 1252 bytes; memory dump string 0x3d060 "expand 32-byte k"
> 
> **Source**: `ref:e82f3005d4` · `ref:1c0b2473fe`

### 5. Collect system information via WMI

`T1082` · Confidence **Medium** · Dynamic

During execution the process loaded wbemprox.dll, wbemcomn.dll, wbemsvc.dll, and fastprox.dll, and the native module imports CoCreateInstance/CoInitializeSecurity/CoSetProxyBlanket, showing it queries host information through COM calls to WMI.

> **Evidence**: process module list: wbemprox/wbemcomn/wbemsvc/fastprox; dump imports: combase.CoCreateInstance, CoInitializeSecurity, CoSetProxyBlanket
> 
> **Source**: `ref:7529e89572` · `ref:6898f09837`

### 6. Disguised as a railway simulation program

`T1036` · Confidence **High** · Static

The payload is delivered as a WINDOWS_GUI subsystem binary and contains many railway dispatch-themed strings (SCEN_%d, railway: telegraph, SIGNALLING/LOCOMOTIVE, etc.) plus CSV/base32/DOT output logic; the main package symbols are obfuscated and the build module name is PioneerFoundrySystems, used to conceal its real function.

> **Evidence**: Go build info path=PioneerFoundrySystems; .rdata railway-themed strings; symbols main.LDGieP0rLBR8k and other random names
> 
> **Source**: `ref:938d9ae98e` · `ref:db012c6a92`

### 7. Base32/CSV encoded payload

`T1140` · Confidence **Medium** · Static

main.150720 combines calls to encoding/csv, encoding/base32, crypto/md5, and encoding/binary to read and verify chunked data, and main.13fb00 writes CSV with the same encoding; the error string is "stage3 rope extraction failed", showing the built-in payload/config uses base32+CSV+MD5 chunked packaging.

> **Evidence**: symbols: main.150720 -> csv.NewReader/base32.DecodeString/md5.Sum; main.13fb00 -> base32.EncodeToString/csv.NewWriter; string stage3 rope extraction failed
> 
> **Source**: `ref:938d9ae98e` · `ref:ad36e58503`

### 8. Dynamic resolution of Win32 interfaces

`T1129` · Confidence **High** · Static

Apart from the Go runtime, only kernel32 is statically imported; several functions in the main package resolve interfaces at runtime via syscall.LoadLibrary/GetProcAddress, and main.main directly calls LazyProc.Call and SyscallN, reducing import table readability.

> **Evidence**: import table only kernel32.dll, 45 entries; main.fK8vp4HYUw/eUAYRa7LsGW/n6h1P call LoadLibrary+GetProcAddress; main.main calls LazyProc.Call/SyscallN
> 
> **Source**: `ref:dcb737b329` · `ref:ad36e58503`


## IOCs (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether they have been verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://blue07[.]tattoo/` | 443 | c2 | Dynamic | Observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `blue07[.]tattoo` | Yes | Dynamic |
| `c2_port` | `443` | Yes | Dynamic |
| `c2_uri` | `/` | Yes | Dynamic |
| `http_method` | `POST` | Yes | Dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0[.]0 Safari/537.36` | No | Dynamic |
| `encryption_algo` | `ChaCha20 (expand 32-byte k)` | Yes | Static |
| `hwid` | `0137dfff850f0689d389fd2b7a15aa35` | Yes | Static |
| `campaign_tag` | `f26332d3a0491d80f0849eb8805eb1a7` | Yes | Static |
| `upload_format` | `multipart/form-data (access_token,type,file)` | No | Dynamic |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://blue07[.]tattoo/` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware or a file encryptor: ChaCha20 is used only for encrypting C2 upload data, and no file encryption or ransom note was observed within the dynamic window.
- Do not assert disk persistence: this observation found no dropped files, services, scheduled tasks, or registry writes; persistence capability was not proven.
- Do not treat it as a pure railway simulation/computation tool: the railway-themed strings are only a disguise layer; the sample has already expanded a native PE in memory and reached out to C2.
- Do not claim full interactive remote control capability: only uplink uploads and system information collection were observed; no evidence of executing delivered commands or remote desktop control was obtained.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `12863d342906ebf94a9f6d7ff8cb5e31a95ddd77fff79479e7bbedfd8d28c4d8`) |

**Limitations and pending verification**

1. No file drops, service/scheduled task/registry persistence were observed within the dynamic window; behavior with longer delays or after reboot cannot be ruled out.
2. The uploaded body is ChaCha20-encrypted and network monitoring returned default responses; no real server-side commands were obtained, and C2 protocol details (task delivery, downloads) could not be confirmed.
3. The family name lacks vendor/YARA/multi-engine corroboration and is based only on the sample's own Go module path and behavior characteristics, so it is a candidate name.
4. The Go binary is about 12MB and the main package symbols are obfuscated, so static decompilation did not fully recover all functions; some capability judgments rely on the import table, symbol table, and dynamic behavior.
5. The emulation channel failed to initialize due to a missing bcryptprimitives.dll and serves only as a supplement; the relevant conclusions are based on the real dynamic run and memory forensics.

## Evidence Index

<details>
<summary>Expand 15 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:d16e9c7ffe` | Sample triage | Hash/sha256=87594d06…, 8 sections, entropy and packing score 0 |
| `ref:db012c6a92` | PE structure parsing | AMD64 GUI PE, entry RVA 0x5f3a0, only 1 DLL imported |
| `ref:dcb737b329` | Import table parsing | Only kernel32.dll, 45 symbols, imphash 4f2f006e… |
| `ref:938d9ae98e` | String extraction | 7258 ASCII strings, including Go build ID and railway-themed strings |
| `ref:c37c5bc60a` | dyn.run | Emulation failed before heap initialization due to missing bcryptprimitives.dll |
| `ref:4c98a0e8a0` | Dynamic analysis platform | Real detonation pid 4728; timeline/dump/rollback completed |
| `ref:40e11db720` | dynamic-artifact | Memory scan judged implanted_pe=1 (0x140000000, MEM_PRIVATE, RWX) |
| `ref:7529e89572` | dynamic-artifact | Process module list includes ws2_32/winhttp/wbemprox/gdi32/user32, etc. |
| `ref:147b33285c` | dynamic-artifact | Network monitoring: DNS blue07[.]tattoo and TCP 443 connection from sample identity |
| `ref:e82f3005d4` | dynamic-artifact | POST form tag/exp/hwid and multipart encrypted file upload |
| `ref:1c0b2473fe` | dynamic-artifact | Dumped module contains hxxps://blue07[.]tattoo, tag, hwid, and ChaCha20 constants |
| `ref:ad36e58503` | script | COFF symbol table parsing: 79 main.* functions and stdlib call relationships |
| `c2_evidence:87594d06` | Connection evidence extraction | Dynamic network monitoring recorded 2 connection attempts to blue07[.]tattoo:443; full session not captured |
| `telemetry:87594d06` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 121; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:87594d06:4728` | Process event monitoring | Short-lived process event: 87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd.exe (pid 4728; MD5=8F9D74578972EECD620BD20F1C0F1C0A,SHA256=87594D06CD82E30362186E0C3BF46327151E6A174930AA50ACF7D980D8B1FBFD,IMPHASH=4F2F006E2ECF7172AD368F8289DC96C1) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
