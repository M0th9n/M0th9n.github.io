---
title: "Malware Sample Analysis: Unclassified Chrome-update impostor (loader) (PE · exe · b7689a72)"
published: 2026-11-30
draft: false
description: "Malicious (low confidence): Unclassified Chrome-update impostor (loader) · loader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["loader","PE"]
behaviors: ["loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-Unclassified-Chrome-update-impostor-loader-b7689a72"
---

> [!WARNING]
> **Verdict: malicious** · Family **Unclassified Chrome-update impostor (loader)** (doubtful) · Confidence **low**
> 
> Aliases: Fake Google Update, Chrome impersonation loader
> 
> The binary masquerades as a Google updater (CompanyName=Google LLC, OriginalFilename=Chrome.exe), yet internally it is a compile-time obfuscated binary with 11343 functions, encrypted resources and 9.7MB of filler overlay data, with built-in rdtsc/int 2Dh/cpuid anti-debugging and environment fingerprint collection, plus a capability surface of key polling + HTTP client. All of the above masquerading, obfuscation and anti-analysis traits were directly evidenced in this environment; the sample stayed silent when actually executed in the isolated environment — no files dropped, no outbound connections — so the final payload and C2 cannot yet be confirmed.

## Overview

| Item | Content |
|:--|:--|
| Family | **Unclassified Chrome-update impostor (loader)** · aliases Fake Google Update, Chrome impersonation loader · _doubtful_ |
| Confidence | **Low** |
| Behavior class | loader |
| Difficulty | hard |
| First seen | 2026-11-30 02:24:57 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as Google updater</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Constant-unfolded obfuscated code</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Encrypted resources, size inflation</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Built-in anti-debug probes</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Silent residence in sandbox</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7` |
| MD5 | _Not recorded_ |
| Size | 15,654,912 bytes (14.9 MB) |
| Type | PE · `exe` |

## Behavior analysis

A total of **8** behaviors, each backed by evidence; **6** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Masquerading as a Google updater

`T1036.005` · Confidence **high** · Static

The RT_VERSION resource declares CompanyName=Google LLC, ProductName/FileDescription=Google Update Setup (x86), OriginalFilename=Chrome.exe and version 152.0.7822.45, but the binary is neither a validly signed Google update component, and its self-described product name and file name contradict each other; this is brand impersonation.

> **Evidence**: RT_VERSION(StringFileInfo 040904b0) starting at rva 5921750: CompanyName=Google LLC / OriginalFilename=Chrome.exe / ProductVersion=152.0.7822.45
> 
> **Source**: `ref:476f47d811` · `ev-000014`

### 2. Constant-unfolded obfuscated code

`T1027` · Confidence **high** · Static

The code body is 2.29MB and is identified as 11343 functions; within function bodies, constant-splitting sequences of mov r64, imm64 followed by xor with a constant recur repeatedly along with repeated junk instructions; normal business code would not show this density, so this is compile-time code obfuscation.

> **Evidence**: decompile_symbols function_count=11343; .text entropy 6.049; byte sequence 48 B9 <imm64> 48 BA <imm64> 48 31 D1 repeats frequently in .text
> 
> **Source**: `ref:60487c9fd1` · `ev-000003` · `ref:1406d8d5b2`

### 3. Resource encryption and size inflation

`T1027` · Confidence **high** · Static

The icon and version resource data are ciphertext on disk (the .rsrc data blocks appear as repeated ciphertext blocks), and 9756672 bytes of overlay data are appended to the end of the file, filled at a fixed stride with repeated decoy strings (such as ID=L~X) and random bytes; no complete PE was found within it, a technique of evading detection with filler data.

> **Evidence**: overlay data starts at file offset 5898240; length 9756672; stride 50 repeated ID=L~X; at offset 258086 the names chrome_frame.bm_ / chrome_update.dl_ appear
> 
> **Source**: `ref:2184c649c0` · `ev-000011` · `ev-000004`

### 4. Built-in anti-debug probes

`T1622` · Confidence **medium** · Static

Static analysis identified an rdtsc timing-delta check (rva 98164), the int 2Dh anti-debugging instruction (rva 495946) and a cpuid probe (rva 95076), used to determine whether it is in an analysis/virtual environment.

> **Evidence**: rva 98164 rdtsc; rva 495946 int 2Dh; rva 95076 cpuid
> 
> **Source**: `ref:6eac7930eb`

### 5. Collecting host environment fingerprints

`T1082` · Confidence **high** · Static

Function FUN_140008180 calls GetLocaleInfoA, GetSystemTime, GetTimeZoneInformation, GetUserDefaultLCID and GetSystemInfo in sequence, and reads HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BuildNumber, then Sleep(0x1e) and times it with GetTickCount; this is environment fingerprinting and timing-delta probing.

> **Evidence**: 0x140008180 decompilation: RegOpenKeyExA/RegQueryValueExA(BuildNumber) + Sleep(0x1e) + GetTickCount
> 
> **Source**: `ref:d6c6ec8644` · `ref:d5019ff4a9`

### 6. Key-press and HTTP capability

`T1056.001` · Confidence **medium** · Static

The import table contains USER32!GetAsyncKeyState/GetKeyState (key state polling) and WINHTTP!WinHttpOpen/WinHttpCloseHandle (HTTP client); together they provide the capability surface for local key collection and HTTP exfiltration, but neither was observed actually triggered in this run.

> **Evidence**: pe_imports: USER32!GetAsyncKeyState(iat_rva 5863584), GetKeyState(5863616); WINHTTP!WinHttpOpen(5863720), WinHttpCloseHandle(5863712), corresponding IAT thunks 0x140022e4c8 / 0x140022e708
> 
> **Source**: `ref:49e54398ab` · `ref:c1ec4ecb30`

### 7. Silent residence in the sandbox

`T1497` · Confidence **medium** · Dynamic

The sample started under the GUI subsystem in the isolated environment; within the observation window only its own single process appeared and stayed alive, it spawned no child processes and showed no interactive window actions; combined with the built-in environment fingerprinting and anti-debug probes, this matches behavior suppression after recognizing the analysis environment (inference).

> **Evidence**: dynamic timeline: candidate_count=1, pid 424 first appeared at 04:02:20, no new processes afterwards; memory scan of 42 modules found 0 hook/replace/injection
> 
> **Source**: `ref:2ca4d2d1c3` · `ref:69459c5ed2` · `ref:75f3b9f153`

### 8. No outbound connections, no persistence at runtime

`T1071.001` · Confidence **high** · Dynamic

Throughout the observation window the sample initiated no DNS/HTTP/TCP sessions (all requests in the network monitoring log came from system update components), and added no files, Run keys, services or scheduled tasks; HTTP exfiltration capability exists but was not triggered.

> **Evidence**: network monitoring log: no request records for pid 424, domain list all Microsoft/DigiCert system domains; telemetry diff: no new sample items in Run keys or services; process file count file_count=0
> 
> **Source**: `ref:0cc1950b7a` · `ref:69a5d96970` · `ref:69459c5ed2`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis method and limitations" at the end of this report for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `user_agent` | `Mozilla/5.0` | No | Static |
| `config_blob` | `Encrypted built-in config/payload area (.data entropy 7.7, about 4.3KB; .rsrc resource ciphertext; 9756672-byte overlay data at end of file); no plaintext recovered this time` | Yes | Static |
| `env_probe` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BuildNumber + locale/LCID/timezone/GetSystemInfo + Sleep(30ms)/GetTickCount` | No | Static |

## Common misjudgments

:::important
The following conclusions **are easy to misjudge**; please note them when citing this report.

- No C2 communication, file drop or persistence was observed this time, so specific C2 addresses, URIs or callback ports cannot be asserted.
- Importing GetAsyncKeyState/WinHttpOpen only shows the capability surface for key collection and HTTP exfiltration; no actual keylogging or data return was observed in this run.
- Although the sample masquerades as a Google update/Chrome program, no installation, bundling or promotion behavior was observed; the masquerade alone does not prove it is an adware bundle installer.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and open questions**

1. The built-in string table, resources and appended data are all encrypted or decoy-filled; no C2 or configuration plaintext was recovered in the static phase, and no post-decryption network behavior was seen within the dynamic window.
2. Within the observation window the sample initiated no network activity, dropped no files and wrote no persistence, so family attribution and the final payload cannot be confirmed from this; the behavior suppression may be related to the built-in environment recognition/anti-debug probes.
3. The version resource borrows the Google identity and cannot be used to infer the real origin; no external engine naming or vendor YARA corroboration was obtained, so the family is recorded only as a candidate.
4. The 9756672-byte overlay data at the end of the file could not be unpacked into an executable stage2, nor can it be ruled out that it is size-inflation filler.

## Evidence index

<details>
<summary>Expand 21 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and imphash 7456f96ad733f826d1bc36c486ce8cab |
| `ev-000003` | scan.entropy | .text entropy 6.049 (2.29MB code body) |
| `ev-000004` | scan.entropy | .data entropy 7.7 (4.3KB suspected encrypted config area) |
| `ev-000011` | scan.entropy | .rsrc 3.857, size 48936 |
| `ev-000014` | String extraction | 2858 ASCII / 25 UTF16, few plaintext strings, mostly ciphertext and decoys |
| `ev-000015` | decompile.ghidra | FUN_140008180: locale/timezone/system info + BuildNumber read + Sleep/GetTickCount |
| `ref:476f47d811` | strings-extract | RT_VERSION plaintext: Google LLC / Google Update Setup (x86) / Chrome.exe / 152.0.7822.45 |
| `ref:60487c9fd1` | decompile.symbols | 11343 functions identified, entry rva 5152 |
| `ref:49e54398ab` | Import table parsing | 17 DLLs / 111 imports, including GetAsyncKeyState, WinHttpOpen, RegQueryValueExA |
| `ref:6eac7930eb` | unpack.antidebug | rdtsc / int 2Dh / cpuid, three anti-analysis techniques |
| `ref:2184c649c0` | overlay-scan | overlay data 9756672 bytes, stride 50 decoy strings and chrome_*.bm_ names, no embedded PE |
| `ref:2ca4d2d1c3` | Dynamic analysis platform | Real detonation in isolated environment: 1 candidate process, 5 memory dumps collected then rolled back |
| `ref:69459c5ed2` | watch-timeline | pid 424 appeared at 04:02:20, no new processes within the observation window, file_count=0 |
| `ref:75f3b9f153` | memory-scan | 42 modules scanned: hooked/replaced/implanted all 0 |
| `ref:0cc1950b7a` | network-monitor | no DNS/HTTP sessions initiated by the sample process, requests all came from system update components |
| `ref:69a5d96970` | telemetry-diff | Run key/service/certificate diff shows no new persistence items from the sample |
| `ref:0b68ad4294` | emu.run | emulation stopped at TLS initialization stage (only InitializeCriticalSection); no behavior obtained |
| `ref:1406d8d5b2` | code-scan | constant-splitting sequence 48 B9 <imm64> 48 BA <imm64> 48 31 D1 appears frequently in .text |
| `ref:c1ec4ecb30` | iat-thunk-scan | IAT thunk locations for GetAsyncKeyState/WinHttpOpen/RegQueryValueExA etc. |
| `telemetry:b7689a72` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 103; ETW short-lived process events 1; tool/system noise filtered 22 |
| `etw:b7689a72:424` | Process event monitoring | Short-lived process event: b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7.exe (pid 424; MD5=2BF29FC0B39FC56CA015B3BB40702276,SHA256=B7689A7236E89E426A5ABD86A2C15972A145854F6785AB6184D88012A52BA6D7,IMPHASH=7456F96AD733F826D1BC36C486CE8CAB) |

</details>

---

_The sample in this report is not public; IOCs are defanged; for security research only._
