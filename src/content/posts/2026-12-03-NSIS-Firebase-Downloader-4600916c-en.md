---
title: "Malware Sample Analysis: NSIS/Firebase Downloader (PE · exe · 4600916c)"
listTitle: "NSIS/Firebase Downloader · 4600916c"
published: 2026-12-03
draft: false
description: "Malicious (low confidence): NSIS/Firebase Downloader · loader/downloader/dropper · difficulty medium · dynamic sandbox + static decompilation"
tags: ["NSIS/Firebase Downloader", "loader", "downloader", "dropper", "PE"]
family: "NSIS/Firebase Downloader"
behaviors: ["loader", "downloader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-NSIS-Firebase-Downloader-4600916c"
---

> [!WARNING]
> **Verdict: Malicious** · Family **NSIS/Firebase Downloader** (uncertain) · Confidence **Low**
> 
> Aliases: Firebase dead-drop loader, NSIS downloader, PPI loader (candidate)
> 
> The file is a GUI installer produced by Nullsoft Install System 3.06.1, with its version information and file/directory names disguised using random dictionary words; in real execution, its spawned processes continuously poll a .bin download point on Firebase Storage over HTTPS while masquerading as the Firefox browser, and randomly named payload/config staging paths under Pictures and %TEMP% appear in memory. These behaviors constitute typical downloader/loader activity, and the sample is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **NSIS/Firebase Downloader** · Aliases Firebase dead-drop loader, NSIS downloader, PPI loader (candidate) · _uncertain_ |
| Confidence | **Low** |
| Behavior classes | loader · downloader · dropper |
| Difficulty | medium |
| First seen | 2026-12-02 07:33:44 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Launched as an NSIS installer package</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Polls Firebase to download payloads</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as Firefox over HTTPS</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Stages payload in a random directory</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Reads/writes INI in Temp directory</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6` |
| MD5 | _not recorded_ |
| Size | 1,200,264 bytes (1.1 MB) |
| Type | PE · `exe` |
| IMPHASH | `6e7f9a29f2c85394521a08b9f31f6275` |
| TLSH | `T11C45F143BE848DD7DA36E9354AE65B33562BAC7268B5C2C3E6D47309403189DBF03B52` |
| Compile time | 2020-08-01 02:41:11 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.47 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**7** behaviors in total, each backed by evidence; **3** are obtainable statically and **4** were obtained through dynamic analysis.

### 1. Launched as an NSIS installer package

`T1204.002` · Confidence **High** · Dynamic

The sample is a GUI installer produced by Nullsoft Install System 3.06.1; after the process starts it unpacks the embedded install script and creates multiple child processes identical to its own image.

> **Evidence**: decompilation of entry 0x4034a2 shows GetTempPathW/CreateProcessW/ShellExecuteExW; the resource manifest is Nullsoft.NSIS.exehead v3.06.1; dynamic process timeline pid 1568 → 7188/4484 → 1688
> 
> **Source**: `ev-000010` · `ev-000009` · `ref:b419c97ec5`

### 2. Polls Firebase to download payloads

`T1105` · Confidence **High** · Dynamic

At runtime it issues GET requests to a fixed object path on Firebase Storage at about 10-second intervals, attempting to download the .bin second-stage payload; this repeated at least 8 times within the analysis window.

> **Evidence**: network monitoring 01:02:24–01:05:15, pid 4484 requests /v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39.bin?alt=media&token=…
> 
> **Source**: `ev-000012`

### 3. Masquerades as Firefox over HTTPS

`T1071.001` · Confidence **High** · Dynamic

The download requests use the Firefox/160.0 User-Agent and are sent over HTTPS on port 443 to a public cloud storage domain, hiding the download channel behind a legitimate cloud service.

> **Evidence**: network monitoring captured the full request headers: GET /v0/b/… HTTP/1.1, Host: firebasestorage[.]googleapis[.]com, User-Agent: Mozilla/5.0 … Firefox/160.0
> 
> **Source**: `ev-000012`

### 4. Stages payload in a random directory

`T1074.001` · Confidence **Medium** · Static

Paths that write downloaded content into randomly named directories under the user's Pictures folder appear in the process memory; the file name is a random word plus a .bin suffix, used to stage the second stage.

> **Evidence**: memory dump string C:\Users\analyst\Pictures\Collegiality37\arbejdstager.bin
> 
> **Source**: `ev-000013`

### 5. Reads/writes INI in Temp directory

`T1074.001` · Confidence **Medium** · Static

A .ini configuration path inside a randomly named directory under %TEMP% appears in the process memory; together with the imported GetPrivateProfileStringW/WritePrivateProfileStringW it is used to save or read runtime configuration.

> **Evidence**: memory dump string C:\Users\analyst\AppData\Local\Temp\phenyldiethanolamine\asbestsag.ini; the import table contains GetPrivateProfileStringW/WritePrivateProfileStringW
> 
> **Source**: `ev-000013` · `ev-000009`

### 6. Spawns copies of its own image

`T1106` · Confidence **High** · Dynamic

Within seconds the installer process spawns multiple child processes with completely identical image paths and SHA256, forming a self-replicating multi-process execution chain.

> **Evidence**: process timeline: pid 1568 started at 01:01:48 and spawned 7188/4484 at 01:02:14; 4484 spawned 1688 at 01:02:25; all four share the same SHA256
> 
> **Source**: `ev-000014` · `ref:b419c97ec5`

### 7. Random-word masquerading names

`T1036` · Confidence **Medium** · Static

The version information, internal file names, and runtime staging directories all use random English/Danish words concatenated with numbers, so that fixed strings do not trigger static detection.

> **Evidence**: version information FileDescription=triviallitteraturen ruralization, InternalName=slav mttedes.exe, ProductName=lidia chesset; staging names Collegiality37/phenyldiethanolamine/asbestsag/arbejdstager
> 
> **Source**: `ev-000009` · `ev-000013`


## IOC (defanged)

### Network

> Grading note: the network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they have already been verified in a controlled environment.

:::note
**Connection observed dynamically**: the sample actually opened TCP connections to this target (retrying several times within a short period).
:::

:::caution
**Still unverified on the real server side**: the connections/handshakes above were completed with a locally controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://firebasestorage.googleapis[.]com/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39[.]bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148` | 443 | download | dynamic | observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for troubleshooting reference only.

**Drop paths**

- `%USERPROFILE%\Pictures\Collegiality37\arbejdstager.bin` (context)
- `%TEMP%\phenyldiethanolamine\asbestsag.ini` (high confidence)
- `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Subclerks.lnk` (context)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `firebasestorage[.]googleapis[.]com` | yes | dynamic |
| `c2_uri` | `/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39.bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148` | yes | dynamic |
| `c2_port` | `443` | yes | dynamic |
| `campaign_id` | `newseptember-nmbb2` | no | dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0` | yes | dynamic |
| `poll_interval_seconds` | `10` | no | dynamic |
| `staging_path` | `%USERPROFILE%\Pictures\<random-word>\<random-word>.bin` | no | static |
| `config_path` | `%TEMP%\<random-word>\<random-word>.ini` | no | static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://firebasestorage.googleapis[.]com/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39[.]bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148` (port 443); use DNS/proxy logs to trace back historical resolution and connections to the same target.
- **Host side**: investigate the creation/writing of `%TEMP%\phenyldiethanolamine\asbestsag.ini` and its parent process chain to determine whether it is a sample drop or persistence location.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## Don't Misread This

:::important
The following conclusions are **easy to get wrong**; keep them in mind when citing this report.

- Do not judge it to be ransomware or a stealer: no file encryption, credential/browser-data collection, or data exfiltration was observed this time.
- Do not attribute system traffic such as Windows Update, DigiCert/OCSP, or Edge updates in the network logs to the sample.
- Do not claim that persistence has been established: no changes to Run keys, services, or scheduled tasks were observed this time.
- Do not directly attribute the minor code patches in the process's ntdll to sample injection; the available evidence cannot distinguish the sample from runtime environment components.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | no |

**Limitations and open questions**

1. The NSIS compressed header could not be decompressed on the static side, so the install script and embedded second stage were not recovered; the staging paths come from process memory strings, with no direct evidence of files being dropped.
2. Network monitoring returned emulated responses to the Firebase requests; no real .bin content was obtained, so the next-stage payload could not be analyzed.
3. No persistence or credential theft was observed, but this does not rule out those capabilities in later stages.
4. The origin of the process's ntdll patches cannot be distinguished between the sample and runtime environment components.
5. The network requests repeated at about 10-second intervals within the analysis window; the execution chain after a successful download could not be confirmed.

## Evidence Index

<details>
<summary>Show 15 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1 and file size |
| `ev-000004` | scan.entropy | .text section entropy 6.472; other sections have normal entropy |
| `ev-000009` | String extraction | string extraction, including the NSIS manifest and randomized version information |
| `ev-000010` | decompile.ghidra | decompilation of entry 0x4034a2, confirming the NSIS installer logic |
| `ev-000011` | Cryptographic constant identification | only CRC32 constants matched; no AES/SHA or other cipher constants |
| `ev-000012` | evidence.record | Firebase GET requests and the masqueraded UA captured by network monitoring |
| `ev-000013` | evidence.record | randomly named staging paths in the memory dump |
| `ev-000014` | evidence.record | process timeline and spawning of multiple processes from the same image |
| `ref:b419c97ec5` | Dynamic analysis platform | real sandbox detonation, producing the process timeline, memory dump, and network logs |
| `c2_evidence:4600916c` | Connection evidence extraction | dynamic network monitoring recorded 17 connection attempts to firebasestorage[.]googleapis[.]com:443; no complete session captured |
| `telemetry:4600916c` | Dynamic telemetry | dynamic telemetry recorded: monitoring component registry events 1; monitoring component process/file events 132; ETW short-lived process events 4; tool/system noise filtered 22 entries |
| `etw:4600916c:1568` | Process event monitoring | short-lived process event: 4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe (pid 1568; MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275) |
| `etw:4600916c:7188` | Process event monitoring | short-lived process event: 4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe (pid 7188; MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275) |
| `etw:4600916c:4484` | Process event monitoring | short-lived process event: 4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe (pid 4484; MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275) |
| `etw:4600916c:1688` | Process event monitoring | short-lived process event: 4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe (pid 1688; MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275) |

</details>

---

_This sample is not shared; IOCs are defanged. For security research only._
