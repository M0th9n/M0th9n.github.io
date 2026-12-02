---
title: "Malware Sample Analysis: PrivateLoader (candidate) (PE · exe · f7949bbb)"
published: 2026-12-01
draft: false
description: "Malicious (low confidence): PrivateLoader (candidate) · loader/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["PrivateLoader","loader","downloader","PE"]
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-01-PrivateLoader-candidate-f7949bbb"
---

> [!WARNING]
> **Verdict: malicious** · family **PrivateLoader (candidate)** (doubtful) · confidence **low**
> 
> Aliases: NSIS PPI loader, Kraken loader
> 
> This sample is a 64-bit NSIS installer: after running it restarts a child process with its own path, and the child resolves drive[.]google[.]com and repeatedly requests /uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP to download the next stage; the package also drops about 30.5 MB of single-byte padding files plus random dictionary-word text and images as camouflage, and carries a self-signed certificate with a random organization name. DNS resolution, HTTPS download requests and a simulated HTTP response were fully observed in the dynamic sandbox, so the malicious loader/downloader behavior is established.

## Overview

| Item | Content |
|:--|:--|
| Family | **PrivateLoader (candidate)** · aliases NSIS PPI loader, Kraken loader · _doubtful_ |
| Confidence | **low** |
| Behavior class | loader · downloader |
| Difficulty | medium |
| First seen | 2026-11-30 06:50:50 |
| Analysis method | dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Self-restart as child process</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Request cloud payload download</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Load network components</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Drop masquerading decoy files</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write random registry keys</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4` |
| MD5 | _not recorded_ |
| Size | 1,686,800 bytes (1.6 MB) |
| Type | PE · `exe` |

## Behavior analysis

**8** behaviors in total, each backed by evidence; **5** were obtained statically and **3** through dynamic analysis.

### 1. Self-restarting as a child process

`T1106` · confidence **high** · dynamic

After starting, sample PID 820 creates a child process PID 3644 with its own path; the image path and SHA256 both match the sample, and the child continues the installation and network download logic.

> **Evidence**: dynamic event: pid 3644 image=C:\dyn\samples\<sha256>.exe, parent_pid=820, hash matches the sample; memory dump completed for pid 3644
> 
> **Source**: `ref:68c05aff19` · `ref:c61380ef2f`

### 2. Requesting the cloud payload download

`T1105` · confidence **high** · dynamic

The child resolves drive[.]google[.]com and sends GET /uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP to port 443 with the User-Agent masquerading as Firefox 160; after receiving a 1447-byte text/html simulated response it retries about every 10 seconds until the end of observation.

> **Evidence**: dynamic event: 00:01:11 DNS query for drive[.]google[.]com; from 00:01:12 the HTTP listener on 443 records the full GET/UA/Host/Cache-Control; heap memory hits the same request and the response header Content-Length: 1447
> 
> **Source**: `ref:68c05aff19` · `ref:a8ea928814`

### 3. Loading network components

`T1071.001` · confidence **high** · dynamic

At runtime it loads wininet.dll, winhttp.dll, urlmon.dll, iertutil.dll, schannel.dll, cryptnet.dll and other components to build HTTPS requests and handle responses.

> **Evidence**: memory-dump module table contains wininet/winhttp/urlmon/iertutil/mshtml/schannel; heap hits the WinHTTP global session and request/response buffers
> 
> **Source**: `ref:c61380ef2f` · `ref:a8ea928814`

### 4. Dropping masquerading decoy files

`T1027` · confidence **high** · static

The installer contains 18 components, including 4 large files totaling about 30.5MB that are 99% a single padding byte (cajeputs.del/femdagesugernes.val/psychrometry.tre/usikkerhedernes.tay) plus random dictionary-word text and real JPEGs, extracted to %TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\ to masquerade as a large application.

> **Evidence**: NSIS archive extracted 18 files/31,220,654 bytes; 99.02% of the 9,136,563 bytes of cajeputs.del is 0xC7; heap hits %TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\
> 
> **Source**: `ref:8944b5fd6e` · `ref:64a5ed1e93` · `ref:a8ea928814`

### 5. Writing random registry keys

`T1112` · confidence **medium** · static

The NSIS script strings contain randomly named keys such as Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne and Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled, with logic to write/read these locations; this telemetry run recorded no corresponding write events.

> **Evidence**: extracted-header UTF-16 strings off=12416 'Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne', off=12758 'Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled'
> 
> **Source**: `ref:8944b5fd6e` · `ref:68c05aff19`

### 6. Forged code signature

`T1553.002` · confidence **high** · static

The sample carries a 2336-byte PKCS#7 certificate whose Subject and Issuer are both C=DE,O=kitinskallen,OU=Antireflexive Forelsernes,CN=kitinskallen; the organization name is made of random dictionary words, so it is a self-signed masquerade rather than a trusted vendor signature.

> **Evidence**: PE security directory off=0x19B3F0 size=2336; parsed Subject=Issuer=kitinskallen, validity 2026-10-11 to 2027-10-11
> 
> **Source**: `ref:72d7a89089` · `ref:288ac2b6d4`

### 7. Randomized installation paths

`T1027` · confidence **high** · static

Installation paths and key names are concatenations of random dictionary words (steatogenous\irresilient\frozenness, retroussage\Notopteroid150, Glasses\drowsihead.ini) to avoid fixed-string signatures.

> **Evidence**: extracted-header strings off=12290 '\steatogenous\irresilient\frozenness', off=12658 '\retroussage\Notopteroid150', off=14142 '\Glasses\drowsihead.ini'
> 
> **Source**: `ref:8944b5fd6e`

### 8. Delivering encoded payload files

`T1140` · confidence **medium** · static

Drops Indeksercere137 (444,776 bytes, entropy 7.62, no plaintext MZ/PE/URL found) and Sygeplejen (38,948 bytes of hex text, 52.5% 0x00 after decoding) and other suspected encrypted/encoded components, but they were not observed executing in this run.

> **Evidence**: 7-Zip extracted Indeksercere137 with entropy 7.62 and no PE structure; Sygeplejen hex-decodes to 19,474 bytes
> 
> **Source**: `ref:64a5ed1e93`


## IOCs (defanged)

### Network

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**Real server side still unverified**: the above connection/handshake was completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://drive[.]google[.]com/uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP` | 443 | download | dynamic | observed |

### Host

**Dropped paths**

- `%TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\`
- `%ProgramFiles%\steatogenous\irresilient\frozenness`
- `%WINDIR%\Glasses\drowsihead.ini`

**Registry**

- `HKCU\Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `download_url` | `hxxps://drive[.]google[.]com/uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP` | yes | dynamic |
| `download_host` | `drive[.]google[.]com` | yes | dynamic |
| `http_user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0` | yes | dynamic |
| `retry_interval_sec` | `10` | no | dynamic |
| `install_path` | `%TEMP%\steatogenous\irresilient\frozenness` | yes | static |
| `registry_key` | `HKCU\Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not call it ransomware or a stealer: no file encryption or credential/browser-data theft was observed in this run.
- Do not claim the final payload was successfully downloaded and executed: only the download request and the 1447-byte HTML returned by the simulated network were observed, and no real file was obtained.
- Do not claim a C2 check-in or remote-control session exists: there were only one-off download attempts with about 10-second retries, with no command return or heartbeat.
- Do not assert that Indeksercere137 or Sygeplejen are confirmed payloads of any family: their content could not be decrypted or identified.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The download target is a Google Drive dead drop, and the simulated network returned a fixed HTML page, so the final payload's type and purpose are unknown.
2. The NSIS script instruction block was not fully decompiled; the installation path and registry root key come from strings after unpacking, actual writes were not recorded in telemetry, and the HKCU registry root key is an inferred value.
3. No persistence (Run keys/services/scheduled tasks) or privilege-escalation behavior was observed; around the end of observation the sample process crashed and was recorded by the system error-reporting component.
4. The family determination is based only on behavioral characteristics, lacking corroboration from vendor engines, YARA, or same-source samples.
5. Indeksercere137 and Sygeplejen were not successfully decrypted, so whether they are next-stage payloads cannot be confirmed.

## Evidence index

<details>
<summary>Expand 10 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256=f7949bbb..., md5=9a22d200..., size 1,686,800 |
| `ev-000013` | String extraction | NSIS header strings after extraction: install path/registry/file names/Nullsoft Install System v3.13.7497.330 |
| `ev-000022` | String extraction | pid 3644 heap strings: Google Drive URL, full HTTP GET, Firefox UA, simulated response headers, %TEMP% install path |
| `ev-000023` | evidence.record | NSIS archive unpacking and component inventory (18 files/31.2MB/4 padding files/embedded uninstaller) |
| `ev-000024` | evidence.record | Process memory-dump module table, download request/response and 10-second retry timeline |
| `ev-000025` | evidence.record | Self-signed code-signing certificate Subject/Issuer and validity period |
| `c2_evidence:f7949bbb` | Connection evidence extraction | Dynamic network monitoring recorded 12 connection attempts to drive[.]google[.]com:443; no complete session captured |
| `telemetry:f7949bbb` | Dynamic telemetry | Dynamic telemetry recorded: 127 process/file events from monitoring components; 2 ETW short-lived process events; 26 tool/system noise items filtered |
| `etw:f7949bbb:820` | Process event monitoring | Short-lived process event: f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4.exe (pid 820; MD5=9A22D20056526BC4CF2E0B1054850517,SHA256=F7949BBB3CFC02171C17EACB0B6D07A125567037A36ADCE4F175796670A9D7F4,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299) |
| `etw:f7949bbb:3644` | Process event monitoring | Short-lived process event: f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4.exe (pid 3644; MD5=9A22D20056526BC4CF2E0B1054850517,SHA256=F7949BBB3CFC02171C17EACB0B6D07A125567037A36ADCE4F175796670A9D7F4,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
