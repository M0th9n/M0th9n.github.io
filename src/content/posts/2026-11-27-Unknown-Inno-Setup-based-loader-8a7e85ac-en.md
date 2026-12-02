---
title: "Malware Sample Analysis: Unknown (Inno Setup-based loader) (PE · exe · 8a7e85ac)"
published: 2026-11-27
draft: false
description: "Malicious (confidence: low): Unknown (Inno Setup-based loader) · dropper/loader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["dropper","loader","PE"]
behaviors: ["dropper","loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-Unknown-Inno-Setup-based-loader-8a7e85ac"
---

> [!WARNING]
> **Verdict: malicious** · Family **Unknown (Inno Setup-based loader)** (unconfirmed) · Confidence **low**
> 
> Aliases: InnoSetup dropper, SetupLdr packer
> 
> The file is a 28.5 MB installer built with Inno Setup 6.1.0, carrying about 27.7 MB of additional installation data; the subject of its Authenticode signature is an expired and product-unrelated Unity Technologies ApS certificate, and the version resource uses a random product name 3PXj.exe. In isolated dynamic analysis, about 60 seconds after startup the sample began continuously resolving DGA-style domains and periodically sent encrypted binary data to port 8080, matching loader/dropper outreach characteristics, so it is judged malicious.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **Unknown (Inno Setup-based loader)** · Aliases InnoSetup dropper, SetupLdr packer · _unconfirmed_ |
| Confidence | **low** |
| Behavior class | dropper · loader |
| Difficulty | hard |
| First seen | 2026-11-26 20:24:15 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Packed with Inno Setup</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Uses stolen signing certificate</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Forged product metadata</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Resolves domains ~60s after launch</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1568.002</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Sends encrypted heartbeats to port 8080</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6` |
| MD5 | _Not recorded_ |
| Size | 28,580,893 bytes (27.3 MB) |
| Type | PE · `exe` |

## Behavior Analysis

There are **7** behaviors in total, each backed by evidence; **4** are statically available and **3** were obtained through dynamic analysis.

### 1. Packed with Inno Setup

`T1027.002` · Confidence **high** · Static

The executable is an installer generated by Inno Setup 6.1.0: the export table dll_name is SetupLdr.exe, the .data section holds the marker Inno Setup Setup Data (6.1.0) (u), and about 27.7 MB of installation data is appended to the end of the file.

> **Evidence**: pe_exports dll_name=SetupLdr.exe; 'Inno Setup Setup Data (6.1.0) (u)' at 0x0B79xx; appended data starts at off=0x0C0200
> 
> **Source**: `ref:c994992a44` · `ref:e127d454ab`

### 2. Uses a stolen signing certificate

`T1553.002` · Confidence **high** · Static

The Authenticode signature chain subject is Unity Technologies ApS (Thawte code-signing certificate, valid 2011-06-15 to 2013-08-06, timestamped 2012), unrelated to the installer's product identity; it is an expired/abused certificate.

> **Evidence**: WIN_CERTIFICATE @0x1B41F0D, certificate CN=Unity Technologies ApS, serial 0x1d23ac21eedcc535c67e84a4ec835ce7
> 
> **Source**: `ref:ceee9885cb`

### 3. Forged product metadata

`T1036.005` · Confidence **high** · Static

The version resource uses a random product name 3PXj.exe and ProductVersion 14.76.370[.]810, with Comments 'This installation was built with Inno Setup.', to lower static identification and disguise as ordinary software.

> **Evidence**: VS_VERSIONINFO: ProductName=3PXj.exe, ProductVersion=14.76.370[.]810, Comments='This installation was built with Inno Setup.'
> 
> **Source**: `ref:00f33fcc35` · `ref:4a6c175fea`

### 4. Starts domain resolution about 60 seconds after launch

`T1568.002` · Confidence **medium** · Dynamic

About 60 seconds after the sample started, it began repeatedly resolving www.rbsg9jsad[.]com, then repeating about every 10 seconds until the end of observation, with 23 A queries recorded in total.

> **Evidence**: dynamic monitoring: continuous A queries for www.rbsg9jsad[.]com from 02:00:02; process timeline shows the sample started at 01:59:02
> 
> **Source**: `ref:e325d7ec1c` · `ref:c759e53136`

### 5. Sends encrypted heartbeats to port 8080

`T1095` · Confidence **medium** · Dynamic

Immediately after domain resolution it established a TCP connection to 192[.]229[.]81[.]203:8080 and sent encrypted binary data blocks starting with a 4-byte length (438-472 bytes, fixed header plus high-entropy data inside), about every 10 seconds, with no server response received.

> **Evidence**: network monitoring captured 13 RawTCP data blocks; the first block starts D8 01 00 00 48 8D 64 24 D8 01 00 00 08 05 00 00 followed by random bytes
> 
> **Source**: `ref:dcb21c83c7` · `ref:fdb007d3b3`

### 6. Process stays resident without dropping child processes

`T1055` · Confidence **low** · Dynamic

Throughout the observation window the sample process remained alive, and no new child processes or obvious dropped files were observed; the 8080 outreach was initiated by a system shell process, consistent with memory loading or injection where the host process performs the outreach.

> **Evidence**: process timeline has only 1 candidate process (pid 5556) and no new process events; the process owning the 8080 connection is sihost.exe
> 
> **Source**: `ref:c759e53136`

### 7. Installation data cannot be statically parsed

`T1027` · Confidence **medium** · Static

After the appended installation data header marker comes high-entropy/encrypted content, with no plaintext file name strings, indicating that the author compressed or encrypted the installation payload to raise the analysis cost.

> **Evidence**: after 'Inno Setup Setup Data (6.1.0) (u)' at off=0x1A74820 come random bytes, and there are no file name strings in the 834 KB region
> 
> **Source**: `ref:e127d454ab`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above were obtained by static analysis; no successful connection or session was observed under the isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| dns | `www.rbsg9jsad[.]com` | 8080 | c2 | Static | ⏳ Not observed |

### Host

**Service**

- `_CgvlSUDwIZv_`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `installer_framework` | `Inno Setup 6.1.0` | Yes | Static |
| `product_name` | `3PXj.exe` | No | Static |
| `product_version` | `14.76.370[.]810` | No | Static |
| `code_signing_subject` | `CN=Unity Technologies ApS, OU=SECURE APPLICATION DEVELOPMENT, O=Unity Technologies ApS, C=DK` | No | Static |
| `c2_hosts` | `www.rbsg9jsad[.]com` | Yes | Static |
| `c2_port` | `8080` | Yes | Static |

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not treat it as an ordinary installer bundle or pure PUA merely because of the Inno Setup installer appearance and random product name; the abnormal signing certificate and runtime outreach both point to malicious use.
- This time only outbound requests were captured, with no server response, so do not claim that a C2 session was established, commands were issued or a follow-up payload was downloaded.
- No file encryption, credential reading or similar behavior was observed, so do not judge it as ransomware or an infostealer.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The appended installation data header cannot be parsed directly (content is compressed/encrypted), so the embedded stage2 could not be extracted and the family name cannot yet be determined.
2. Dynamic observation captured only outbound DNS queries and TCP 8080 binary data, with no server response, so whether the C2 is usable could not be confirmed.
3. The 8080 outreach was initiated by a system shell process and could not be directly attributed to the sample process (possibly injection or a host proxy).
4. The dynamic channel became unavailable in the later analysis stage, so a process memory dump could not be captured to recover the configuration.

## Evidence Index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 and file size |
| `ev-000026` | String extraction | String extraction: ASCII 54690 / UTF16 308 |
| `ev-000027` | Cryptographic constant identification | Only CRC32 constants hit (common compiler runtime) |
| `ref:a8212e8f8e` | PE structure parsing | PE structure: 10 sections, appended data 27.7MB, SECURITY directory 5264 bytes |
| `ref:c994992a44` | pe.exports | Exports SetupLdr.exe / TMethodImplementationIntercept |
| `ref:ceee9885cb` | manual | Signing certificate chain parsing: Unity Technologies ApS code-signing certificate |
| `ref:c759e53136` | manual | Dynamic process timeline: sample pid 5556, no new processes |
| `ref:dcb21c83c7` | manual | Structural statistics of 13 encrypted data blocks on port 8080 |
| `ref:e325d7ec1c` | manual | Time distribution of 23 DNS queries for www.rbsg9jsad[.]com |
| `telemetry:8a7e85ac` | Dynamic telemetry | Dynamic telemetry recorded: new services 1 (_CgvlSUDwIZv_); modified services 1 (MicrosoftEdgeElevationService); monitoring component registry events 11; monitoring component process/file events 164; ETW short-lived process events 2; system service events 2; filtered tool/system noise 26 |
| `etw:8a7e85ac:5556` | Process event monitoring | Short-lived process event: 8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6.exe (pid 5556; MD5=E5255B956FB1BFF0C4A6841531FBB5B9,SHA256=8A7E85AC6F02A2D3CF8A4A0BA83A905C2CEC0D2B23C8B4122183FC9B9398C6F6,IMPHASH=E569E6F445D32BA23766AD67D1E3787F) |
| `etw:8a7e85ac:1964` | Process event monitoring | Short-lived process event: 8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6.tmp (pid 1964; MD5=87101AF364EB5FC5FABCABD5B122C6A1,SHA256=1D0E961E7196021CE297032AE59BD7466ED83A4E19353888545FE6D73FE041A2,IMPHASH=8507116E3D0E7E02E36E7DC5B8AA1AF8) |

</details>

---

_The sample in this report is not public, IOCs have been defanged, and this is for security research only._
