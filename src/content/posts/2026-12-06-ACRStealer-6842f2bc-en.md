---
title: "Malware Sample Analysis: ACRStealer (PE · exe · 6842f2bc)"
listTitle: "ACRStealer · 6842f2bc"
published: 2026-12-06
draft: false
description: "Malicious (medium confidence): ACRStealer · stealer · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ACRStealer", "stealer", "PE"]
family: "ACRStealer"
behaviors: ["stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-06-ACRStealer-6842f2bc"
---

> [!WARNING]
> **Verdict: malicious** · Family **ACRStealer** · Confidence **medium**
> 
> Aliases: ACR Stealer, ACR
> 
> The sample masquerades as a BurnAware 19.4 Audio CD component, but its Authenticode digest does not match the value recorded in the signature; during dynamic execution the process resolved and contacted etcd-01[.]deityuntwist[.]co:443, sent an HTTP GET /NITRO3, and then exited abnormally. Public sample repositories label it as ACRStealer with the original filename NITRO3.exe, which corroborates the runtime request path.

## At a Glance

| Item | Value |
|:--|:--|
| Family | **ACRStealer** · aliases ACR Stealer, ACR |
| Confidence | **medium** |
| Behavior class | stealer |
| Difficulty | medium |
| First seen | 2026-12-05 15:41:34 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/6842f2bc81f18296d5e732b8cba8eacb4f5ddfb1916ca2969b359a450557d356/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerades as BurnAware</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Signature/content mismatch</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Hidden C2 configuration</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Sends HTTP beacon</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001; T1571</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Port 80 fallback connection</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `6842f2bc81f18296d5e732b8cba8eacb4f5ddfb1916ca2969b359a450557d356` |
| MD5 | _not recorded_ |
| Size | 4,673,984 bytes (4.5 MB) |
| Type | PE · `exe` |
| IMPHASH | `1d2e162143244bb505d6dd0ef84942cd` |
| TLSH | `T104267D12B244653FC06B2A3A59779388993FB7707A238D972BF40C4C9F395816A3B717` |
| Compile time | 2026-09-17 08:20:01 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 7.56 (`.rsrc`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**5** behaviors in total, each backed by evidence; **3** are available statically and **2** were obtained through dynamic analysis.

### 1. Masquerades as a legitimate burning component

`T1036.005` · Confidence **high** · static

The sample carries the version information of BurnAware 19.4 'Audio CD', Delphi form resources and an EV certificate from BURNAWARE SL; the filename is a random hash and it closely resembles a normal burning component.

> **Evidence**: RT_VERSION: CompanyName=Burnaware, ProductName=BurnAware, FileDescription=Audio CD, FileVersion=19.4.0[.]0; export table DLL name AudioCD.exe; signing certificate subject CN=BURNAWARE SL
> 
> **Source**: `ref:3caf42b8b9` · `ref:bbd3cf8dfe` · `ref:0ea284bad4`

### 2. Signature does not match file content

`T1553.002` · Confidence **high** · static

The file's Authenticode digest does not match the digest recorded inside the signature, and the signature verification status is HashMismatch, indicating the file was modified after signing or the certificate was transplanted.

> **Evidence**: computed Authenticode SHA-256 is 5A43..., the digest in SpcIndirectDataContent is 8D76...; Windows verification Status=HashMismatch; signature chain GlobalSign -> BURNAWARE SL
> 
> **Source**: `ref:0ea284bad4` · `ref:0db3203655`

### 3. Hidden C2 configuration

`T1027` · Confidence **medium** · static

The plaintext of etcd-01[.]deityuntwist[.]co, /NITRO3 or the Chrome user agent is not present in the on-disk file; the related configuration is only decrypted or constructed by the program right before network access.

> **Evidence**: string scan found none of the above strings; dynamic network logs show Host: etcd-01[.]deityuntwist[.]co and GET /NITRO3 about 36 seconds after execution
> 
> **Source**: `ref:95225b6a54` · `ref:e7fce23f44`

### 4. Sends HTTP beacon

`T1071.001; T1571` · Confidence **high** · dynamic

About 36 seconds after process start, it sends a plaintext HTTP GET /NITRO3 request to etcd-01[.]deityuntwist[.]co:443, with the C2 domain in the Host header and a User-Agent masquerading as Chrome.

> **Evidence**: dynamic sandbox network log: sample.exe (PID 4068) connected to 192.0.2[.]123:443; then recorded GET /NITRO3, Host: etcd-01[.]deityuntwist[.]co, User-Agent: Mozilla/5.0 ... Chrome
> 
> **Source**: `ref:e7fce23f44` · `ref:b20958c7bc` · `ref:3abeb2cae3`

### 5. Port 80 fallback connection

`T1071.001` · Confidence **high** · dynamic

About one second after the port 443 request, the same process opens a TCP connection to port 80 of the same destination as a C2 failure fallback; no application-layer request was captured on this connection.

> **Evidence**: dynamic sandbox network log: sample.exe (PID 4068) requested TCP 192.0.2[.]123:80 at 02:00:09; no corresponding HTTP request line appeared
> 
> **Source**: `ref:b20958c7bc` · `ref:e7fce23f44`


## IOCs (defanged)

### Network

> Rating basis: the network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column indicates whether they were verified in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**The real server side remains unverified**: the above connections/handshakes were completed against a local controlled emulation service; the real C2's responses and payloads are still unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamically observed |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://etcd-01[.]deityuntwist[.]co/NITRO3` | 443 | c2 | dynamic | observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `etcd-01[.]deityuntwist[.]co` | yes | dynamic |
| `c2_port` | `443` | yes | dynamic |
| `c2_uri` | `/NITRO3` | yes | dynamic |
| `http_method` | `GET` | yes | dynamic |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/...` | no | dynamic |
| `campaign_id` | `NITRO3` | no | dynamic |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxp://etcd-01[.]deityuntwist[.]co/NITRO3` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.

> The above is a draft of handling recommendations based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not treat it as normal software merely because of the BurnAware version information and EV certificate; the signature digest does not match the file content, so the file was modified or the certificate was transplanted.
- This run did not observe browser credentials, cookies, crypto wallets or similar data being read or exfiltrated; do not claim that information theft or data exfiltration was completed.
- No persistence such as Run keys, services, scheduled tasks or dropped files was observed; do not claim the sample has persistence or lateral movement capability.
- Do not treat the request path /NITRO3 as the sole family identifier; the family conclusion relies on the mutual corroboration of public repository labels and the runtime path.
:::

## Analysis Method and Limitations

| Item | Value |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and open questions**

1. The C2 response was not captured; the sample exited abnormally about one second after sending the request, so subsequent delivery, loading or data exfiltration stages could not be confirmed.
2. Credential or wallet theft was not reproduced in this run; the stealer capability is based mainly on the family label from public sample repositories rather than local dynamic observation.
3. No plaintext C2 strings were found on disk; the configuration decryption algorithm and key were not recovered, and the configuration fields come only from runtime network observation.
4. The signing certificate chain itself parses as BURNAWARE SL / GlobalSign, but the digest mismatch invalidates its trustworthiness; whether the certificate came from signature transplantation cannot be confirmed.
5. Dynamic observation covers only a single run window; behavior after the sample crashed is unknown.

## Evidence Index

<details>
<summary>Expand 17 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:346d14a436` | Sample triage | Triage of hashes, sections, imports/exports and packing likelihood |
| `ref:6ba91eace6` | PE structure parsing | PE header, section table, entry point and data directory parsing |
| `ref:3caf42b8b9` | resource.version | RT_VERSION and resource directory parsing: BurnAware 19.4 Audio CD |
| `ref:bbd3cf8dfe` | pe.exports | Export table DLL name is AudioCD.exe, exporting Delphi wrapper symbols |
| `ref:0ea284bad4` | authsig.verify | Certificate chain parsing and system signature verification: Status=HashMismatch, signer BURNAWARE SL |
| `ref:0db3203655` | authsig.hash | Recomputed Authenticode SHA-256 and compared it with the signature digest; result is inconsistent |
| `ref:95225b6a54` | String extraction | ASCII/UTF-16 string scan; no plaintext C2 domain or URI found |
| `ref:3abeb2cae3` | Dynamic analysis platform | Dynamic sandbox submission and observation: sample process start, network behavior and artifact archiving |
| `ref:b20958c7bc` | dyn.netlog | Dynamic network log: sample process (PID 4068) initiated 443/80 connections |
| `ref:e7fce23f44` | dyn.netlog | Dynamic network log context: GET /NITRO3, Host: etcd-01[.]deityuntwist[.]co |
| `ref:76cb5dc8b4` | sample.metadata | Public sample repository metadata: filename NITRO3.exe, signature ACRStealer |
| `ref:194d179db9` | host.telemetry | Pre/post-run telemetry comparison: no sample-related persistence changes in Run keys, services or Defender events |
| `ref:d65e483f71` | memory.scan | In-memory scan during execution: no hooks, replacement, IAT modification or injected modules found |
| `ref:1750e3105e` | host.telemetry | Process tree events: sample PID 4068 crashed and was handled by WerFault |
| `c2_evidence:6842f2bc` | Connection evidence extraction | Dynamic network monitoring recorded 1 connection attempt to etcd-01[.]deityuntwist[.]co:443; the full session was not captured |
| `telemetry:6842f2bc` | Dynamic telemetry | Dynamic telemetry recorded: 119 process/file events from monitoring components; 1 ETW short-lived process event; 32 tool/system noise entries filtered out |
| `etw:6842f2bc:4068` | Process event monitoring | Short-lived process event: 6842f2bc81f18296d5e732b8cba8eacb4f5ddfb1916ca2969b359a450557d356.exe (pid 4068; MD5=182437551ED174ECFE67F76E981BFFAE,SHA256=6842F2BC81F18296D5E732B8CBA8EACB4F5DDFB1916CA2969B359A450557D356,IMPHASH=1D2E162143244BB505D6DD0EF84942CD) |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
