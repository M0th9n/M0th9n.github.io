---
title: "Malware Sample Analysis: Unattributed HTA downloader / fake-verification gate (other · hta · e0559f62)"
listTitle: "downloader · e0559f62"
published: 2026-12-09
draft: false
description: "Malicious (medium confidence): Unattributed HTA downloader / fake-verification gate · downloader · difficulty easy · pure static analysis"
tags: ["downloader", "HTA", "Script"]
behaviors: ["downloader"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Unattributed-HTA-downloader-fake-verification-gate-e0559f62"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed HTA downloader / fake-verification gate** (uncertain) · Confidence **Medium**
> 
> Aliases: Fake Cloudflare verification page, HTA dropper gate, Cloudflare-cloaked HTA delivery
> 
> Although distributed with a .hta extension, the file is actually a browser verification page imitating Cloudflare's "One moment, please...". After deobfuscation it can be seen collecting fingerprints such as webdriver/headless, plugin and MIME prototypes, language and window dimensions; when a check fails it reports the failed items back, and when all checks pass it automatically submits the URL-encoded hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta as pdata to a random endpoint on the same domain, forming a delivery/gate chain targeting an HTA payload. The file itself contains no local command execution or persistence code, and the final HTA was not obtained.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed HTA downloader / fake-verification gate** · alias Fake Cloudflare verification page, HTA dropper gate, Cloudflare-cloaked HTA delivery · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | downloader |
| Difficulty | easy |
| First seen | 2026-12-07 13:18:04 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e0559f627ad93939ebe68e5e837a0950fb29ef7b47ba43bd7a8b5593ee25c20e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake verification page, delayed trigger</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Detects automated browsers</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Checks plugin/language fingerprints</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Rotating string-table obfuscation</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Encodes to hide payload URL</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `e0559f627ad93939ebe68e5e837a0950fb29ef7b47ba43bd7a8b5593ee25c20e` |
| MD5 | _Not recorded_ |
| Size | 12,381 bytes (12.1 KB) |
| Type | other · `hta` |
| TLSH | `T11142284CE9D572E0E24353DD77AFA91A1265A5E32408CC40F84DADF47F1A38C822BF69` |

## Behavioral Analysis

**8** behaviors in total, each backed by evidence, and all are statically available.

### 1. Fake verification page with delayed trigger

`T1036.005` · Confidence **High** · Static

The page uses a Cloudflare-style "One moment, please..." loading animation to masquerade as a human verification page, and after DOMContentLoaded it waits another 1000ms via setTimeout before running the fingerprint checks and request logic, delaying automated analysis.

> **Evidence**: off 406 <title>One moment, please...</title>; off 12280 references rocket-loader.min.js; main logic sits inside a setTimeout of 0x3e8 (1000ms)
> 
> **Source**: `ref:303667db9a` · `ref:c9cdabf190`

### 2. Detects automated browsers

`T1497.001` · Confidence **High** · Static

Checks window.webdriver, navigator.webdriver and the headless/bytespider keywords in userAgent/appVersion, identifying headless browsers, automation drivers and some crawlers.

> **Evidence**: off 7521/8587/8656 webdriver checks; off 8715/8821 are the /headless|bytespider/i regex; after deobfuscation these correspond to a0X.webdriverCheck/userAgentCheck/appVersionCheck
> 
> **Source**: `ref:c9cdabf190` · `ref:afe0864537`

### 3. Checks plugin and language fingerprints

`T1497.001` · Confidence **High** · Static

Compares the prototypes of PluginArray/MimeTypeArray to determine whether the plugin arrays have been spoofed, checks whether navigator.language and languages are empty, and checks whether outerWidth/outerHeight are 0, further filtering out headless or disguised environments.

> **Evidence**: string table 0x89=prototype, 0x8a=mimeTypes, 0x94=languages, 0x8e=outerWidth; after deobfuscation these correspond to pluginArraySpoofing/mimeTypeArraySpoofing/noLanguage/zeroOuterDimensions
> 
> **Source**: `ref:afe0864537` · `ref:303667db9a`

### 4. Rotating string-table obfuscation

`T1027` · Confidence **High** · Static

Uses a 64-entry string array, 49 rotations and a parseInt check to restore the string table, splitting API and property names into a0J(0xXX) calls to make static reading and signature matching harder.

> **Evidence**: starting at off 7521 are the a0J/a0u obfuscation functions and the string array; before the script runs it loops 49 rotations, restoring indices 0x64-0xa3 to the real strings
> 
> **Source**: `ref:afe0864537` · `ref:c9cdabf190`

### 5. Encoded payload address hiding

`T1027` · Confidence **High** · Static

The entire external HTA address is URL-encoded and stored in variable z (https%3A%2F%2Feasycryptos.org%2FNIR88J%2Ffuck_niggers_2.hta), keeping the plaintext IOC from appearing directly in routine string searches.

> **Evidence**: off 11115 easycryptos[.]org, off 11142 fuck_niggers_2.hta; the z variable value is a URL-encoded string that decodes to hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta
> 
> **Source**: `ref:c9cdabf190` · `ref:c8d64b831f`

### 6. Reports back failed fingerprints

`T1071.001` · Confidence **High** · Static

When any fingerprint check returns true, it issues a GET to /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f carrying id=a6105c0a611b41b08f1209506350279e, ts=1796649471, wsidchk=71, pdata and the failedChecks list of failed items.

> **Evidence**: off 11166 /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f, off 11212 failedChecks; after deobfuscation this is new XMLHttpRequest.open('GET', l+'?'+V.toString) followed by send(null)
> 
> **Source**: `ref:c9cdabf190` · `ref:afe0864537`

### 7. Automatic submission to pull the payload

`T1105` · Confidence **High** · Static

When all fingerprint checks pass, it builds the hidden form fields id=7fa3b767c460b54a2be4d49030b349c7, ts=1796649471, wsidchk=71, cttl=0 and pdata=the encoded HTA address, submitting them by GET to the verification endpoint on the same domain, where the server returns/delivers the HTA payload after the check passes.

> **Evidence**: off 11456/11909 ts=1796649471; off 11212 failedChecks; the pdata field is set to z, then appendChild and form.submit, with the target action being the /z0f76… path at off 11166
> 
> **Source**: `ref:c9cdabf190` · `ref:afe0864537`

### 8. HTA extension used to lure execution

`T1036.008` · Confidence **High** · Static

The file is distributed with a .hta extension but its content is HTML/JS; when double-clicked on Windows it is parsed and executed by mshta, thereby running the fingerprint-check and payload-delivery logic described above.

> **Evidence**: file name is e0559f...c20e.hta; off 0 is <!DOCTYPE html>, off 12280 references rocket-loader.min.js, and no PE/ELF header was found
> 
> **Source**: `ref:3c724bb5a1` · `ref:c9cdabf190`


## IOC (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://easycryptos[.]org/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` | 443 | c2 | Static | ⏳ Not observed |
| http | `hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta` | 443 | download | Static | ⏳ Not observed |

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `easycryptos[.]org` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` | Yes | Static |
| `payload_url` | `hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta` | Yes | Static |
| `campaign_id` | `NIR88J` | No | Static |
| `challenge_id` | `7fa3b767c460b54a2be4d49030b349c7` | No | Static |
| `failed_report_id` | `a6105c0a611b41b08f1209506350279e` | No | Static |
| `verification_ts` | `1796649471` | No | Static |
| `wsidchk` | `71` | No | Static |
| `fingerprint_checks` | `webdriver,userAgent,appVersion,pluginArraySpoofing,mimeTypeArraySpoofing,noLanguage,zeroOuterDimensions` | No | Static |
| `encryption_algo` | `none (URL encoding only, no encryption)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://easycryptos[.]org/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f`, `hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assert that this file itself downloaded, dropped or executed any local payload; the static code only issues browser form/GET requests and contains no local command execution, file writing or persistence logic.
- Do not attribute it to a specific malware family (such as ClearFake, SocGholish, ClickFix, etc.) solely based on the HTA file name in pdata; the final payload was not obtained.
- Do not claim the presence of registry writes, service creation, scheduled tasks or mutexes; none of these appear in this file.
- Do not describe the browser-side webdriver/headless detection as "a virtual machine was detected in the actual analysis environment"; it was not run this time, which only proves the detection capability exists.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | No |

**Reason not reproduced**: no dynamic host was available.

**Limitations and pending verification**

1. Purely static analysis; the sample was not detonated in a browser or mshta host, and no network requests, child processes or file drops were observed.
2. The external payload hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta was neither downloaded nor parsed, so its follow-on behavior, persistence method and final family cannot be confirmed.
3. The actual response of the verification endpoint /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f is unknown; "the server delivers the HTA after pdata is submitted" is an inference based on parameter semantics and the gate structure, not network-verified.
4. No telemetry or runtime artifacts were available (the attached archive contains only the .hta itself), so local behaviors such as registry, services and scheduled tasks were not observed.
5. All network IOCs come from static strings and were neither resolved nor connected to; they are marked static and pending dynamic verification.

## Evidence Index

<details>
<summary>Expand 6 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c9cdabf190` | Static string search and hashing | Located key offsets such as easycryptos[.]org (off 11115), fuck_niggers_2.hta (off 11142), /z0f76… (off 11166), webdriver (off 7521), headless (off 8715) and ts=1796649471 (off 11456), and re-verified sha256 and md5. |
| `ref:afe0864537` | Static script deobfuscation | Rebuilt the string table using the sample's own 64-entry string array and 49-rotation algorithm, recovering the a0X fingerprint-check functions, the GET reporting branch and the hidden form-submission branch. |
| `ref:303667db9a` | String extraction | Extracted 131 ASCII strings, confirming the page title One moment, please..., the loading animation and the script structure; no UTF-16 strings were found. |
| `ref:c8d64b831f` | Static decoding script | Decoded the URL-encoded string in pdata to obtain hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta, and computed wsidchk=71 and the two id constants. |
| `ref:3c724bb5a1` | File type identification | file identifies it as an HTML document (ASCII, extremely long lines), with a .hta extension and a size of 12381 bytes. |
| `ref:2c3395e934` | Attached archive listing | The attached zip contains only a single .hta file of the same name, with no additional payload or runtime artifacts. |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
