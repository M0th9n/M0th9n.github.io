---
title: "Malware Sample Analysis: Unattributed Python infostealer (Nuitka 'app' module) · (PE · exe · d9a435d1)"
listTitle: "stealer/injector · d9a435d1"
published: 2026-12-09
draft: false
description: "Malicious (confidence low): Unattributed Python infostealer (Nuitka 'app' module) · stealer/injector · difficulty hard · pure static analysis"
tags: ["stealer", "injector", "PE"]
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Unattributed-Python-infostealer-Nuitka-app-module-d9a435d1"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Unattributed Python infostealer (Nuitka 'app' module)** (uncertain) · Confidence **Low**
> 
> The sample is a Nuitka-compiled x64 Python extension module, app.cp312-win_amd64.pyd, exporting PyInit_app. Decoding its module descriptor table yields 30 modules, covering stealing logic for browser credentials, cookies/extensions, Discord, cryptocurrency wallets, Minecraft, screenshots, host information, keyword file search, and also including DLL injection, handle duplication, named pipe, process, and registry utility modules. Such a combination of modules has only one reasonable purpose: host information and credential theft.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Unattributed Python infostealer (Nuitka 'app' module)** · _uncertain_ |
| Confidence | **Low** |
| Behavior class | stealer · injector |
| Difficulty | hard |
| First seen | 2026-12-06 20:03:07 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decode module descriptors</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Collect browser credentials</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Steal cookies and extensions</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Harvest Discord tokens</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1528</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Collect crypto wallets</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b` |
| MD5 | _Not recorded_ |
| Size | 2,032,640 bytes (1.9 MB) |
| Type | PE · `exe` |
| IMPHASH | `50f9fe8df2dc9541a8395ddfc3bf57be` |
| TLSH | `T1F8953A1323B40056F6F694F74EAADB23DDB2F9CE172272D701A0EA982B83DD656DC144` |
| Compile time | 2026-11-27 14:43:17 UTC |
| Digital signature | No signature table |
| Highest section entropy | 8.00 (`.rsrc`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**12** behaviors in total, each backed by evidence, and all are statically available.

### 1. Decode module descriptors

`T1027` · Confidence **High** · Static

At runtime it decodes module names byte by byte using the 256-byte substitution table at 0x175360, compares them with the 4-byte app identifier, and executes the corresponding module init function; therefore module names such as browser and wallet do not appear in plaintext in the file.

> **Evidence**: FUN_18001a780 @ 0x1a780 loops over the lookup table [0x175360+b]; module descriptor table @ 0x185530, each entry 40 bytes, the third field is the code RVA
> 
> **Source**: `ev-000015` · `ev-000020`

### 2. Collect browser credentials

`T1555.003` · Confidence **High** · Static

The built-in app.handlers.browser, app.handlers.firefox, and app.handlers.credentials handler modules target login credentials and credential-store collection for Chromium-based and Firefox browsers.

> **Evidence**: module table 0x185530: app.handlers.browser code RVA 0x54880; app.handlers.firefox 0xb2d90; app.handlers.credentials 0x78730
> 
> **Source**: `ev-000020`

### 3. Steal cookies and extensions

`T1539` · Confidence **Medium** · Static

The app.handlers.browser and app.handlers.browser_extensions modules indicate that browser cookie/session data and installed extension directories are read, and wallet and session data in extensions is also within collection scope.

> **Evidence**: module table 0x185530: app.handlers.browser_extensions code RVA 0x5cf40
> 
> **Source**: `ev-000020`

### 4. Harvest Discord tokens

`T1528` · Confidence **High** · Static

The app.handlers.discord module is a standalone handler module pointing to login-token collection from the Discord client's local storage.

> **Evidence**: module table 0x185530: app.handlers.discord code RVA 0x86660
> 
> **Source**: `ev-000020`

### 5. Collect cryptocurrency wallets

`T1005` · Confidence **High** · Static

The app.handlers.wallets module is used to collect local cryptocurrency wallet files and wallet extension data.

> **Evidence**: module table 0x185530: app.handlers.wallets code RVA 0xdf940
> 
> **Source**: `ev-000020`

### 6. Capture screenshots

`T1113` · Confidence **High** · Static

The app.handlers.screenshot module captures the current desktop screen as part of the stolen output.

> **Evidence**: module table 0x185530: app.handlers.screenshot code RVA 0xd09d0
> 
> **Source**: `ev-000020`

### 7. Collect host information

`T1082` · Confidence **High** · Static

The app.handlers.system_info module collects host fingerprint information such as operating system, user name, and hardware.

> **Evidence**: module table 0x185530: app.handlers.system_info code RVA 0xdb750
> 
> **Source**: `ev-000020`

### 8. Search files by keyword

`T1083` · Confidence **High** · Static

The app.handlers.files and app.handlers.keywords modules combine to traverse the local file system and filter stealable documents by keyword.

> **Evidence**: module table 0x185530: app.handlers.files code RVA 0x8fa30; app.handlers.keywords 0xbc5a0
> 
> **Source**: `ev-000020`

### 9. Read Minecraft sessions

`T1528` · Confidence **Medium** · Static

The app.handlers.minecraft module points to reading Minecraft launcher account and session data.

> **Evidence**: module table 0x185530: app.handlers.minecraft code RVA 0xcc740
> 
> **Source**: `ev-000020`

### 10. Inject browser helper module

`T1055` · Confidence **Medium** · Static

The app.util.dll_injection, app.util.handle_copy, app.util.pipe, app.util.process, and app.resources.browser_module modules form an auxiliary chain that injects into browser processes or duplicates process handles and communicates over named pipes; the 417001-byte, 7.996-entropy high-entropy data block in .rsrc is suspected to be the encrypted carrier of this auxiliary module.

> **Evidence**: module table 0x185530: dll_injection 0x1181f0, handle_copy 0x12d4c0, pipe 0x13b600, browser_module 0xf12d0; resource type=10 id=3 RVA 0x198058 size 417001 entropy 7.996
> 
> **Source**: `ev-000020` · `ev-000021` · `ev-000008`

### 11. Stage and exfiltrate data

`T1071.001` · Confidence **Medium** · Static

The app.staging, app.contract, and app.http modules indicate that stolen results are first staged locally and serialized in an agreed structure, then sent back over an HTTP channel; static analysis did not recover specific URLs, ports, or protocol fields.

> **Evidence**: module table 0x185530: app.staging code RVA 0x106b30; app.contract 0x24590; app.http 0xea950
> 
> **Source**: `ev-000020`

### 12. Read registry information

`T1012` · Confidence **Medium** · Static

The app.util.registry module reads the Windows registry, and may enumerate browser, installed-software, and system-configuration information.

> **Evidence**: module table 0x185530: app.util.registry code RVA 0x145960
> 
> **Source**: `ev-000020`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `embedded_resource` | `RCDATA type=10 id=3 sub=0, RVA 0x198058, 417001 bytes, entropy 7.996` | Yes | Static |
| `c2_hosts` | `-` | Yes | Static |
| `encryption_algo` | `-` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOC directly usable for blocking; it is recommended to hunt using the static fingerprints and behavioral features in "Sample Identification" and to re-verify in an isolated environment.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not assert from module names alone that the sample has actually performed stealing: this was a pure static analysis, the sample depends on python312.dll and was not loaded by a host, and no runtime behavior was observed.
- Do not directly treat the 417001-byte high-entropy data block in .rsrc as an executable PE payload or the browser module; it is only confirmed to be an encrypted/compressed embedded resource, not yet decrypted and verified.
- Do not claim that a C2 address, port, or outbound protocol was obtained; static analysis did not recover plaintext configuration, and the c2 and related config fields are empty.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | No |

**Reason for non-reproduction**: missing companion files or runtime dependencies.

**Limitations and pending verification**

1. Pure static analysis; no dynamic behavior was obtained. The pre-check is companion_missing: python312.dll and VCRUNTIME140.dll are missing, and the DLL also needs an external host to load it, so it cannot be directly detonated.
2. Module names are encoded via the substitution table; plaintext strings such as browser, wallet, and discord do not appear in the file; actual file paths, registry keys, HTTP request fields, and C2 were not recovered.
3. .rsrc contains only one RCDATA resource (type=10, id=3, 417001 bytes, entropy 7.996); the byte distribution is nearly uniform with no common compression magic, so it is judged encrypted/compressed data but was not decrypted, and its contents cannot be confirmed.
4. Family attribution is uncertain: the feature combination resembles public Python infostealers, but there is no name, configuration, or mutex that can be precisely matched, and family is marked uncertain.
5. The dynamic sandbox channel was not used; behavior_cause is filled in based on the static pre-check companion_missing.

## Evidence Index

<details>
<summary>Expand 8 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashes and fingerprints | sha256=d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b; md5=6b38da815370c08f479e6590ff4384f7 |
| `ev-000008` | scan.entropy | .rsrc entropy 7.996 (high), bytes 1613824-2031104 |
| `ev-000010` | String extraction | String scan: 2955 ASCII / 0 UTF-16; no plaintext stealer paths or C2 appeared |
| `ev-000014` | decompile.ghidra | Decompile PyInit_app @ 0x1a8d0: sets PyModuleDef name 'app' and m_slots, then calls PyModuleDef_Init |
| `ev-000015` | decompile.ghidra | Decompile FUN_18001a780 @ 0x1a780: looks up the 0x175360 substitution table to decode module names, executes module code after matching |
| `ev-000020` | evidence.record | Script decodes the 0x185530 module descriptor table, yielding 30 module names and code RVAs (self-reported evidence) |
| `ev-000021` | evidence.record | Script parses .rsrc: RCDATA type=10 id=3 size=417001 RVA=0x198058 entropy 7.996; imports python312.dll / KERNEL32 resource APIs (self-reported evidence) |
| `dynamic_plan:d9a435d1` | PE structure parsing | Pure-byte pre-check type pe_dll, recommended tier static_only |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
