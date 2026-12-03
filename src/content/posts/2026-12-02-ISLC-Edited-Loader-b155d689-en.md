---
title: "Malware Sample Analysis: ISLC Edited Loader (PE · dll · b155d689)"
listTitle: "ISLC Edited Loader · b155d689"
published: 2026-12-02
draft: false
description: "Malicious (medium confidence): ISLC Edited Loader · loader/injector · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["ISLC Edited Loader", "loader", "injector", "PE"]
family: "ISLC Edited Loader"
behaviors: ["loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-ISLC-Edited-Loader-b155d689"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ISLC Edited Loader** (uncertain) · Confidence **Medium**
> 
> Aliases: Wagnardsoft ISLC disguise, custom .NET injection loader
> 
> This file is a .NET assembly disguised as Wagnardsoft's "Intelligent Standby List Cleaner (ISLC) Edited", but its metadata and IL contain loader behavior unrelated to a memory-cleaning tool: it splits API names such as VirtualAlloc, WriteProcessMemory, VirtualProtect, OpenProcess, CloseHandle, FindResourceA and kernel32.dll into fragments, concatenates them at runtime and resolves them via GetProcAddress and Marshal.GetDelegateForFunctionPointer; decrypts a built-in static array with AES/Rijndael and CryptoStream; calls Debugger.get_IsAttached and throws "Debugger Detected" when a debugger is found; and makes heavy use of reflection, DynamicMethod and GetManifestResourceStream. These are the typical combination of a .NET injection loader, not normal ISLC functionality.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ISLC Edited Loader** · aliases Wagnardsoft ISLC disguise, custom .NET injection loader · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | loader · injector |
| Difficulty | medium |
| First seen | 2026-12-02 06:37:29 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake memory-cleaning tool</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Split strings to resolve APIs</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">AES-decrypt embedded data</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Detect debugger</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Reflective loading execution</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e` |
| MD5 | _not recorded_ |
| Size | 72,075 bytes (70.4 KB) |
| Type | PE · `dll` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T1DB631A167BAFDB52D2AE4777C4E240000372E715A523D71F2DCD22A92E93BDA86C1787` |
| Compile time | 2026-11-16 01:15:44 UTC |
| Digital signature | No signature table |
| Highest section entropy | 5.85 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**8** behaviors in total, each backed by evidence, and all are statically available.

### 1. Disguised as a memory-cleaning tool

`T1036.005` · Confidence **High** · Static

The assembly metadata claims to be Wagnardsoft's Intelligent Standby List Cleaner (ISLC) Edited 1.0.3[.]8, with company name, copyright, product name and file version fully forged, so it can be loaded as a normal tool.

> **Evidence**: String offset 4276556-4277440: CompanyName=Wagnardsoft, ProductName=ISLC Edited, FileVersion=1.0.3[.]8, Copyright © Wagnardsoft 2026
> 
> **Source**: `ev-000007` · `ev-000001`

### 2. Resolves APIs from split strings

`T1106` · Confidence **High** · Static

It splits VirtualAlloc, WriteProcessMemory, VirtualProtect, OpenProcess, CloseHandle, FindResourceA and kernel32.dll into fragments such as "Virtual " and "Alloc", concatenates them at runtime and resolves them into delegates via GetProcAddress and Marshal.GetDelegateForFunctionPointer, evading import-table and string detection.

> **Evidence**: String offset 48163-48332: 'Virtual ', 'Alloc', 'Write ', 'Process ', 'Memory', 'Protect', 'Open ', 'Close ', 'Handle', 'kernel ', '32.dll'; IL wrapper methods bnx/Cne/mnE/Bnh/WnO/Qnc at RVA 0x8610-0x87e8
> 
> **Source**: `ev-000007`

### 3. AES-decrypts embedded data

`T1140` · Confidence **High** · Static

It uses AesCryptoServiceProvider/RijndaelManaged with static arrays in <PrivateImplementationDetails> as Key/IV, calls CreateDecryptor and CryptoStream to decrypt the built-in byte array, then hands it to the subsequent reflection/delegate logic.

> **Evidence**: IL method onH (RVA 0x8904) calls set_Key/set_IV/CreateDecryptor/CryptoStream/FlushFinalBlock; strings include AesCryptoServiceProvider, RijndaelManaged, CryptoStream, FromBase64String
> 
> **Source**: `ev-000007` · `ev-000008`

### 4. Detects debuggers

`T1622` · Confidence **High** · Static

On the initialization path it calls System.Diagnostics.Debugger.get_IsAttached; when a debugger is detected it throws an exception and displays "Debugger Detected", blocking dynamic analysis.

> **Evidence**: String offset 48257 "Debugger Detected"; IL method ln5 (RVA 0x82b4) ldstrs this string and throws; metadata contains Debugger, get_IsAttached
> 
> **Source**: `ev-000007`

### 5. Reflective loading and execution

`T1620` · Confidence **Medium** · Static

It uses GetTypes/GetMethods/MethodBase.Invoke, Activator.CreateInstance, GetManifestResourceStream, DynamicMethod/ILGenerator etc. to reflectively locate and invoke subsequent code in memory, so the main logic does not appear as direct static calls.

> **Evidence**: Strings include GetTypes, GetMethods, Invoke, Activator, CreateInstance, GetManifestResourceStream, DynamicMethod, ILGenerator, GetDelegateForFunctionPointer
> 
> **Source**: `ev-000007`

### 6. Prepares cross-process injection

`T1055` · Confidence **Medium** · Static

It resolves and wraps the APIs required for process injection — OpenProcess, WriteProcessMemory, VirtualAlloc, VirtualProtect, CloseHandle — giving it the ability to write decrypted code into a target process and modify memory permissions to execute it.

> **Evidence**: IL wrapper methods WnO/Cne/mnE/Bnh/Qnc at RVA 0x866c-0x87e8; strings include 'Open ', 'Process', 'Write ', 'Memory', 'Virtual ', 'Protect'
> 
> **Source**: `ev-000007`

### 7. Game interface as cover

`T1036` · Confidence **High** · Static

It contains a complete Sokoban puzzle WinForms interface (Level/Moves/Pushes, level-complete and pause prompts) that presents normal game interaction at runtime and masks the background loading behavior.

> **Evidence**: String offset 39950-42500: Sokoban, Advanced Sokoban, Push every crate onto a target., Level Complete, MOVES, PUSHES
> 
> **Source**: `ev-000007`

### 8. Obfuscated metadata and control flow

`T1027` · Confidence **High** · Static

Type and method names are renamed to short random strings such as SQ, g0 and ET2, and it uses SuppressIldasmAttribute, <PrivateImplementationDetails> constant arrays and large-scale switch control-flow flattening (method j664... contains 200-plus branches), raising the cost of static analysis.

> **Evidence**: Type table contains random names such as SQ/g0/bT4/ET2; strings include SuppressIldasmAttribute; method j664a88490ca445939a5ee4326e338831 (RVA 0x8c80) has 200+ switch targets
> 
> **Source**: `ev-000007`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end of the report).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `encryption_algo` | `AES/Rijndael (AesCryptoServiceProvider, RijndaelManaged), Key/IV taken from <PrivateImplementationDetails> static arrays; an MD5 implementation is also present` | Yes | Static |
| `injection_apis` | `VirtualAlloc, WriteProcessMemory, VirtualProtect, OpenProcess, CloseHandle, FindResourceA (all dynamically resolved from kernel32.dll)` | Yes | Static |
| `payload_location` | `embedded encrypted byte array/managed resource, reflected-loaded after AES decryption in memory; the plaintext and final injection target were not statically recovered` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOC directly usable for blocking; hunting is recommended using the static fingerprints in "Sample Identification" and the behavior traits, with re-verification in an isolated environment.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not judge it as ransomware or an infostealer: no path or API evidence related to file encryption, browser credentials, wallets or keylogging was found.
- Do not claim actual C2 outbound communication: string and structural analysis found no URL, IP or domain, and the network configuration was not recovered.
- Do not claim successful injection and execution in a real environment: no runtime injection result or target-process evidence was obtained this time.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is a managed DLL that requires an external host to load; this analysis did not detonate it directly and obtained no runtime process, memory or network behavior.
2. The plaintext of the embedded encrypted payload and the final injection target could not be statically recovered; the AES Key/IV and ciphertext remain at the <PrivateImplementationDetails> and resource level.
3. No network IOC was found and the C2 cannot be confirmed; the current conclusion is based on .NET metadata, strings and IL structure.
4. Anti-debugging and the reflection chain mean some call relationships can only be inferred indirectly, and the related behaviors have medium confidence.

## Evidence Index

<details>
<summary>Expand 8 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256=b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e, md5=a867533bdc98fef57db06347f39e5556 |
| `ev-000002` | scan.imphash | imphash=dae02f32a21e03ce65412f6e56942daa; only imports mscoree!_CorDllMain |
| `ev-000003` | scan.entropy | .text entropy 5.851 |
| `ev-000004` | scan.entropy | .rsrc entropy 2.83 |
| `ev-000005` | scan.entropy | .reloc entropy 0.102 |
| `ev-000006` | Sample triage | packing probability 25%, signal is very few imported symbols (1) |
| `ev-000007` | String extraction | extracted 739 ASCII / 160 UTF-16LE strings, including ISLC disguise information, split API names, AES/reflection/anti-debugging identifiers and Sokoban UI text |
| `ev-000008` | Cryptographic constant identification | MD5 T-table constant hit @0x10d52 |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
