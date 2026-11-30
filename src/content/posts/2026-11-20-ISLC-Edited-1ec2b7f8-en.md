---
title: "Malware Sample Analysis: ISLC Edited (PE · exe · 1ec2b7f8)"
published: 2026-11-20
draft: true
description: "Malicious (confidence: medium): ISLC Edited · loader/dropper · difficulty hard · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["ISLC", "loader", "dropper", "PE"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-ISLC-Edited-1ec2b7f8"
---

> [!WARNING]
> **Verdict: malicious** · family **ISLC Edited** (tentative) · confidence **medium**
>
> Aliases: FenlandPumping loader, Wagnardsoft.GamePanel, Wagnardsoft.Form1
>
> This is a modified .NET WinForms application: the original "Fenland Pumping" simulator UI code is still present, but a hidden loader has been inserted into the designer methods SuspendLayout, InitializeComponent, and the .cctor. The loader extracts 69632 bytes from the embedded Credit bitmap in R/G/B channel order, producing a second-stage .NET DLL that begins with MZ (assembly name ISLC Edited.dll), then loads it in memory via AppDomain.Load, reassembles "Load" and the delimiter from split strings, and finally instantiates the payload entry type through Activator.CreateInstance. The second stage goes on to pull an image from the host assembly resource XveW and reflectively invoke a later entry (GetTypes[7].GetMethods[17].Invoke), a classic multi-stage in-memory loading chain. All of the above was verified directly from locally decompiled IL.

## At a glance

| Item | Details |
|:--|:--|
| Family | **ISLC Edited** · aliases FenlandPumping loader, Wagnardsoft.GamePanel, Wagnardsoft.Form1 · _tentative_ |
| Confidence | **medium** |
| Behavior class | loader · dropper |
| Difficulty | hard |
| First seen | 2026-11-18 10:00:10 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1ec2b7f895523883339da07104dab84ba8b912399496a0b2f3b20ec1884ad8a7/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Bitmap conceals stage 2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Payload disguised as image data</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Split strings rebuild Load</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Reflectively load in-memory assembly</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Instantiate payload entry</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `1ec2b7f895523883339da07104dab84ba8b912399496a0b2f3b20ec1884ad8a7` |
| MD5 | _not recorded_ |
| Size | 2,561,024 bytes (2.4 MB) |
| Type | PE · `exe` |

## Behavior analysis

A total of **8** behaviors, each with evidence attached, and all obtainable statically.

### 1. Bitmap conceals stage 2

`T1027.003` · confidence **high** · static

Inside MillForm.SuspendLayout the embedded Credit bitmap resource is read, Run(Bitmap, 0x11000) is called to extract the hidden bytes, and the result is stored in the instance field das.

> **Evidence**: SuspendLayout rva 0x4101: call get_Credit / call Run / stfld das; Run rva 0x25c0 uses GetPixel(x=pi/Height, y=pi%Height) with R/G/B three-channel concatenation
>
> **Source**: `ev-000002` · `ev-000006`

### 2. Payload disguised as image data

`T1027.003` · confidence **high** · static

The second-stage PE lives entirely in the bitmap's pixel channels; on disk it is nothing but a 93KB Bitmap resource, so static scanning will not directly hit MZ/PE; once extracted, the first 4 bytes are MZ and the file header is a 32-bit DLL.

> **Evidence**: extracted output stage_payload.bin starts with 4d5a9000; PE machine=I386, Characteristics=DLL, COM_DESCRIPTOR rva=0x2008
>
> **Source**: `ev-000002` · `ev-000004`

### 3. Split strings rebuild Load

`T1027` · confidence **high** · static

The static constructor writes the joined string "5876655772D71DAD971627372D71DAD972D71DAD9" into the field intConn; it is then split on "72D71DAD9", and "L"+"oad" are concatenated into "Load", avoiding a plaintext API name.

> **Evidence**: .cctor rva 0x4119 ldstr 5876655772D71DAD971627372D71DAD972D71DAD9 / stsfld intConn; from offset 2605 in InitializeComponent: ldstr 'L', 'oad', String.Concat, Regex.Split
>
> **Source**: `ev-000006`

### 4. Reflectively load in-memory assembly

`T1620` · confidence **high** · static

Thread.GetDomain fetches the current AppDomain, and Microsoft.VisualBasic.CompilerServices.LateBinding.LateGet is called with the member name "Load", loading das (the second-stage byte array) straight into the current process without touching disk.

> **Evidence**: InitializeComponent offsets 2599-2647: call Thread::GetDomain / LateBinding::LateGet / castclass System.Reflection.Assembly; das is written by SuspendLayout
>
> **Source**: `ev-000006`

### 5. Instantiate payload entry

`T1620` · confidence **high** · static

It takes the second exported type of the loaded assembly and builds a three-argument instance from the Regex.Split results plus "FenlandPumping" (Activator.CreateInstance), triggering the second stage's initialization logic.

> **Evidence**: InitializeComponent offsets 2653-2716: Assembly::GetExportedTypes → ldelem.ref 1 → Activator::CreateInstance, with arguments parts[0], parts[1], 'FenlandPumping'
>
> **Source**: `ev-000006`

### 6. Payload reads host resources

`T1005` · confidence **high** · static

The second stage obtains the shell assembly through Assembly.GetEntryAssembly, constructs a ResourceManager, and reads the host resource XveW bitmap by parameter name, showing that the follow-on payload is still carried by shell resources.

> **Evidence**: stage2 method 122 rva 0xd6c0 call Assembly::GetEntryAssembly; method 17 rva 0x2c5c newobj ResourceManager / GetObject / castclass Bitmap
>
> **Source**: `ev-000006` · `ev-000007`

### 7. Reflectively invoke follow-on entry

`T1620` · confidence **high** · static

The second stage takes the 7th type and the 17th method of the follow-on assembly and runs them through parameterless reflection (MethodBase.Invoke(null,null)), forming a third-level load/execute chain.

> **Evidence**: stage2 method 13 rva 0x28c8: Assembly::GetTypes → ldelem.ref 7 → Type::GetMethods → ldelem.ref 17 → MethodBase::Invoke
>
> **Source**: `ev-000006` · `ev-000007`

### 8. Masquerades as game panel component

`T1036` · confidence **high** · static

The second-stage assembly self-reports the name "ISLC Edited.dll", with namespace Wagnardsoft and public types GamePanel/Form1, plus SuppressIldasmAttribute and Georgian-character identifiers — clear anti-analysis traits.

> **Evidence**: stage2 #Strings: 'ISLC Edited.dll', 'ISLC Edited', 'Wagnardsoft', 'GamePanel', 'Form1'; TypeDef 2/3
>
> **Source**: `ev-000007`


## IOC (de-weaponized)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis method and limitations" at the end for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `stage2_resource` | `Properties.Resources.Credit (153x152, 32bpp BMP, serialized in .text at offset 0x145f4)` | yes | Static |
| `stage2_extract_size` | `0x11000 (69632) bytes, in R/G/B channel order over pixels x=pi/Height, y=pi%Height` | yes | Static |
| `stage2_sha256` | `073eaa28846bed6b2702b3cc9ce3d4c63669293d16714b8e07f5da0a59aa31dd` | no | Static |
| `delimiter` | `72D71DAD9` | yes | Static |
| `loader_args` | `58766557,716273,FenlandPumping (first two items are hexadecimal, decoding to XveW and qbs)` | yes | Static |
| `stage3_resource` | `Properties.Resources.XveW (929x977 RGBA PNG, serialized in a 0x25c377-byte block after .text offset 0x145f4)` | yes | Static |
| `stage3_key` | `qbs` | yes | Static |

## Do not misjudge

:::important
The conclusions below are **easily misjudged**; be careful when citing this report.

- Do not assert that a remote C2, a downloader, or data exfiltration exists: no network APIs such as System.Net/HTTP/Socket/DNS appear in the metadata or IL of either payload stage, and no recoverable plaintext URL exists.
- Do not assert that the third stage has been extracted or successfully executed: XveW's image-fetch and decryption logic sits inside the heavily obfuscated second stage, has not been statically restored, and has no dynamic observation either.
- Do not classify the sample as ransomware or a stealer merely because of the large bitmap resource: the bitmap is a payload container, and no file encryption, credential collection, or browser data access has been observed.
:::

## Analysis method and limitations

| Item | Details |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The dynamic sandbox guest agent was unresponsive during this analysis window (repeated launches all returned tool busy / not ready), so no real runtime process, network, or memory observations were obtained; reproduced is recorded as false.
2. The second stage is an obfuscated .NET assembly with control-flow flattening plus string encryption; its internal image-fetch/decryption algorithm has not been fully restored, and the third-stage payload was not extracted.
3. Extracting the XveW bitmap directly in plain RGB order did not yield a PE, which indicates the third stage uses a transformation keyed on qbs; this logic needs dynamic execution or further deobfuscation to confirm.
4. The sample PE has AddressOfEntryPoint 0 and no native import table, a common shape for newer .NET assemblies, so it must not be judged a corrupted file on that basis.

## Evidence index

<details>
<summary>Expand 6 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing & fingerprinting | sha256=1ec2b7f8…ad8a7, md5=5c312e912449213d20c696057c18ef56 |
| `ev-000002` | scan.entropy | .text entropy 7.95 (2.56MB in size, containing 2.47MB of .NET resources and bitmap data) |
| `ev-000004` | Sample triage | Packing likelihood 60%: high-entropy executable section, zero imported symbols; no anomalous section table |
| `ev-000005` | String extraction | String hit DT{u$} (inside the bitmap data; an incidental byte sequence, not a flag) |
| `ev-000006` | String extraction | 4986 ASCII / 296 UTF-16 strings: FenlandPumping business strings and WinForms metadata |
| `ev-000007` | String extraction | Second-stage strings: ISLC Edited.dll, Wagnardsoft, GamePanel, Form1, Georgian type names |

</details>

---

_The sample in this report is not public; the IOCs are de-weaponized; for security research only._
