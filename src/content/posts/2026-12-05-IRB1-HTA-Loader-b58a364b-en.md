---
title: "Malware Sample Analysis: IRB1 HTA Loader (other · hta · b58a364b)"
listTitle: "IRB1 HTA Loader · b58a364b"
published: 2026-12-05
draft: false
description: "Malicious (medium confidence): IRB1 HTA Loader · loader/dropper · difficulty hard · pure static analysis"
tags: ["IRB1 HTA Loader", "loader", "dropper", "HTA", "Script"]
family: "IRB1 HTA Loader"
behaviors: ["loader", "dropper"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-05-IRB1-HTA-Loader-b58a364b"
---

> [!WARNING]
> **Verdict: Malicious** · Family **IRB1 HTA Loader** (uncertain) · Confidence **Medium**
> 
> Aliases: IRB1 loader, HTA PowerShell hollowing loader
> 
> The sample is a multi-stage HTA loader: after the outer HTA hides its window, PowerShell self-decrypts and compiles a C# loader; the C# then decrypts the payload from the file with a single-byte XOR, decompresses a 32-bit PE, and creates nslookup.exe suspended before performing process hollowing injection. The injected Rust stub then parses the IRB1 v1 encrypted container at the end of the file, preparing to load the .NET payload through the CLR host. All of the above was obtained directly through local static decryption, decompilation, and disassembly, showing clear malicious delivery and stealthy execution intent.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **IRB1 HTA Loader** · Aliases IRB1 loader, HTA PowerShell hollowing loader · _uncertain_ |
| Confidence | **Medium** |
| Behaviors | loader · dropper |
| Difficulty | hard |
| First seen | 2026-12-03 09:43:15 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/b58a364ba97497600fb16a5616981fca01c365041c9ccbe08402df0ce3260770/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Hide window and clean up ancestors</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Self-download to temp directory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">PowerShell script block execution</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">XOR-decrypt embedded C# loader</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Decompress embedded 32-bit payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `b58a364ba97497600fb16a5616981fca01c365041c9ccbe08402df0ce3260770` |
| MD5 | _Not recorded_ |
| Size | 474,909 bytes (463.8 KB) |
| Type | other · `hta` |
| TLSH | `T121A40128F2C7147C7EC9E5710968196F10A86F9D1A576BB343BF6AD21F77BA22740C08` |

## Behavior Analysis

**8** behaviors in total, each backed by evidence, and all obtainable statically.

### 1. Hide window and clean up ancestors

`T1564.003` · Confidence **High** · Static

The HTA moves the window off-screen and sets its size to zero; it then uses PowerShell and C# to set extended window styles, hide the console, and terminate ancestor processes such as cmd, powershell, and conhost along the parent chain, reducing the chance of discovery by the user or command-line auditing.

> **Evidence**: s1_d0.js: window.moveTo(-32000,-32000), resizeTo(0,0); stage2_cs.txt: EndAncestors/HideFamily use NtQueryInformationProcess, Process.Kill, EnumWindows, ShowWindow.
> 
> **Source**: `ref:28e462c030` · `ref:7f08b38b04`

### 2. Self-download to temp directory

`T1105` · Confidence **High** · Static

When the HTA is opened over http or https, the script uses MSXML2.ServerXMLHTTP.6.0 and PowerShell WebClient to download itself as %TEMP%\OkOfGeRXIz.hta, and only continues after verifying that the response contains exit /b, achieving delivery from a remote page to a local file.

> **Evidence**: s2_d0.js: BlnSrEwA.indexOf("hxxp://") / ("hxxps://"), ExpandEnvironmentStrings("%TEMP%\\"), DownloadFile, CBzECZvz=CtYCxd.
> 
> **Source**: `ref:e7a4f77095` · `ref:28e462c030`

### 3. PowerShell script block execution

`T1059.001` · Confidence **High** · Static

The script places a large block of PowerShell code into the environment variable SpDskz, then launches -NoProfile -NonInteractive -Command "[scriptblock]::Create($env:SpDskz).Invoke"; the inner PowerShell receives the same script via redirected standard input, evading command-line-argument-based reputation checks and detection.

> **Evidence**: s2_d0.js: XnKfqfTN.Item("SpDskz"), PvVqjakQ.Run(...powershell.exe... -Command "[scriptblock]::Create(...).Invoke"); the inner ProcessStartInfo sets RedirectStandardInput.
> 
> **Source**: `ref:28e462c030` · `ref:e7a4f77095`

### 4. XOR-decrypt embedded C# loader

`T1140` · Confidence **High** · Static

PowerShell searches the HTA byte stream for exit /b, skips the newline, reads a 1-byte key and a 4-byte length, XORs 15836 bytes with the single-byte key 0x23, and after obtaining the C# source compiles it dynamically with Add-Type and invokes LGblorzCHJRN.QlwkjLSiFOtN.

> **Evidence**: at file offset 0x5950 is EXit /b\r\n; then key=0x23, N=15836; the decrypted result starts with using System;, sha256=b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5.
> 
> **Source**: `ref:476c70c634` · `ref:7f08b38b04`

### 5. Decompress embedded 32-bit payload

`T1140` · Confidence **High** · Static

The C# loader searches the remaining bytes for the 8-byte marker {150,5,150,33,13,90,238,110}, reads a 16-byte mask and restores the container by cyclic XOR; it parses wideLen=0 and narrowLen=136278, decompresses the 32-bit payload with raw deflate, and obtains a 245248-byte PE.

> **Evidence**: stage2_cs.txt: mcpcggp/marker, mask, DeflateStream Decompress; the decompressed result starts with MZ, sha256=005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af.
> 
> **Source**: `ref:7f08b38b04` · `ref:bdc964cd0b`

### 6. Hollow nslookup.exe injection

`T1055.012` · Confidence **High** · Static

C# creates nslookup.exe suspended, reads the thread context, allocates read-write-execute memory via VirtualAllocEx, maps the PE headers and sections, patches base relocations, writes the image and sets the entry point in the thread context, and finally executes it with ResumeThread.

> **Evidence**: stage2_cs.txt: CreateProcessW(..., 0x0800000C, ...), VirtualAllocEx(..., 0x3000, 0x40), WriteProcessMemory, SetThreadContext, ResumeThread; the host is the SysWOW64/Sysnative nslookup.exe returned by mhfljbe.
> 
> **Source**: `ref:7f08b38b04` · `ref:25b9e33963`

### 7. Rust stub loads .NET payload

`T1620` · Confidence **Medium** · Static

The injected 32-bit PE is a Rust-compiled stub that imports mscoree!CLRCreateInstance and contains strings such as PayloadView, StreamCipherError, and incomplete/corrupt deflate stream; it reads the IRB1 v1 container at the end of the HTA file, performs stream-cipher decryption and deflate decompression, and then loads the .NET assembly through the CLR host.

> **Evidence**: narrow.bin imports mscoree.dll!CLRCreateInstance; strings PayloadView, StreamCipherError, IRB1; disassembly at 0x402205/0x402255 compares dword ptr [eax] with 0x31425249 and checks [eax+4]==1.
> 
> **Source**: `ref:25b9e33963` · `ref:a9cdacdb1a` · `ref:949f5c0b08` · `ref:8b4fec1c32`

### 8. Payload path passed via environment variable

`T1027` · Confidence **High** · Static

Before injection, C# writes the HTA file path into the environment variable jZpTxFEypCiTjHxK; the Rust stub uses it to reopen the same file and locate the IRB1 container, so the injected image does not directly carry the full payload path.

> **Evidence**: stage2_cs.txt: Environment.SetEnvironmentVariable(envName, path), envName passed by mhkxkrd(..., "jZpTxFEypCiTjHxK"); narrow.bin has the same string at 0x2f550.
> 
> **Source**: `ref:7f08b38b04` · `ref:949f5c0b08`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason in "Analysis Method and Limitations" at the end).
:::

### Host

> Auto-grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Dropped paths**

- `%TEMP%\OkOfGeRXIz.hta` (high confidence)
- `%SystemRoot%\SysWOW64\nslookup.exe` (high confidence)
- `%SystemRoot%\Sysnative\nslookup.exe` (high confidence)
- `%SystemRoot%\System32\nslookup.exe` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `container_magic` | `IRB1 (version 1)` | Yes | Static |
| `stage2_xor_key` | `0x23` | Yes | Static |
| `stage2_csharp_size` | `15836` | Yes | Static |
| `stage2_csharp_sha256` | `b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5` | Yes | Static |
| `narrow_payload_size` | `245248` | Yes | Static |
| `narrow_payload_sha256` | `005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af` | Yes | Static |
| `wide_payload_size` | `0` | No | Static |
| `final_payload_container_size` | `299884` | Yes | Static |
| `injection_host` | `%SystemRoot%\SysWOW64\nslookup.exe (x86) / %SystemRoot%\Sysnative\nslookup.exe (x64)` | Yes | Static |
| `payload_path_env` | `jZpTxFEypCiTjHxK` | Yes | Static |
| `c2_hosts` | `-` | Yes | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes and parent process chains of `%TEMP%\OkOfGeRXIz.hta`, `%SystemRoot%\SysWOW64\nslookup.exe`, and `%SystemRoot%\Sysnative\nslookup.exe` to determine whether they are sample drop or persistence locations.

> The above is a draft of handling recommendations based on the evidence in this report; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not conclude from process hollowing, window hiding, and the CLR host alone that the sample has stealer, RAT, or ransomware capabilities; the final .NET payload was not decrypted in static analysis, and its specific functionality is unconfirmed.
- Do not claim the sample connected to C2 or made outbound connections; this analysis obtained no network session, domain, or IP.
- Do not treat nslookup.exe as evidence of network queries or a C2 channel; here it is merely the host process created suspended and hollowed for injection.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | Yes (stage2 `005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af`) |

**Limitations and To Be Verified**

1. This was pure static analysis without dynamic sandbox or emulated execution; no runtime process, file, registry, or network behavior was obtained, reproduced=false.
2. The 299884-byte IRB1 v1 container at the end of the file has not been decrypted; its stream-cipher key/algorithm was not fully recovered, and the final .NET assembly, C2 addresses, and the family's true functionality cannot be confirmed.
3. No C2 communication or network IOC was observed in this run; the c2 field is empty.
4. The C# loader requires a wide payload in its 64-bit branch, but wideLen=0 in the container; opening under a 64-bit host may not perform injection, and the actual host bitness and execution path are unverified.
5. The family name is a candidate name based on the IRB1 container magic and Rust stub characteristics, lacking a public vendor naming reference; family.uncertain=true.

## Evidence Index

<details>
<summary>Expand 12 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:29cca4e67e` | file/hex inspection | Confirmed the sample is HTA text rather than PE/ELF; read the file header and overall structure. |
| `ref:f6303f9ba6` | script/parser | Located the boundaries of the two script blocks and counted obfuscated tags and script lengths. |
| `ref:28e462c030` | script/decoder | Restored the first JavaScript segment from three-digit decimal ASCII encoding, revealing window hiding and PowerShell invocation. |
| `ref:e7a4f77095` | script/decoder | Restored the second JavaScript segment, revealing self-download, environment-variable parameter passing, and PowerShell script block execution. |
| `ref:476c70c634` | script/parser | Located the exit /b marker at file offset 0x5950 and the following key, length, and payload layout. |
| `ref:7f08b38b04` | script/decryptor | Decrypted 15836 bytes with key=0x23, yielding the C# loader source, sha256=b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5. |
| `ref:bdc964cd0b` | script/decryptor | Parsed the 8-byte marker and the 16-byte cyclic-XOR container, extracting the 32-bit PE with raw deflate, sha256=005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af. |
| `ref:25b9e33963` | PE structure parsing | Parsed the 32-bit PE: I386, 5 sections, 1 export, imports from mscoree/oleaut32/ole32/user32, etc. |
| `ref:a9cdacdb1a` | Import table parsing | Confirmed imports of mscoree!CLRCreateInstance, SafeArray family, file and memory APIs, etc., imphash=518393cbaf8ff5cb9480a8826361712c. |
| `ref:bbded40b53` | pe.exports | Confirmed the sole export name xxxxxxx_stub.exe, ordinal 1, RVA 0xD130. |
| `ref:949f5c0b08` | String extraction | Extracted strings including PayloadView, StreamCipherError, IRB1, jZpTxFEypCiTjHxK, CLR versions, and Rust build paths. |
| `ref:8b4fec1c32` | disasm.function | Disassembled the IRB1 validation path: compares 0x31425249 and checks the version byte equals 1, then enters the header field transformation logic. |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
