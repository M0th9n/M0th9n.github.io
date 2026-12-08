---
title: "Malware Sample Analysis: HijackLoader (PE · exe · 5e217e77)"
listTitle: "HijackLoader · 5e217e77"
published: 2026-12-07
draft: false
description: "Malicious (confidence medium): HijackLoader · loader/downloader/injector · difficulty medium · dynamic sandbox + static decompilation"
tags: ["HijackLoader", "loader", "downloader", "injector", "PE"]
family: "HijackLoader"
behaviors: ["loader", "downloader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-HijackLoader-5e217e77"
---

> [!WARNING]
> **Verdict: malicious** · family **HijackLoader** · confidence **medium**
> 
> Aliases: IDATLoader, IDAT Loader, GHOSTPULSE
> 
> The sample is an NSIS shell disguised as an installer; when actually run it drops and re-executes a loader of the same origin, and the child process uses the legitimate system module mshtml.dll as a host to complete module stomping, while continuously sending requests to a download address with a fixed file ID on Google Drive to obtain the next-stage payload. Memory forensics shows the main module's PE header, entry point and section table were entirely replaced, the mapping source is mshtml.dll, and ntdll is patched; this is clear loader/injection behavior rather than an ordinary installer or greyware.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **HijackLoader** · aliases IDATLoader, IDAT Loader, GHOSTPULSE |
| Confidence | **medium** |
| Behaviors | loader · downloader · injector |
| Difficulty | medium |
| First seen | 2026-12-07 13:43:27 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/5e217e771c3042081dd37836bc11f50153082cd9897715ef3a1c2e58a7a275bf/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguised NSIS installer delivery</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Decode embedded call script</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Split container, read encrypted payload</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Self-copy and re-execute</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Stomp mshtml.dll host</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `5e217e771c3042081dd37836bc11f50153082cd9897715ef3a1c2e58a7a275bf` |
| MD5 | _not recorded_ |
| Size | 1,373,152 bytes (1.3 MB) |
| Type | PE · `exe` |
| IMPHASH | `9be4f90f50c714bc00cc8beb2e137299` |
| TLSH | `T10655ADC2F30282E8E526CBF21E5B907199092EFCE821594D649F776E0BF235144ABF5D` |
| Compile time | 2026-07-10 06:24:30 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.86 (`.rdata`) |
| PDB path | _not recorded_ |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence; **4** are obtainable statically and **4** were obtained through dynamic analysis.

### 1. Disguised NSIS installer delivery

`T1036` · confidence **high** · static

Runs as an NSIS installer shell (its UI and strings follow Nullsoft v3.13.7497.330), dropping the payload files Vahines, the encoded configuration reendorsement, and decoy files such as Tregetour.ini and skyldneres.jpg into a temporary installation directory.

> **Evidence**: nsis_x/[NSIS].nsi: File Vahines / File reendorsement / File Tregetour.ini; scan.strings off=37376 onward are NSIS runtime strings (Exec: command, WriteRegStr, etc.)
> 
> **Source**: `ref:eb847c5c6e` · `ref:b6125cc2ee`

### 2. Decode embedded call script

`T1140` · confidence **high** · static

Reads hex text at offset 12 of reendorsement, XORs each 8 characters as a little-endian 32-bit integer with the key 0x73CD6EFB, and recovers the NSIS System::Call instruction sequence (CreateFileA, VirtualAlloc, SetFilePointer, ReadFile, CloseHandle, LoadLibraryA, GetProcAddress, CallWindowProcW).

> **Evidence**: reendorsement[12:12+2048] XOR 0x73CD6EFB -> 'KERNEL32::SetFilePointer(ir5, i 6800 ...)' / 'KERNEL32::ReadFile(ir5, i r1, i 1656 ...)' / 'KERNEL32::LoadLibraryA(m \'ntdll\')' / 'user32::CallWindowProcW(...)'
> 
> **Source**: `ev-000014` · `ref:f3a2d462bc`

### 3. Split container to read encrypted payload

`T1027.009` · confidence **high** · static

Vahines is split at fixed offsets: a 6800-byte header, a 1656-byte stub at offset 6800, and a 425932-byte encrypted payload at offset 8456; the script first calls VirtualAlloc(1656, PAGE_EXECUTE_READWRITE) to receive the stub, then VirtualAlloc (about 70MB) to receive the payload, and finally enters the stub via CallWindowProcW.

> **Evidence**: System::Call: VirtualAlloc(0,1656,0x3000,0x40) + ReadFile 425932; container offsets and lengths 6800/1656/8456/425932; payload entropy 7.623
> 
> **Source**: `ev-000014` · `ref:f114f23b83`

### 4. Self-copy and second-stage execution

`T1106` · confidence **high** · dynamic

After the installer process starts, it spawns a child process whose hash is completely identical to itself (the parent image is itself); the child process's working directory is %TEMP%\Syndefalds204\impasture\upcoil, and the child process then carries out the network and injection behavior.

> **Evidence**: Process telemetry: pid 4996 image=C:\dyn\samples\<sha>.exe parent_image=same path.exe parent_pid=2808 sha256 identical; process creates working directory %TEMP%\Syndefalds204\impasture\upcoil
> 
> **Source**: `ref:35d01b54e7` · `ref:a9f28d5bde`

### 5. Stomp the mshtml.dll host

`T1055` · confidence **high** · dynamic

The child process maps the legitimate system module mshtml.dll via SEC_IMAGE to 0x140000000, overwriting its own main module image so that the main module's PE header, entry point and section table are all rewritten; meanwhile ntdll has 3 code patches.

> **Evidence**: Memory forensics report: module 0x140000000 module_file=<sha>.exe mapped_file=C:\Windows\System32\mshtml.dll; is_pe_replaced=1, ep_modified=1, sec_hdr_modified=1; ntdll patches=3
> 
> **Source**: `ref:3d8fbe0a99` · `ref:a53559c4a2` · `ref:fbcc5d72d3`

### 6. Fetch payload from Google Drive

`T1105; T1071.001` · confidence **high** · dynamic

The child process first resolves drive[.]google[.]com, then repeatedly requests /uc?export=download&id=1zVTIRcmFnfYRI3P6agcuNOgE-GjkYdxs with a Firefox browser UA, retrying at intervals of about 10 seconds; network monitoring recorded only the requests and did not obtain a response body.

> **Evidence**: Network monitoring: 06:38:52-06:41:52 GET /uc?export=download&id=1zVTIRcmFnfYRI3P6agcuNOgE-GjkYdxs Host: drive[.]google[.]com User-Agent: ...Firefox/157.0; DNS A query drive[.]google[.]com (pid 4996)
> 
> **Source**: `ref:35d01b54e7` · `ref:a9f28d5bde`

### 7. Encrypted payload evades static identification

`T1027` · confidence **high** · static

The 425932-byte payload inside Vahines has entropy 7.623; static scanning found no readable strings and no cryptographic constant hits, and the next-stage code can only be obtained after the stub decrypts it at runtime.

> **Evidence**: extracted/vahines_payload.bin entropy=7.623, strings no readable strings; scan.crypto hit_count=0
> 
> **Source**: `ref:e7ae34d80a` · `ref:f4cd1ffabe`

### 8. Write and execute NSIS plugin

`T1106` · confidence **high** · dynamic

The installer process writes System.dll (the NSIS System plugin) under %TEMP%\nsc*.tmp and loads it; that plugin executes the decoded System::Call call chain.

> **Evidence**: Telemetry file created: pid 2808 image=<sha>.exe -> %TEMP%\nsc5C3B.tmp\System.dll
> 
> **Source**: `ref:a9f28d5bde`


## IOC (Defanged)

### Network

> Grading: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether verification has been completed in a controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**Real server side still unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://drive[.]google[.]com/uc?export=download&id=1zVTIRcmFnfYRI3P6agcuNOgE-GjkYdxs` | 443 | download | dynamic | observed |

### Host

> Auto-grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%TEMP%\Syndefalds204\impasture\upcoil` (high confidence)
- `%TEMP%\nsc*.tmp\System.dll` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `payload_url` | `hxxps://drive[.]google[.]com/uc?export=download&id=1zVTIRcmFnfYRI3P6agcuNOgE-GjkYdxs` | yes | static |
| `install_dir` | `%TEMP%\Syndefalds204\impasture\upcoil` | yes | dynamic |
| `stage2_container` | `Vahines: 6800-byte header + 1656-byte stub @0x1A90 + 425932-byte encrypted payload @0x2108` | yes | static |
| `stager_decode_key` | `0x73CD6EFB` | yes | static |
| `http_user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:157.0) Gecko/20100101 Firefox/157.0` | no | static |
| `installer_brand` | `Skifere / Nullsoft Install System v3.13.7497.330` | no | static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `hxxps://drive[.]google[.]com/uc?export=download&id=1zVTIRcmFnfYRI3P6agcuNOgE-GjkYdxs` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writing of `%TEMP%\Syndefalds204\impasture\upcoil` and `%TEMP%\nsc*.tmp\System.dll` and the parent process chain, to confirm whether these are sample drop or persistence locations.

> The above is a draft remediation recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- Do not assert that the final payload is Lumma or any specific stealer family: only a Google Drive download request was observed, no response body was obtained, and the embedded 425932-byte payload was not decrypted.
- Do not assert that the sample has achieved persistence: dynamic telemetry shows no service creation, scheduled tasks, or autorun registry entries.
- Do not attribute the collection/monitoring component images and corresponding service and registry events in the memory dumps and telemetry to the sample; those are forensic actions of the analysis environment.
- Do not judge it as an ordinary installer or PUA based solely on the NSIS shell and decoy files; the real execution chain has completed module stomping and payload download.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The Google Drive download returned no content in the isolated network, so c2/download and payload_url are recorded per static recoverability and marked pending_dynamic_verify.
2. The 425932-byte encrypted payload inside Vahines was not decrypted, and the hash and family of the next-stage PE were not obtained; the family determination is based on the loading chain and public traits of the same family, not on a family config magic hit.
3. No persistence, service creation, or autorun registry writes were observed; the service and registry events in telemetry come from the analysis tooling itself and have been excluded.
4. The installation directory and decoy file names are randomly generated by the installer script; other sample variants may use different names.
5. Many branches in the NSIS script are obfuscated junk code; static semantics are based only on the System::Call sequence relevant to the execution chain.

## Evidence Index

<details>
<summary>Expand 23 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1 and file size 1373152 |
| `ev-000002` | scan.imphash | imphash=9be4f90f50c714bc00cc8beb2e137299 |
| `ev-000012` | String extraction | main sample strings, off=37376 onward are NSIS runtime strings |
| `ev-000013` | String extraction | Vahines has no meaningful readable strings (encrypted container) |
| `ev-000014` | evidence.record | reendorsement XOR decode recovers the System::Call loading chain (self-reported evidence) |
| `ref:abdcd3ea3c` | Sample triage | M1 triage: no packer signal, 9 sections, .ndata zero-entropy large virtual region |
| `ref:5886ad28af` | PE structure parsing | PE structure: AMD64 GUI, entry 0x4383, image base 0x140000000 |
| `ref:126565d93d` | Import table parsing | Imports 7 DLLs/166 symbols, consistent with the NSIS runtime import surface |
| `ref:eb847c5c6e` | bash | [NSIS].nsi contains File Vahines/reendorsement/decoy files and System::Call branches |
| `ref:f3a2d462bc` | bash | Decoded System::Call snippets (SetFilePointer/ReadFile/LoadLibraryA/CallWindowProcW) |
| `ref:069f0a259b` | Dynamic sandbox | Real detonation: process 2808 starts, spawns 4996, produces 6 memory dumps, network log 48225 bytes |
| `ref:35d01b54e7` | bash | Timeline/ETW/network logs: child process 4996, drive[.]google[.]com download requests and retries |
| `ref:3d8fbe0a99` | bash | Memory forensics file list and detached scan results of mshtml.dll for 4996 |
| `ref:a53559c4a2` | bash | Extracted the 4996 main module dump and scan_report (mapping source mshtml.dll, PE header rewritten, 3 ntdll patches) |
| `ref:fbcc5d72d3` | PE structure parsing | Dumped main module: 996 imported DLLs, 44 exports, consistent with the mshtml.dll profile |
| `ref:a9f28d5bde` | bash | System telemetry: child process working directory %TEMP%\Syndefalds204\impasture\upcoil, writes nsc*.tmp\System.dll, DNS query drive[.]google[.]com |
| `ref:9237bd41f2` | bash | Telemetry event inventory: service/registry events all come from analysis tooling; no sample persistence activity found |
| `ref:e7ae34d80a` | String extraction | Vahines has no readable strings |
| `ref:f4cd1ffabe` | Cryptographic constant identification | Vahines has no cryptographic constant hits |
| `c2_evidence:5e217e77` | Connection evidence extraction | Dynamic network monitoring recorded 17 connection attempts to drive[.]google[.]com:443; no full session captured |
| `telemetry:5e217e77` | Dynamic telemetry | Dynamic telemetry recorded: 128 process/file events from monitoring components; 2 ETW short-lived process events; 24 tool/system noise events filtered out |
| `etw:5e217e77:2808` | Process event monitoring | Short-lived process event: 5e217e771c3042081dd37836bc11f50153082cd9897715ef3a1c2e58a7a275bf.exe (pid 2808; MD5=F628FDBCCF118317ADEBA92D57CF5939,SHA256=5E217E771C3042081DD37836BC11F50153082CD9897715EF3A1C2E58A7A275BF,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299) |
| `etw:5e217e77:4996` | Process event monitoring | Short-lived process event: 5e217e771c3042081dd37836bc11f50153082cd9897715ef3a1c2e58a7a275bf.exe (pid 4996; MD5=F628FDBCCF118317ADEBA92D57CF5939,SHA256=5E217E771C3042081DD37836BC11F50153082CD9897715EF3A1C2E58A7A275BF,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
