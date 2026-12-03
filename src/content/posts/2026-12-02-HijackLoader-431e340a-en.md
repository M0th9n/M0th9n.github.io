---
title: "Malware Sample Analysis: HijackLoader (PE · exe · 431e340a)"
listTitle: "HijackLoader · 431e340a"
published: 2026-12-02
draft: false
description: "Malicious (low confidence): HijackLoader · loader/injector/dropper · difficulty hard · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["HijackLoader", "loader", "injector", "dropper", "PE"]
family: "HijackLoader"
behaviors: ["loader", "injector", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-HijackLoader-431e340a"
---

> [!WARNING]
> **Verdict: Malicious** · Family **HijackLoader** (uncertain) · Confidence **Low**
> 
> Aliases: IDAT Loader, Rust proxy-DLL loader
> 
> This PE carries both the EXECUTABLE_IMAGE and DLL flags and exports 296 functions with the same names as msi.dll while forging its version information as Microsoft PDH.DLL — a proxy-DLL disguise. Decompilation confirms that DllMain creates a thread that enters the payload function, which dynamically resolves ntdll/kernel32 APIs, queries the process token, installs a kernel driver service named 3750665755711127Svc, and reads a high-entropy encrypted second-stage payload from RCDATA resource 1001. Overall it behaves as a loader/injector, not a normal system component.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **HijackLoader** · aliases IDAT Loader, Rust proxy-DLL loader · _uncertain_ |
| Confidence | **Low** |
| Behavior class | loader · injector · dropper |
| Difficulty | hard |
| First seen | 2026-12-02 06:38:01 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/431e340a1b9ddb28b7cd3a985e3f5bc01fee5947c31af39a6d5970245ef1f42c/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake msi.dll export proxy</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Verify host is rundll32</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">DllMain spawns payload thread</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Read resource, decrypt stage 2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Install kernel driver service</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `431e340a1b9ddb28b7cd3a985e3f5bc01fee5947c31af39a6d5970245ef1f42c` |
| MD5 | _not recorded_ |
| Size | 877,568 bytes (857.0 KB) |
| Type | PE · `exe` |
| IMPHASH | `952801750f5689f7d4e0a5d348b9d1e0` |
| TLSH | `T10E15D096B2804179F017C178C2639666EB777C854B22A9EF23B402743E36FE1AB3D715` |
| Compile time | 2000-04-18 15:46:10 UTC |
| Digital signature | No signature table |
| Highest section entropy | 6.72 (`.rdata`) |
| PDB path | `zjw79_ggmf.pdb` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence, and all are statically available.

### 1. Fake msi.dll export proxy

`T1574.002` · Confidence **High** · Static

The file sets both the EXECUTABLE_IMAGE and DLL flags and exports 296 functions with the same names as msi.dll (ordinal base 5); its internal name is zjw79_ggmf.dll, yet the version resource claims to be Microsoft PDH.DLL (10.0.22621.4391). These export stubs only return constants and do not forward to the real msi.dll, constituting a proxy-DLL disguise and a sideloading attack surface.

> **Evidence**: pe_exports: 296 Msi* exports; VersionInfo InternalName=PDH.DLL/OriginalFilename=PDH.DLL; Characteristics=0x2022 (EXECUTABLE_IMAGE|DLL)
> 
> **Source**: `ref:7d5526b87c` · `ev-000023` · `ev-000027`

### 2. Verifies the host is rundll32

`T1036.005` · Confidence **High** · Static

The subroutine FUN_180008060 calls GetModuleFileNameW to get the current process path, lowercases it, and performs a 13-byte memcmp against "\rundll32.exe"; it returns true only when the module is loaded by rundll32.exe, showing the payload relies on a DLL sideloading host.

> **Evidence**: 0x180008060: GetModuleFileNameW -> bytewise |=0x20 -> memcmp(&DAT_18003a6f0="\rundll32.exe", buf+len-13, 13)
> 
> **Source**: `ev-000021` · `ev-000027`

### 3. DllMain spawns a thread to run the payload

`T1106` · Confidence **High** · Static

The entry point is CRT startup code; on DLL_PROCESS_ATTACH it calls CreateThread(FUN_18001f590) through the std::thread mechanism to start a worker thread, whose body FUN_1800081a0 is the main malicious payload logic.

> **Evidence**: 0x1800206e0 -> FUN_180001012(0x1012) -> CreateThread(start=FUN_18001f590, param=closure); thread body 0x81a0
> 
> **Source**: `ev-000016` · `ev-000018` · `ev-000019` · `ev-000022`

### 4. Reads the resource and decrypts stage 2

`T1140` · Confidence **High** · Static

The th_blob module reads RCDATA 1001 through kernel32's FindResourceW/SizeofResource/LoadResource/LockResource, de-interleaves it in 1024-byte steps (each slot holds 512 bytes of data plus 512 bytes of zero padding) to obtain 271952 bytes, then decrypts it with a custom 32-bit word stream cipher using a built-in key table; this stage is the payload source for subsequent injection/driver loading.

> **Evidence**: 0x18000bb72 resolves FindResourceW/SizeofResource/LoadResource/LockResource; 0x81a0+0x9cf2 copies in 0x400 steps after the call; resource 0x54440 size 544797, entropy 8.0 after de-interleaving
> 
> **Source**: `ev-000020` · `ev-000026` · `ev-000027`

### 5. Installs a kernel driver service

`T1543.003` · Confidence **Medium** · Static

The payload stores the service name 3750665755711127Svc and the driver file name 3750665755711127.sys in .rdata, and in FUN_1800050e2 first dynamically decrypts function/module names, then calls GetModuleHandleA/GetProcAddress along the service and driver loading path, giving it the ability to install a kernel driver BYOVD-style and prepare for later disabling of security products/injection.

> **Evidence**: Strings 3750665755711127.sys / 3750665755711127Svc; GetModuleHandleA+GetProcAddress decrypt imports inside FUN_1800050e2; 0x81a0 calls this function
> 
> **Source**: `ev-000025` · `ev-000026` · `ev-000022`

### 6. Queries process token information

`T1134` · Confidence **High** · Static

FUN_180007f9a and the payload entry dynamically resolve ntdll's NtOpenProcessToken, NtQueryInformationToken and NtClose to open and query its own process token (privileges/integrity level), serving privilege escalation or evasion decisions.

> **Evidence**: 0x180007f9a: GetProcAddress(NtOpenProcessToken/NtQueryInformationToken/NtClose); the check is called twice at the start of 0x81a0
> 
> **Source**: `ev-000024` · `ev-000022`

### 7. Embedded PEB resolver

`T1620` · Confidence **High** · Static

A piece of x64 shellcode is embedded at .rdata 0x3a7db: it takes the PEB from gs:[0x60], walks the Ldr module list, resolves module export functions by a custom rolling hash and calls them indirectly — a payload-loading component that performs reflective API resolution/import-table evasion.

> **Evidence**: 0x3a7db: mov rdx, gs:[0x60]; mov rdx,[rdx+0x18]; lea rdx,[rdx+0x20] ... hash loop (rdi) ... call rax
> 
> **Source**: `ref:29f3545539` · `ev-000027`

### 8. Anti-debugging and VM checks

`T1497.001` · Confidence **High** · Static

It imports IsDebuggerPresent, directly reads the PEB (gs:[0x60]) in code, and executes cpuid to check the hypervisor bit/vendor string, used to identify debuggers and virtualization environments such as VMware and possibly exit silently on that basis.

> **Evidence**: import IsDebuggerPresent; code at rva 32315 accesses gs:[0x60]; rva 55830 executes cpuid probing
> 
> **Source**: `ref:c9b78f9925` · `ev-000027`

### 9. Preset injection target clues

`T1055` · Confidence **Medium** · Static

The string table contains "\rundll32.exe" and "Notepad.exe", adjacent to the above PEB-resolving shellcode and resource decryption logic, pointing to a path that loads or injects the second-stage payload through a host/target process; no runtime evidence of actual injection was obtained this time.

> **Evidence**: .rdata plaintext "\rundll32.exe", "Notepad.exe"; the th_blob/uk_scan modules share the region with the PEB parsing stub; no dynamic injection events
> 
> **Source**: `ev-000026` · `ref:29f3545539`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end of the report).
:::

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Services**

- `3750665755711127Svc` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `stage2_resource` | `RCDATA type 10 / ID 1001 / language 1033, RVA 0x54440, size 544797 bytes` | Yes | Static |
| `stage2_size` | `271952 bytes after de-interleaving (header declares 0x42650), entropy 8.0` | Yes | Static |
| `stage2_crypto` | `custom 32-bit word stream cipher (RC4-style S-box + 64-byte built-in key table); the program also links aes-0.8.4/ctr-0.9.2/cipher-0.4.4` | Yes | Static |
| `driver_file` | `3750665755711127.sys` | No | Static |
| `driver_service` | `3750665755711127Svc` | No | Static |
| `injection_targets` | `rundll32.exe; Notepad.exe` | No | Static |
| `host_guard` | `the current module path, after lowercasing, must end with \rundll32.exe` | Yes | Static |

## Detection and Mitigation Recommendations

- **Persistence check**: inspect the service `3750665755711127Svc` and compare it against the host's service/scheduled-task baseline.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not classify it as ransomware or an infostealer merely because AES/CTR-related crates are present: no file-encryption, browser-credential or wallet-access code was found.
- Do not assert that a kernel driver was successfully installed or process injection completed in this run: direct sandbox dropping produced no sample process/service/network events; the related behavior is only a capability proven by static code paths.
- Do not claim a C2 address or outbound connection was confirmed: there is no plaintext URL/domain in the program, the encrypted stage2 was not decrypted, and dynamic network monitoring showed no sample-related session.
- Do not take this set of msi.dll exports and the PDH.DLL version information as a legitimate Microsoft file: the export stubs only return constants, and both the internal name and file name are inconsistent with the version information.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | No |

**Limitations and pending verification**

1. The sample also carries the DLL flag, so dropping it as an EXE in the sandbox did not actually execute it; no process/file/registry/network dynamic events from the sample itself were obtained; reproduced=false.
2. The 271952-byte ciphertext from de-interleaved RCDATA 1001 was not successfully decrypted; the C2 and second-stage payload content were not recovered, and the c2 field is empty.
3. Driver service installation, token queries and injection are all code paths/capabilities seen in static decompilation; dynamic telemetry was not used to prove a service was actually created or the registry written.
4. No multi-engine naming or YARA hit was obtained; the family is a candidate (a HijackLoader-class sample) and is marked uncertain according to the rules.
5. The dynamic environment is VMware, and the sample contains cpuid/hypervisor and PEB anti-debugging checks, so behavior in a real environment may differ.

## Evidence Index

<details>
<summary>Expand 24 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashing and fingerprinting | sha256/md5/sha1/size confirm the sample identity |
| `ev-000002` | scan.imphash | imphash=952801750f5689f7d4e0a5d348b9d1e0 |
| `ev-000003` | scan.rich | Rich header with 12 toolchain records |
| `ev-000015` | String extraction | ASCII/UTF16 string statistics |
| `ev-000016` | decompile.function | DllMain FUN_180001012 decompilation |
| `ev-000017` | decompile.function | entry point 0x20820 decompilation |
| `ev-000018` | decompile.function | thread-start stub FUN_18001f590 |
| `ev-000019` | decompile.function | CRT startup FUN_1800206e0 |
| `ev-000020` | decompile.function | th_blob resource loading FUN_18000bb72 |
| `ev-000021` | decompile.function | rundll32 host verification FUN_180008060 |
| `ev-000022` | decompile.function | payload body FUN_1800081a0 (partial) |
| `ev-000023` | decompile.function | load chain reached by the MsiEnumRelatedProductsW export FUN_180001806 |
| `ev-000024` | decompile.function | token API resolution FUN_180007f9a |
| `ev-000025` | decompile.function | driver/service function FUN_1800050e2 (partial) |
| `ev-000026` | evidence.record | RCDATA 1001 structure and .rdata service/module strings |
| `ev-000027` | evidence.record | DllMain->thread->payload/host-verification static code chain |
| `ref:7d5526b87c` | pe.exports | 296 msi.dll exports, internal name zjw79_ggmf.dll |
| `ref:80e804bee2` | Import table parsing | KERNEL32/NTDLL/USER32 import surface (VirtualAllocEx/WriteProcessMemory/CreateProcessA etc.) |
| `ref:1588dc6c5e` | PE structure parsing | PE structure, DLL flag, resource/export directories |
| `ref:a8f13b0b8c` | Dynamic analysis platform | dynamic sandbox 460s observation: 0 candidate processes, no sample network events, rolled back |
| `ref:c9b78f9925` | unpack.antidebug | IsDebuggerPresent/PEB/cpuid anti-debugging traits |
| `ref:29f3545539` | disasm.bytes | PEB/hash API resolution shellcode embedded in .rdata |
| `ref:44285cda05` | dyn.run | Speakeasy only completed CRT/thread initialization and did not reach payload network behavior |
| `telemetry:431e340a` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 106; filtered tool/system noise 22 |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
