---
title: "Malware Sample Analysis: ZenithHorizonIndustries Astronomy/D3DX Component (PE · exe · c71472c0)"
listTitle: "ZenithHorizonIndustries Astronomy/D3DX Component · c71472c0"
published: 2026-12-07
draft: false
description: "Benign (medium confidence): ZenithHorizonIndustries Astronomy/D3DX Component · benign · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ZenithHorizonIndustries Astronomy/D3DX Component", "PE"]
family: "ZenithHorizonIndustries Astronomy/D3DX Component"
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-ZenithHorizonIndustries-Astronomy-D3DX-Component-c71472c0"
---

> [!NOTE]
> **Verdict: benign** · Family **ZenithHorizonIndustries Astronomy/D3DX Component** (uncertain) · Confidence **medium**
> 
> The sample is a DLL built with Go 1.21.9 in c-shared mode; it exports D3DX9-compatible functions and, inside the main package, implements star catalog (GAIA DR3/HIPPARCOS/TYCHO2) parsing, parallax/proper-motion/magnitude filtering, JSON reports, PEM snapshots, and HMAC-SHA256 integrity verification. Static analysis, emulation, and sandbox observation found no malicious capabilities such as network communication, process creation, code injection, persistence, or credential/keyboard/clipboard collection; standalone deployment failed to establish a process because of the DLL form factor. The overall judgment is a benign software component (likely a D3DX compatibility layer for a planetarium/game engine); code obfuscation and a self-signed certificate are release-protection measures, not malicious evidence.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ZenithHorizonIndustries Astronomy/D3DX Component** · _uncertain_ |
| Confidence | **medium** |
| Behavior class | benign |
| Difficulty | medium |
| First seen | 2026-12-06 01:55:09 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Exports D3DX9-compatible interfaces</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Resolves system APIs at startup</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">DLL form spawns no process</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Parses the embedded star catalog</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Verifies signed snapshot archive</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a` |
| MD5 | _Not recorded_ |
| Size | 5,717,816 bytes (5.5 MB) |
| Type | PE · `exe` |
| IMPHASH | `1c1ad2adeb06878a984583db245d2aa2` |
| TLSH | `T1824639037B8181A8E5D6EA39C9AB6669BB717C4C473233D35EA1B9344D323D17AB4F10` |
| Compile time | Invalid (0) |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 6.17 (`.text`) |
| PDB path | _Not recorded_ |

## Behavior Analysis

**6** behaviors in total, each with attached evidence; **4** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Exports D3DX9-compatible interfaces

`T1574.002` · confidence **high** · static

The PE export directory's DLL name is File.dll and it exports 13 symbols: 12 D3DX9 math/mesh/texture functions (D3DXCreateBox, D3DXCreateMeshFVF, D3DXMatrixMultiply, D3DXSaveSurfaceToFileW, etc.) plus _cgo_dummy_export; decompilation shows these functions contain real matrix, bounding-box, and mesh computation implementations rather than forwarder stubs.

> **Evidence**: export table dll_name=File.dll, D3DXCreateBox rva=0x31FD80 etc.; main.D3DXCreateBox pseudocode implements mesh/matrix operations, source path ZenithHorizonIndustries/main.go:145535
> 
> **Source**: `ref:bcc95362d7` · `ref:bd3da323e1` · `ref:0d1cf6a161`

### 2. Resolves system APIs at startup

`T1106` · confidence **high** · dynamic

During DLL initialization the Go runtime loads kernel32.dll on demand and resolves AddVectoredContinueHandler, while also trying to load bcryptprimitives.dll; the import table itself keeps only a few CRT/runtime functions from kernel32/msvcrt, and the remaining system calls rely on runtime dynamic resolution.

> **Evidence**: dynamic observation: 560 polls saw no new sample process/network; emulation initialization logged LoadLibraryExW('kernel32.dll'), GetProcAddress('AddVectoredContinueHandler'), LoadLibraryExW('bcryptprimitives.dll')
> 
> **Source**: `ref:9806cfb094` · `ref:66473374fc` · `ref:411ec449f3`

### 3. DLL form spawns no process

`T1129` · confidence **high** · dynamic

When deployed standalone as a shared library, no new process created by the sample appeared in the host environment: the candidate process count across 560 timeline polls was 0, memory scan/full scan produced 0 hits, none of the 95 process events in telemetry carried the sample path or hash, and network monitoring saw no sample connections.

> **Evidence**: watch_timeline: polls=560, candidate_count=0, dumped_pids=[], hollows count=0; telemetry monitoring component process events sample-related=0; network monitoring sample connections=0
> 
> **Source**: `ref:66473374fc` · `ref:d3f17655fd`

### 4. Parses the embedded star catalog

`T1005` · confidence **high** · static

Embeds star entries in the form ADD|<star name>|<catalog>|<spectral class>|... (QUASAR-3C273-REF, GJ-65A-LUYTEN, GJ-820A-61CYGNI-A/B, GJ-699-BARNARD, WD-0046+051-VANMAANEN, etc.) and organizes query, filtering, and aggregate results with JSON fields (survey, parallax_mas, v_mag, pm_ra_mas_yr, pm_dec_mas_yr, epoch_year, star_count).

> **Evidence**: consecutive catalog entries starting at rodata 0x36c17a; json tags near 0x3430a1/0x3433f9; format string at 0x36c17a: survey=%-10s count=%02d sum_pm=%8.1fmas/yr mean_vmag=%5.2f high_vel=%d
> 
> **Source**: `ref:fd51b1d9ea` · `ref:9b8a7d5fca`

### 5. Verifies the signed snapshot archive

`T1027` · confidence **medium** · static

Wraps the snapshot archive in PEM (base64) and verifies archive integrity with HMAC-SHA256; the failure path outputs snapshot archive verification failed, while the success path records pem_bytes and hmac_prefix with verified=true. This mechanism is data integrity/tamper protection, not a network protocol or encrypted C2.

> **Evidence**: rodata 0x36bf62: 'tick=%02d pem_bytes=%d hmac_prefix=%02x%02x%02x%02x verified=true'; 0x36a1xx: 'snapshot archive verification failed: %v'; crypto constants hit the SHA-256 K table and standard/URL-safe base64 alphabets
> 
> **Source**: `ref:fd51b1d9ea` · `ref:9ca2cfd21e`

### 6. Carries a self-signed code certificate

`T1553.002` · confidence **high** · static

The PE security directory embeds a signer certificate whose subject and issuer are both C=US, O=Zenith Horizon Industries, CN=Zenith Horizon Industries, making it self-signed; it also carries a DigiCert RFC3161 timestamp chain, and the certificate is valid from 2026-11-21 to 2027-11-28. Self-signing means the publisher identity is not vouched for by a public CA.

> **Evidence**: WIN_CERTIFICATE file offset 0x571f70, length 8136, type 2; certificate subject=issuer=Zenith Horizon Industries; timestamp chain includes DigiCert Trusted Root G4
> 
> **Source**: `ref:9a94430131` · `ref:0d1cf6a161`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOC recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

- **No host IOC recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `embedded_catalog_format` | `ADD\|<designation>\|<survey>\|<spectral_class>\|<ra_deg>\|<dec_deg>\|<pm_ra_mas_yr>\|<pm_dec_mas_yr>\|<parallax_mas>\|<v_mag>` | No | Static |
| `catalog_json_schema` | `survey/parallax_mas/v_mag/pm_ra_mas_yr/pm_dec_mas_yr/epoch_year/star_count/scenario/search_radius_arcsec` | No | Static |
| `snapshot_integrity` | `PEM(base64) + HMAC-SHA256 snapshot archive verification` | No | Static |
| `code_signing_subject` | `C=US, O=Zenith Horizon Industries, CN=Zenith Horizon Industries (self-signed signer certificate)` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOC directly usable for blocking; hunting is recommended using the static fingerprints and behavior characteristics in "Sample Identification", with re-verification in an isolated environment.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please take care when citing this report.

- Do not judge it as a DLL sideloading/hijacking trojan just because it exports D3DX9 functions: the exported functions contain real matrix and mesh implementations, and no behavior of being loaded by a malicious host or replacing the system d3dx9 was observed.
- Do not judge it malicious because of Go symbol randomization (main.KL8ZR etc.) and a self-signed certificate: both are equally common in intellectual-property protection and self-signed distribution of independent/commercial software.
- Do not misreport the star catalog DSL, JSON fields, and PEM/HMAC text as C2 configuration or stealer modules: these fields are astronomical measurement data and archive integrity verification.
- Do not claim the sample performed network communication, persistence, or child process creation: standalone deployment produced no process, and network monitoring and telemetry contain no sample-related events.
- Do not treat static anti-debugging signals (rdtsc, int 2Dh, cpuid) directly as malicious anti-analysis: they overlap heavily with Go runtime/CPU feature probing, and no debugger detection behavior was observed this time.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is a DLL, and deploying it directly as an executable cannot start it; 560 polls produced no new process, so no real runtime file, registry, or network behavior was obtained.
2. Dynamic observation covers only the DLL initialization stage (dynamic resolution of kernel32/bcryptprimitives and writes to standard output), not the D3DX exported functions or the astronomical catalog processing paths.
3. Go symbols are randomized, and some functions decompile to empty output or are truncated; conclusions about the D3DX implementation and astronomical simulation come mainly from structural-level confirmation via the export table, string/JSON fields, and partial decompilation.
4. The signer certificate is self-signed and does not chain to a public CA; only the existence of signature data can be confirmed, and the publisher's real identity cannot be confirmed from it.
5. No URL, IP, domain, or C2 strings were found; if the program constructs remote addresses at runtime, neither static analysis nor the limited emulation triggered them.
6. Static anti-debugging signals (rdtsc, int 2Dh, cpuid) overlap with Go runtime/CPU probing, and no actual debugger detection or anti-VM behavior was observed.

## Evidence Index

<details>
<summary>Show 11 tool evidence records</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | static hash | sha256=c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a, md5=759ecbca301fcca3b395ea9899a478c8, size 5717816 |
| `ev-000002` | import table hash | imphash=1c1ad2adeb06878a984583db245d2aa2; only kernel32.dll/msvcrt.dll, 80 symbols in total |
| `ev-000027` | decompile | main.init initializes the Go runtime/task pointers; no network or process operations seen |
| `ev-000028` | decompile | main.D3DXCreateBox implements D3DX9 mesh/matrix operations, source path ZenithHorizonIndustries/main.go:145535 |
| `ev-000029` | script derivation | Go buildinfo (module ZenithHorizonIndustries, go1.21.9, c-shared) and self-signed certificate/timestamp chain |
| `ev-000030` | script derivation | star catalog DSL, JSON fields, PEM/HMAC integrity verification; no C2, injection, WinHTTP, os/exec, service/scheduled task found |
| `ev-000031` | script derivation | sandbox telemetry: sample-related processes 0, network connections 0, registry events 0; watch 560 polls, candidates 0 |
| `ref:bcc95362d7` | export table | File.dll exports 12 D3DX9 functions and _cgo_dummy_export |
| `ref:9806cfb094` | emulation observation | initialization stage LoadLibraryExW/GetProcAddress/WriteFile, no file, network, or registry events |
| `ref:66473374fc` | dynamic sandbox observation | watch timeline 560 polls, candidate processes 0, memory scans 0, rolled back |
| `telemetry:c71472c0` | dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 95; filtered tool/system noise 23 |

</details>

---

_This sample is not shared; IOCs are defanged. For security research only._
