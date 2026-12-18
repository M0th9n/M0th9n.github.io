---
title: "Malware Sample Analysis: Warzone RAT (AveMaria) Payload (other · cmd · 08ee6f82)"
listTitle: "Warzone RAT (AveMaria) 载荷 · 08ee6f82"
published: 2026-12-17
draft: false
description: "Malicious (confidence: medium): Warzone RAT (AveMaria) Payload · loader/rat · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Warzone RAT (AveMaria) 载荷", "loader", "rat", "Script"]
family: "Warzone RAT (AveMaria) 载荷"
behaviors: ["loader", "rat"]
formats: ["Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Script host dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-17-Warzone-RAT-AveMaria-载荷-08ee6f82"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Warzone RAT (AveMaria) Payload** (uncertain) · Confidence **medium**
> 
> Aliases: AveMaria, Warzone RAT
> 
> This CMD batch is actually a polymorphic CAB; after execution it decodes via PowerShell, XOR-decrypts, expands and launches the LuaJIT host AizvTfl.exe; in the dynamic sandbox that host reflectively loaded in memory an unnamed PE payload whose strings contain online/offline keylogging, clipboard monitoring, file upload/download, and remote-control functions such as "Uploading file to Controller:"; meanwhile the host continuously resolves three DuckDNS domains and connects to port 8160, showing clear loader and remote-control/stealer behavior.

## Overview

| Item | Content |
|:--|:--|
| Family | **Warzone RAT (AveMaria) Payload** · Alias AveMaria, Warzone RAT · _uncertain_ |
| Confidence | **medium** |
| Behavior | loader · rat |
| Difficulty | hard |
| First seen | 2026-12-15 13:47:25 |
| Analysis method | Script host dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/08ee6f82658717760ec849d0c83f0abacaab8130b439a7b948965a4c8ca02664/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Disguised batch embeds CAB</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Decode script and drop files</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drop and launch AizvTfl</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">LuaJIT loads obfuscated script</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Reflectively load memory PE payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `08ee6f82658717760ec849d0c83f0abacaab8130b439a7b948965a4c8ca02664` |
| MD5 | _Not recorded_ |
| Size | 995,325 bytes (972.0 KB) |
| Type | other · `cmd` |
| TLSH | `T1E92523F9B2CE8519FF22E5638A8D7A1911109ACF5177A4DC341C89BCBBE3138F6415E8` |

## Behavior Analysis

In total **9** behaviors, each tied to evidence; **6** are statically derivable and **3** were obtained through dynamic analysis.

### 1. Disguised batch embeds CAB

`T1027` · Confidence **high** · Static

The file has an MSCF header and also executes as a batch script; the batch lines sit after the CAB header, use ^ escapes to obfuscate commands, and use extrac32 to extract the encrypted file named nhoomh from the CAB.

> **Evidence**: File header 4d 53 43 46 (MSCF), batch lines starting at offset 0x2c; CAB header coffFiles=0xd1b, file table entry name nhoomh, size 991699 bytes.
> 
> **Source**: `ref:31b6e5328c` · `ref:e5dd018318`

### 2. Decode script and drop files

`T1059.001` · Confidence **high** · Static

PowerShell hidden execution of an -EncodedCommand payload: it XORs %TEMP%\0qpfvd byte by byte with 0x06 then 0x14 (equivalent to XOR 0x12) and writes the result to %TEMP%\nhoomh, then invokes expand.exe to extract to %USERPROFILE%\AizvTfl, and launches AizvTfl.exe with a hidden window and argument lfTvziA.

> **Evidence**: Decoded plaintext PowerShell contains ReadAllBytes, -bxor 0x06 -bxor 0x14, expand.exe, Start-Process -ArgumentList "lfTvziA" -WindowStyle Hidden; the inner CAB extracts AizvTfl.exe, lfTvziA, lua51.dll, AizvTfl.UP.
> 
> **Source**: `ref:1fd02e14d6` · `ref:75b53474b7`

### 3. Drop and launch AizvTfl

`T1059.003` · Confidence **high** · Dynamic

In the dynamic sandbox, cmd.exe was launched and then spawned an AizvTfl.exe process (PID 2444) with main module path C:\Users\analyst\AizvTfl\AizvTfl.exe, proving that the batch decoding chain executed in a real environment and dropped the LuaJIT host.

> **Evidence**: watch_timeline.json records cmd.exe PID 7740; memory scan report scan_report.json records main_image_path as C:\Users\analyst\AizvTfl\AizvTfl.exe (PID 2444, 32-bit).
> 
> **Source**: `ref:c9b599c71c` · `ref:225136c02e` · `ref:53afb63ac8`

### 4. LuaJIT loads obfuscated script

`T1140` · Confidence **high** · Static

AizvTfl.exe imports luaL_newstate, luaL_loadfile, lua_pcall, and LuaJIT version symbols, and depends on lua51.dll in the same directory; the argument lfTvziA is a 1009176-byte single-line obfuscated Lua script whose first part embeds 758568 base64 characters (decoding to 568926 bytes, entropy about 7.999), followed by VM-style obfuscated code.

> **Evidence**: Import table contains lua51.luaL_loadfile / lua51.luaJIT_version_2_1_1748495995; lfTvziA starts with local skhpf = "...", decoded block entropy 7.999.
> 
> **Source**: `ref:02608974e2`

### 5. Reflectively load in-memory PE payload

`T1620` · Confidence **high** · Dynamic

Inside the AizvTfl.exe process is an unlisted, MEM_MAPPED executable PE (base 14df0000, 5 sections) about 0x7b000 bytes in size; the memory scan flags it as implanted_pe and recovers a 515360-byte implanted PE from the process dump.

> **Evidence**: scan_report.json shows modified.total=2, patched=1, implanted_pe=1; workingset_scan module 14df0000, has_pe=1, is_listed_module=0, protection=20, MEM_MAPPED; dump_report.json exports 14df0000.exe.
> 
> **Source**: `ref:53afb63ac8` · `ref:6f47c6236a`

### 6. Query DuckDNS and connect to C2

`T1071.001` · Confidence **high** · Dynamic

During execution AizvTfl.exe resolved maddycasefastfsat[.]duckdns[.]org, widerthingscomegood[.]duckdns[.]org, and playmansiongreat[.]duckdns[.]org via DNS and continuously made TCP connections to 192.0.2[.]123:8160 (531 connection requests observed); the monitoring side's TLS wrap handshake errored, so no full C2 session completed.

> **Evidence**: Network monitoring logs show AizvTfl.exe (2444) requested TCP 192.0.2[.]123:8160 531 times, plus A-record requests for three *.duckdns[.]org names; the proxy listener raised ssl.SSLError at the wrap_socket stage.
> 
> **Source**: `ref:53afb63ac8`

### 7. Log keystrokes

`T1056.001` · Confidence **medium** · Static

The implanted payload contains online and offline keylogging functions and start/stop prompt strings, indicating it can collect user keystrokes in both offline and online states.

> **Evidence**: Strings from the implanted PE recovered from the memory dump include Online Keylogger Started, Offline Keylogger Started, Online/Offline Keylogger Stopped, Keylogger initialization failure.
> 
> **Source**: `ref:6f47c6236a`

### 8. Monitor clipboard contents

`T1115` · Confidence **medium** · Static

The implanted payload contains clipboard text capture logic and marker strings used to record text the user copies/pastes.

> **Evidence**: Implanted PE strings include [Text copied to clipboard], [Text pasted from clipboard], [End of clipboard], [Down].
> 
> **Source**: `ref:6f47c6236a`

### 9. Upload and download remote files

`T1041` · Confidence **medium** · Static

The implanted payload has the ability to upload and download files through the controller, with corresponding error handling, supporting remote file management and data exfiltration.

> **Evidence**: Implanted PE strings include Uploading file to Controller:, Uploaded file:, Downloading file:, Downloaded file:, Failed to download file:, Unable to create file:.
> 
> **Source**: `ref:6f47c6236a`


## IOC (Defanged)

### Network

> Grading basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: The above addresses come from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `maddycasefastfsat[.]duckdns[.]org` | 8160 | c2 | Static | ⏳ Not observed |
| tcp | `widerthingscomegood[.]duckdns[.]org` | 8160 | c2 | Static | ⏳ Not observed |
| tcp | `playmansiongreat[.]duckdns[.]org` | 8160 | c2 | Static | ⏳ Not observed |

### Host

> Auto-grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Dropped paths**

- `%USERPROFILE%\AizvTfl\AizvTfl.exe` (context)
- `%USERPROFILE%\AizvTfl\lfTvziA` (context)
- `%USERPROFILE%\AizvTfl\lua51.dll` (context)
- `%TEMP%\0qpfvd` (high confidence)
- `%TEMP%\nhoomh` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `maddycasefastfsat[.]duckdns[.]org, widerthingscomegood[.]duckdns[.]org, playmansiongreat[.]duckdns[.]org` | Yes | Static |
| `c2_port` | `8160` | Yes | Static |
| `install_path` | `%USERPROFILE%\AizvTfl` | Yes | Dynamic |
| `loader_script` | `lfTvziA (single-line obfuscated LuaJIT script with embedded high-entropy base64 binary block)` | Yes | Static |
| `payload_loading` | `Reflectively loaded unnamed PE in memory (implanted module 14df0000)` | Yes | Dynamic |
| `encryption_algo` | `TLS (payload contains mbedTLS-style certificate/error strings; handshake not completed)` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `maddycasefastfsat[.]duckdns[.]org`, `widerthingscomegood[.]duckdns[.]org`, `playmansiongreat[.]duckdns[.]org` (port 8160); use DNS/proxy logs to trace historical resolution and connections to the same targets.
- **Host side**: Investigate the creation/writes of `%TEMP%\0qpfvd` and `%TEMP%\nhoomh` and their parent process chains to confirm whether they are sample drop or persistence locations.

> The above are draft remediation recommendations based on this report's evidence; blocking/alerting rules should be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- No file encryption, ransom note, or mass destruction behavior was observed, so it should not be classified as ransomware or wiper.
- Although the payload contains service-control and registry-related API strings, telemetry shows no Run key, service installation, or scheduled-task writes, so persistence cannot be asserted from this.
- The TLS handshake in network monitoring was not completed and no complete C2 request/response was obtained, so C2 protocol details, URIs, or successful communication cannot be marked as dynamically confirmed.
- No direct family naming from multi-engine/YARA was obtained; Warzone RAT/AveMaria is a candidate attribution based on strings and functionality with medium confidence and should not be treated as a definitive name.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Script host dynamic analysis + static decompilation |
| Unpacked | Yes (stage2 `2b8e3c27f4f0177210ff7d8b24447110d1ddda0498c4c8f63b5a8dda3f75dc74`) |

**Limitations and items to verify**

1. The network monitoring side reported ssl.SSLError at the TLS handshake stage, so no complete C2 request/response or successful session was obtained; under the no-successful-session rule, the C2 entries and c2_hosts/c2_port are marked static, pending_dynamic_verify=true, and the protocol and URI need subsequent confirmation in a controlled environment.
2. The Lua script uses VM-style obfuscation and was not fully decompiled; the embedded base64 data block decodes to entropy about 7.999, and plaintext config could not be recovered statically.
3. The implanted PE comes from a process memory dump; its section headers and import table are non-standard/reconstructed, and some static parsing relies on reconstructed import clues, so a small amount of API semantics may be missing.
4. Family attribution is based on payload strings and behavioral characteristics and lacks independent multi-engine/YARA naming corroboration, so it is marked uncertain=true.
5. Telemetry observed no persistence changes such as Run keys, service installation, or scheduled tasks; limited by the monitoring window and redirected network, this cannot absolutely rule out persistence or other C2s.
6. The dynamic run time was limited; actual data exfiltration from keylogging and clipboard capture was not fully reproduced and is supported only by the implanted payload's function strings and code surface.

## Evidence Index

<details>
<summary>Expand 9 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c9b599c71c` | Dynamic analysis platform | After sandbox rollback the sample was dropped via a preset launch spec and observed, producing a cmd.exe candidate process and memory dumps; artifacts were packaged as a zip. |
| `ref:225136c02e` | zip-inspect | Parsed sandbox artifact ctl/watch_timeline.json: cmd.exe PID 7740, 1 candidate process, 6 dump files detected. |
| `ref:53afb63ac8` | zip-inspect | Parsed dynamic telemetry and network monitoring logs: AizvTfl.exe PID 2444 made 531 TCP requests to 192.0.2[.]123:8160 and resolved three DuckDNS domains; TLS handshake errored; memory scan report showed main_image_path and implanted_pe=1. |
| `ref:6f47c6236a` | zip-inspect | Recovered the implanted PE from the memory dump (14df0000.exe, 515360 bytes, sha256 ec09bf5e...), extracted function strings for keylogging, clipboard, file upload/download, TLS, etc. and reconstructed the import table, and compared telemetry state. |
| `ref:02608974e2` | static-script | Parsed AizvTfl.exe/lua51.dll import tables (luaL_loadfile, luaJIT_version_2_1, etc.), inspected lfTvziA Lua script structure and embedded base64 (decoded 568926 bytes, entropy 7.999). |
| `ref:1fd02e14d6` | static-script | Extracted and decoded the PowerShell -EncodedCommand in the batch, yielding the plaintext script that XORs 0x12, expands with expand, creates the AizvTfl directory, and launches AizvTfl.exe hidden. |
| `ref:75b53474b7` | static-extract | Extracted four files from the inner CAB — AizvTfl.exe, lfTvziA, lua51.dll, AizvTfl.UP — and computed hashes. |
| `ref:e5dd018318` | static-script | Parsed the outer MSCF polymorphic CAB and extracted the 991699-byte encrypted content named nhoomh from the file table entry. |
| `telemetry:08ee6f82` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 400; filtered tool/system noise 24 |

</details>

---

_This report's sample is not public; IOCs are defanged and intended for security research only._
