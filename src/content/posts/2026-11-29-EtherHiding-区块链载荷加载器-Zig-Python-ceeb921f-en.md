---
title: "Malware Sample Analysis: EtherHiding blockchain payload loader (Zig/Python) (PE · exe · ceeb921f)"
published: 2026-11-29
draft: false
description: "Malicious (medium confidence): EtherHiding blockchain payload loader (Zig/Python) · loader/downloader · difficulty hard · dynamic sandbox + static decompilation"
tags: ["EtherHiding","loader","downloader","PE"]
family: "EtherHiding"
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-29-EtherHiding-区块链载荷加载器-Zig-Python-ceeb921f"
---

> [!WARNING]
> **Verdict: malicious** · Family **EtherHiding blockchain payload loader (Zig/Python)** (uncertain) · Confidence **medium**
> 
> Aliases: Polygon-RPC dead-drop loader, sltnnt[.]ru Python stager, Zig EtherHiding loader
> 
> Decompilation directly recovered a complete loading chain: rolling-XOR hidden strings, reading CPU/memory/disk characteristics for virtual-machine checks, retrieving an encrypted config via eth_call on a Polygon public-chain contract, downloading an AES-encrypted payload from sltnnt[.]ru, dropping a Python 3.12.7 runtime into %LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex, installing pip and dependencies, and executing through a hidden-window CreateProcessW. The chain deploys follow-up Python payloads on the victim machine and is a malicious loader; however, the final payload was not obtained in this environment.

## Overview

| Item | Content |
|:--|:--|
| Family | **EtherHiding blockchain payload loader (Zig/Python)** · aliases Polygon-RPC dead-drop loader, sltnnt[.]ru Python stager, Zig EtherHiding loader · _uncertain_ |
| Confidence | **medium** |
| Behaviour class | loader · downloader |
| Difficulty | hard |
| First seen | 2026-11-28 21:21:10 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt built-in string table</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Probe VM characteristics</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Fetch config via Polygon</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Rotate public RPC endpoints</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Silent abort in sandbox</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">dynamic</text>
</svg>

## Sample identity

| Item | Value |
|:--|:--|
| SHA-256 | `ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8` |
| MD5 | _not recorded_ |
| Size | 1,139,712 bytes (1.1 MB) |
| Type | PE · `exe` |

## Behaviour analysis

**11** behaviours in total, each tied to evidence; **9** are statically recoverable and **2** were obtained dynamically.

### 1. Decrypt built-in string table

`T1027` · Confidence **high** · static

Restores all sensitive strings on the stack as a "data block + immediately following 16-byte rolling XOR key" (registry paths, contract address, domains, download URLs); no cleartext appears in the static file.

> **Evidence**: loops at 0x4012A9 / 0x40154E etc.: mov r8b,[r8+rdx]; xor r8b,[rax+rcx]; data/key tables at 0x49EBA8, 0x477A78 etc. (file offset from 0x9D3A8)
> 
> **Source**: `ev-000026` · `ev-000021` · `ev-000027`

### 2. Probe VM characteristics

`T1497.001` · Confidence **high** · static

Reads ProcessorNameString from HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 and compares it with the built-in string "Intel Core Processor (Broadwell)"; it also uses thresholds such as uptime, physical memory and system-drive free space to judge the analysis environment, and on a hit executes ud2 to crash and exit immediately.

> **Evidence**: 0x401191 RegOpenKeyExA + 0x40233C RegQueryValueExA; 0x4011DA GetTickCount64; 0x401211 GlobalMemoryStatusEx + GetSystemInfo; 0x4023E1 ud2
> 
> **Source**: `ev-000021` · `ev-000026` · `ev-000027`

### 3. Fetch config via Polygon

`T1102` · Confidence **high** · static

Sends a JSON-RPC eth_call to an on-chain Polygon contract over HTTPS (to=0x9c0a5073…, data=0xce6d41de), treating the public chain as a config/instruction dead drop, and decrypts the hex ciphertext retrieved from the returned "result":"0x…".

> **Evidence**: 0x4018FD-0x401F50 builds the eth_call template and parses "result":"0x; calls 0x40B452 (HTTPS client, 0xB602 CertOpenSystemStoreW)
> 
> **Source**: `ev-000021` · `ev-000023` · `ev-000026`

### 4. Rotate public RPC endpoints

`T1008` · Confidence **high** · static

Embeds 8 Polygon public RPC endpoints and tries them one by one in order, switching to the next on failure, which makes single-point blocking harder.

> **Evidence**: loop from 0x4018FD with cmp rax,8; endpoint table 0x514230 (8×{ptr,len})
> 
> **Source**: `ev-000021` · `ev-000026`

### 5. Drop the Python runtime

`T1105` · Confidence **high** · static

Downloads the CPython 3.12.7 embed package from python[.]org and saves it as python.zip (writes .downloading first, then renames with MoveFileW); after extraction it modifies python312._pth to remove the site comment and enable site-packages.

> **Evidence**: 0x4024B8-0x402Axx decrypts URLs; 0x40486F MoveFileW; strings 'python312._pth', '#import site'/'import site', '.downloading'
> 
> **Source**: `ev-000024` · `ev-000026` · `ev-000027`

### 6. Install pip and dependencies

`T1059.006` · Confidence **high** · static

Downloads get-pip.py to bootstrap pip, then fetches requirements.txt from hxxps://sltnnt[.]ru/cdn/5ef451455923 and invokes Scripts\pip.exe to install dependencies, preparing the environment for the follow-up Python payload.

> **Evidence**: strings 'get-pip.py', 'Scripts\pip.exe', 'requirements.txt', '/cdn/5ef451455923'; install logic at 0x402494-0x406162
> 
> **Source**: `ev-000024` · `ev-000026`

### 7. Fetch encrypted payload from the CDN

`T1105` · Confidence **high** · static

Downloads the encrypted payload from two paths on sltnnt[.]ru, /cdn/e/42a522313d92 and /cdn/e/36f2c0035ef9; requests carry a Chrome UA and an x-cdn-origin-verify: trusted-upstream header, and the response is base64-decoded and AES-256-decrypted before being written to disk.

> **Evidence**: 0x407A78 download→read file→base64 decode→AES key expansion (S-box 0x508180)→decrypt; key constant 0x4D01AC (44-character base64)
> 
> **Source**: `ev-000022` · `ev-000024` · `ev-000026` · `ev-000011` · `ev-000012`

### 8. Drop into a disguised directory

`T1036` · Confidence **high** · static

All runtimes and payloads are written to %LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex, using a directory name that looks like a system component to reduce the chance of manual discovery.

> **Evidence**: decrypted strings 'LOCALAPPDATA' + 'Microsoft\Windows\NtProfileIndex' (0x477C88/0x477CA4)
> 
> **Source**: `ev-000024` · `ev-000026`

### 9. Launch child process with a hidden window

`T1059` · Confidence **high** · static

Uses CreateProcessW to start the interpreter/payload with creation flags 0x08000208 (CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP|DETACHED_PROCESS), hides the window in STARTUPINFO, and joins the command line from multiple argument segments with spaces.

> **Evidence**: 0x405E2D call CreateProcessW; 0x405DF2 mov dword [rsp+0x300],0x68; 0x405E15 mov dword [rsp+0x28],0x8000208
> 
> **Source**: `ev-000027` · `ev-000024`

### 10. Silent abort in the sandbox

`T1497.001` · Confidence **medium** · dynamic

After starting in the isolated VM, the sample existed only as a single process of its own: no child processes were produced, no sltnnt[.]ru/Polygon domains were resolved, no connections were established, and no injection or replacement was seen in memory; this matches the path of the built-in anti-VM check followed by a crash exit.

> **Evidence**: dynamic timeline: PID 6772 single process; network monitoring shows no sample-related DNS/HTTP; memory scan of 13 modules found 0 suspicious; ETW has only 1 process-creation event
> 
> **Source**: `ref:4880d24b8a` · `ref:80cba8aa79` · `ev-000021`

### 11. No persistence changes observed

`T1547` · Confidence **medium** · dynamic

Within the dynamic run window, the logon autorun Run keys and service list matched the baseline exactly, and no new scheduled tasks or services were found, indicating that no persistence was established at this stage (persistence may be performed by the second stage that was not retrieved).

> **Evidence**: dynamic telemetry: HKCU/HKLM Run keys before and after collection contain only system baseline entries; no new entries in the service table
> 
> **Source**: `ref:4880d24b8a`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://sltnnt[.]ru` | 443 | download | static | ⏳ not observed |
| http | `hxxps://polygon-rpc[.]com` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://rpc-mainnet.matic.quiknode[.]pro` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://polygon-public.nodies[.]app` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://1rpc[.]io/matic` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://polygon-bor-rpc.publicnode[.]com` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://api.zan[.]top/polygon-mainnet` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://polygon.rpc.subquery[.]network/public` | 443 | c2 | static | ⏳ not observed |
| http | `hxxps://endpoints.omniatech[.]io/v1/matic/mainnet/public` | 443 | c2 | static | ⏳ not observed |
| other | `Polygon eth_call -> 0x9c0a507300fd902787bb193d80fca5ce6e1bff9a (selector 0xce6d41de)` | - | c2 | static | ⏳ not observed |

### Host

**Drop paths**

- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python.zip`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python.exe`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python312._pth`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\get-pip.py`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\Scripts\pip.exe`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\requirements.txt`

**Registry**

- `HARDWARE\DESCRIPTION\System\CentralProcessor\0 (only reads ProcessorNameString)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `sltnnt[.]ru` | yes | static |
| `rpc_endpoints` | `8 Polygon public JSON-RPC endpoints (hxxps://polygon-rpc[.]com, hxxps://1rpc[.]io/matic, etc.)` | yes | static |
| `contract_address` | `0x9c0a507300fd902787bb193d80fca5ce6e1bff9a` | yes | static |
| `contract_selector` | `0xce6d41de` | yes | static |
| `campaign_id` | `86a6fb53-1f5f-4f16-90a1-a45de0c96c3d` | yes | static |
| `install_path` | `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex` | yes | static |
| `payload_urls` | `hxxps://sltnnt[.]ru/cdn/e/42a522313d92 ; hxxps://sltnnt[.]ru/cdn/e/36f2c0035ef9` | yes | static |
| `requirements_url` | `hxxps://sltnnt[.]ru/cdn/5ef451455923` | yes | static |
| `python_runtime_url` | `hxxps://www.python[.]org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip` | yes | static |
| `pip_bootstrap_url` | `hxxps://bootstrap[.]pypa[.]io/get-pip.py` | yes | static |
| `encryption_algo` | `AES-256 (hard-coded base64 key) + TLS 1.3` | yes | static |
| `http_headers` | `User-Agent: Chrome/120 x64; x-cdn-origin-verify: trusted-upstream` | no | static |
| `env_var` | `PYTHONDONTWRITEBYTECODE` | no | static |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please keep this in mind when citing this report.

- Do not judge the sample as ransomware or a stealer based only on cryptographic constants such as AES/SHA/ChaCha; the static logic of this sample is a loader, and the final payload was not retrieved.
- Do not treat the Polygon public RPC endpoints as attacker-owned C2 servers; they are merely public-chain JSON-RPC services used to carry eth_call dead-drop queries.
- Do not claim that the sample completed Python installation, dependency installation or second-stage execution in the analysis environment; no outbound traffic or child processes were observed during the dynamic window.
- Do not conclude that registry Run key, service or scheduled-task persistence exists; the dynamic telemetry diff found no new entries.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. The encrypted config returned by eth_call and the second-stage files on sltnnt[.]ru could not be obtained, so the function of the final payload (stealing/remote control/ransomware, etc.) cannot be confirmed.
2. The anti-VM checks (CPU model, uptime, physical memory, system drive capacity) hit in the analysis environment, and no download, child process or persistence was observed during the dynamic window; the dynamic conclusion covers only the fact that it stays silent after startup.
3. Network monitoring recorded only system background traffic, with no sample-related DNS/HTTP requests, so C2 availability or the request/response format cannot be verified.
4. The exact AES mode and IV were not fully recovered; the hard-coded key is only confirmed to be embedded in base64 form.
5. No vendor engine/YARA/public sandbox naming is available for family attribution; the family is a candidate name based on the behaviour chain.

## Evidence index

<details>
<summary>Expand 25 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1 |
| `ev-000002` | scan.imphash | imphash 73f461c771aef77ec43d53a0c54f0c8d |
| `ev-000010` | String extraction | plaintext/UTF16 string extraction, no flags hit |
| `ev-000011` | Cryptographic constant identification | AES S-box @0x106980 |
| `ev-000012` | Cryptographic constant identification | AES inverse S-box @0xD0A40 |
| `ev-000013` | Cryptographic constant identification | SHA-256 initial constants |
| `ev-000014` | Cryptographic constant identification | SHA-1 initial constants |
| `ev-000015` | Cryptographic constant identification | MD5 constants |
| `ev-000016` | Cryptographic constant identification | CRC32 polynomial |
| `ev-000017` | Cryptographic constant identification | CRC32 lookup-table constants |
| `ev-000018` | Cryptographic constant identification | standard base64 alphabet |
| `ev-000019` | Cryptographic constant identification | URL-safe base64 alphabet |
| `ev-000020` | decompile.function | entry 0x401000 decompilation |
| `ev-000021` | decompile.function | main function 0x401011 decompilation: VM checks, eth_call assembly, string decryption |
| `ev-000022` | decompile.function | 0x407A78 download + AES decrypt function |
| `ev-000023` | decompile.function | 0x40B452 HTTPS client |
| `ev-000024` | decompile.function | 0x402494 installer: Python runtime/pip/requirements/CDN paths |
| `ev-000025` | decompile.function | 0x4079ED string compare/search routine |
| `ev-000026` | evidence.record | offline rolling-XOR decryption of all built-in strings (self-reported evidence) |
| `ev-000027` | evidence.record | PE parsing + IAT call-site location (self-reported evidence) |
| `ref:4880d24b8a` | Dynamic analysis platform | real dynamic timeline: PID 6772 single process, 3 memory dumps, no child processes |
| `ref:80cba8aa79` | dyn.run | CPU emulation produced no API/file/network behaviour |
| `ref:6370c18a43` | unpack.antidebug | static anti-debug features: 0 |
| `telemetry:ceeb921f` | Dynamic telemetry | dynamic telemetry recorded: monitoring-component process/file events 108; ETW short-lived process events 1; tool/system noise filtered 26 |
| `etw:ceeb921f:6772` | Process event monitoring | short-lived process event: ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8.exe (pid 6772; MD5=E878F09C1C2422B22BEBEC77EFB30D06,SHA256=CEEB921FDD7A1EF858274B6E96ABADBEB87F150247E9816203F329C42648A7B8,IMPHASH=73F461C771AEF77EC43D53A0C54F0C8D) |

</details>

---

_The sample in this report is not public; IOCs are defanged; for security research only._
