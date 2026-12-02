---
title: "Malware Sample Analysis: ValleyRAT (PE · exe · 9e3ed84b)"
published: 2026-11-20
draft: true
description: "Malicious (medium confidence): ValleyRAT · dropper/loader/rat · difficulty hard · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["ValleyRAT", "dropper", "loader", "rat", "PE"]
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-20-ValleyRAT-9e3ed84b"
---

> [!WARNING]
> **Verdict: malicious** · family **ValleyRAT** (uncertain) · confidence **medium**
> 
> Aliases: Winos 4.0, Silver Fox RAT, Yinhu (Silver Fox)
> 
> The sample is a complete multi-stage dropper/sideload/RAT-loading chain: the outer layer is a Nuitka onefile wrapper containing a zlib-compressed, chunk-split base64-encoded ZIP; extraction yields a version-spoofed Program.exe, a Tencent-signed CrossLiveUpdate.exe, an unsigned fake dbghelp.dll, and Update.log. The fake dbghelp.dll rides CrossLiveUpdate.exe's import to achieve DLL sideloading, installs a LocalSystem auto-start service, copies files to Program Files (x86), decrypts the shellcode inside Update.log with a built-in AES-256-CBC key, and executes it; that shellcode connects to afsdsa[.]com:1380, sends the handshake '23', and receives/decrypts the next stage. Every layer was verified by direct decoding, decryption, and disassembly.

## At a glance

| Item | Value |
|:--|:--|
| Family | **ValleyRAT** · aliases Winos 4.0, Silver Fox RAT, Yinhu (Silver Fox) · _uncertain_ |
| Confidence | **medium** |
| Behavior class | dropper · loader · rat |
| Difficulty | hard |
| First seen | 2026-11-20 01:10:12 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/9e3ed84b69ab04fa39b8218997cc14c3d429c895f66fe4550487ec0ba289ce99/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Nuitka onefile wrapper</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Built-in payload drops to Documents</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Sideloads fake dbghelp</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Spoofs a legitimate software version</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Installs an autostart service</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">static</text>
</svg>

## Sample identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `9e3ed84b69ab04fa39b8218997cc14c3d429c895f66fe4550487ec0ba289ce99` |
| MD5 | _not recorded_ |
| Size | 4,872,704 bytes (4.6 MB) |
| Type | PE · `exe` |

## Behavior analysis

**10** behaviors in total, each with evidence attached, all of them statically obtainable.

### 1. Nuitka onefile wrapper

`T1027.009` · confidence **high** · static

The outer PE is a Nuitka onefile launcher; the 4.7MB RCDATA payload in .rsrc has entropy 7.999 (zstd-compressed, KAY signature) and, once run, drops Program.exe along with a Python runtime such as python39.dll and _socket.pyd.

> **Evidence**: outer .rsrc entropy 7.999 (ev-000009); strings NUITKA_ONEFILE_PARENT / onefile_{PID} (0x24bb6, 0x24c30); KAY+28B52FFD @file offset 0x2ed6c, decompressing to a 13,446,204-byte onefile payload
> 
> **Source**: `ev-000009` · `ref:2ce24a6df9` · `ref:5b72a26e87`

### 2. Built-in payload drops to Documents

`T1027.009` · confidence **high** · static

Program.py concatenates its 352 base64 constants (CHUNKS) and zlib-decompresses them into a 316,813-byte ZIP, extracts it to %USERPROFILE%\Documents\CodeFlow IDE, then subprocess.Popen launches CrossLiveUpdate.exe with that directory as cwd.

> **Evidence**: Program.exe constant names full_b64/raw_bin/zip_raw/base_dir/extract_dir/SUB_TARGET/Popen (from 0x357b85); strings 'uCodeFlow IDE'@0x3bf359, 'upython.exe'@0x357ad7; script reproduction: 352 base64 chunks→zlib(78da)→ZIP containing CrossLiveUpdate.exe/dbghelp.dll/msvcp140.dll/Update.log
> 
> **Source**: `ref:2ce24a6df9` · `ref:5b72a26e87`

### 3. Sideloads fake dbghelp

`T1574.002` · confidence **high** · static

The embedded Tencent-signed CrossLiveUpdate.exe imports only dbghelp.dll!MiniDumpWriteDump; the unsigned fake dbghelp.dll in the same directory also exports RunPayload/CleanPayload besides that export, so loading it immediately runs malicious logic.

> **Evidence**: dbghelp.dll exports [CleanPayload 0x37c0, DebugCreate 0x1270, MiniDumpWriteDump 0x1280, RunPayload 0x37e0]; CrossLiveUpdate.exe import table has only dbghelp!MiniDumpWriteDump; dbghelp certificate directory size 0 (unsigned)
> 
> **Source**: `ref:5b72a26e87` · `ref:8153943eda` · `ref:d3da506d5d`

### 4. Spoofs a legitimate software version

`T1036.005` · confidence **high** · static

Program.exe's version info is faked as 'TechSolutions Inc. / CodeFlow IDE / Professional productivity tool 1.13.162[.]0'; the CrossLiveUpdate.exe inside the drop package is a legitimately signed binary of the Tencent iGame platform self-update program, used to lower AV and user suspicion.

> **Evidence**: Program.exe VS_VERSIONINFO; CrossLiveUpdate.exe version info 'Tencent Games iGame platform self-update program' with DigiCert/Tencent Technology (Shenzhen) signature chain; PDB path e:\Publish\Cross_proj\trunk\...\CrossLiveUpdate.pdb
> 
> **Source**: `ref:5b72a26e87` · `ref:10da3c1ddd`

### 5. Installs an autostart service

`T1543.003` · confidence **high** · static

The fake dbghelp.dll uses OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA to create and start a service named 'CrossLiveUpdate Service (Auto Run)' running as LocalSystem (S-1-5-18), achieving boot-time autostart.

> **Evidence**: XOR(0x93)@RVA 0x1bc24 = 'CrossLiveUpdate Service (Auto Run)'; XOR(0x93)@0x1bbd4 = 'S-1-5-18'/'LocalSystem'; IAT ADVAPI32!OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA (0x326a/0x33b4/0x30f0)
> 
> **Source**: `ref:5b72a26e87` · `ref:d3da506d5d`

### 6. Drops files to the program directory

`T1036.005` · confidence **high** · static

Copies dbghelp.dll, msvcp140.dll, vcruntime140.dll, CrossLiveUpdate.exe, and Update.log to C:\Program Files (x86)\, handling file attributes via CopyFileA/SetFileAttributesA and preparing the directory for sideloading and service persistence.

> **Evidence**: XOR(0x7d)@RVA 0x1bc92 = 'C:\Program Files (x86)\dbghelp.dll'; XOR(0x7d)@0x1bc70 region contains dbghelp.dll/msvcp140.dll/Update.log; IAT KERNEL32!CopyFileA/SetFileAttributesA
> 
> **Source**: `ref:ed5d125d55` · `ref:d3da506d5d`

### 7. AES-decrypts and executes the payload

`T1027` · confidence **high** · static

Reads Update.log (2,384 bytes) from disk, decrypts it with a hardcoded AES-256-CBC key/IV into x86 shellcode, then marks it executable with VirtualProtect and runs it via CreateThread.

> **Evidence**: key=547256b719c07efa4d60dd9b890029aaad26f25fdbbfc1c088d19a551341bc17, iv=6d29efe0e68250ac5a348af37a0e79bf assembled from 12 mov immediates starting at 0x36af; 0x2330 BCryptOpenAlgorithmProvider/BCryptDecrypt + PKCS7 unpadding; 0x28d5 call kernel32!CreateThread(0,0,shellcode,0,0,0)
> 
> **Source**: `ref:6f44a29e55` · `ref:4e58c3552f` · `ref:5b72a26e87`

### 8. Connects to C2 for tasking

`T1095` · confidence **high** · static

The decrypted shellcode dynamically resolves ws2_32 APIs, connects to afsdsa[.]com:1380, sends the 3-byte handshake '23', then receives C2-delivered data, decrypts it with a built-in algorithm, and calls it in memory, acting as a remote loader.

> **Evidence**: shellcode header 0x800 structure: host_len=11, port=0x564(1380), flag=1, two 'afsdsa[.]com' entries; handshake mov word [ebp-4],0x3233 @sc+0x340; reversed config |p1:afsdsa[.]com|o1:1380|t1:1|p2:afsdsa[.]com|o2:1380|t2:1|...; after the recv loop, call into the decrypted buffer
> 
> **Source**: `ref:5b72a26e87` · `ref:ff1db061e4`

### 9. AV evasion and anti-debugging

`T1622, T1518.001` · confidence **medium** · static

The module calls IsDebuggerPresent/CheckRemoteDebuggerPresent to detect debuggers and walks the process list looking for 360tray.exe, 360safe.exe, and ZhuDongFangYu.exe (360 Safe Guard proactive defense) to evade security software.

> **Evidence**: IAT KERNEL32!IsDebuggerPresent; XOR(0x5b)@RVA 0x1bc54 + adjacent string = 'CheckRemoteDebuggerPresent'; XOR(0xbf) decodes 360tray.exe/360safe.exe, XOR(0xbf) decodes ZhuDongFangYu.exe; IAT CreateToolhelp32Snapshot/Process32FirstW/Process32NextW
> 
> **Source**: `ref:8153943eda` · `ref:d3da506d5d`

### 10. Switches execution to the user session

`T1134.001` · confidence **high** · static

Duplicates the interactive user token via OpenProcessToken/DuplicateTokenEx/CreateProcessAsUserA and starts processes in the user session on the WinSta0\Default desktop, bypassing Session 0 isolation.

> **Evidence**: IAT ADVAPI32!OpenProcessToken/DuplicateTokenEx/CreateProcessAsUserA, USERENV!CreateEnvironmentBlock, KERNEL32!WTSGetActiveConsoleSessionId; XOR(0x93)@RVA 0x1bbb4 = 'WinSta0\Default'
> 
> **Source**: `ref:d3da506d5d` · `ref:5b72a26e87`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the addresses above come from static analysis; no successful connection or session was observed in the network-isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `afsdsa[.]com` | 1380 | c2 | static | ⏳ not observed |
| tcp | `afsdsa[.]com` | 1380 | c2 | static | ⏳ not observed |

### Host

**Drop paths**

- `%USERPROFILE%\Documents\CodeFlow IDE\`
- `%USERPROFILE%\Documents\CodeFlow IDE\CrossLiveUpdate.exe`
- `%USERPROFILE%\Documents\CodeFlow IDE\dbghelp.dll`
- `%USERPROFILE%\Documents\CodeFlow IDE\Update.log`
- `C:\Program Files (x86)\dbghelp.dll`
- `C:\Program Files (x86)\CrossLiveUpdate.exe`
- `C:\Program Files (x86)\msvcp140.dll`
- `C:\Program Files (x86)\vcruntime140.dll`
- `C:\Program Files (x86)\Update.log`

**Service**

- `CrossLiveUpdate Service (Auto Run)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `afsdsa[.]com (p1/p2 both endpoints identical)` | yes | static |
| `c2_port` | `1380 (0x564; p1/p2 both 1380)` | yes | static |
| `c2_transport` | `raw TCP; after connecting sends the 3-byte handshake '23' then receives tasks` | yes | static |
| `campaign_id` | `fz=single-code; bb=1.0; bz=2026.11.12; jp=1` | no | static |
| `encryption_algo` | `AES-256-CBC (Update.log shellcode; key/IV hardcoded at dbghelp.dll RVA 0x36af)` | yes | static |
| `service_name` | `CrossLiveUpdate Service (Auto Run)` | yes | static |
| `install_path` | `C:\Program Files (x86)\` | yes | static |
| `drop_dir` | `%USERPROFILE%\Documents\CodeFlow IDE` | yes | static |

## Do not misjudge

:::important
The conclusions below are **easily misjudged**; take care when citing this report.

- No file encryption, shadow-copy deletion, or mining-related logic was seen in the sample; it should not be classified as ransomware, wiper, or miner.
- No real C2 session or successful outbound connection was obtained this time (the dynamic sandbox detonation was not completed), so afsdsa[.]com cannot be claimed as confirmed alive, nor the sample as successfully called back.
- The outer Nuitka program is merely a dropper and should not be given a standalone family name of its own; the family attribution is a TTP-based candidate and is marked uncertain.
:::

## Analysis method and limitations

| Item | Value |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | Yes (stage2 `ead8c7582f9c1087bdafdf6492c74d572fd21291540ec78437ab6ce2d0440f42`) |

**Limitations and pending verification**

1. The dynamic sandbox failed at the sample-delivery preparation stage (the target-side runtime environment was not ready), so no process, network, memory, or registry/service telemetry was obtained; hence reproduced=false, with both the C2 and the configuration coming from static decryption, pending_dynamic_verify=true.
2. The C2 domain afsdsa[.]com was never actually resolved or contacted (no network by default); the port/protocol come from direct decoding of the shellcode header and the reversed config.
3. The final remote-control module is delivered at runtime by the C2, and the sample contains no complete RAT functionality; the family attribution (ValleyRAT/Winos 4.0) is a TTP-based candidate, marked uncertain.
4. The OPEN_URL constant of the outer Program.py could not be located in the binary; it may be unused or assembled at runtime; this does not affect the main delivery-chain conclusion.
5. A further ~3.5MB data block inside Program.exe's .rsrc is not fully attributed; it may be build residue or additional data.
6. No real-machine dynamic execution was performed this time (the PE dynamic channel did not succeed); all behavior conclusions rest on static decoding/disassembly evidence.

## Evidence index

<details>
<summary>Expand 13 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash & fingerprint | Sample sha256/md5/sha1, imphash 4589b33620752985d6b49781e2a560d3, Rich header |
| `ev-000009` | scan.entropy | .rsrc entropy 7.999 (4.7MB compressed onefile payload) |
| `ev-000013` | String extraction | UTF-16 'onefile_{PID}', NUITKA_ONEFILE_* markers |
| `ref:2ce24a6df9` | String extraction | Outer strings and flag candidates (Nuitka onefile traits) |
| `ref:fde75e9db5` | PE structure parsing | Outer PE structure: AMD64/GUI/7 sections, RCDATA resource 4.7MB |
| `ref:5d0616e578` | Import table parsing | Outer imports SHFileOperationW/CreateProcessW/FindResourceA among 83 entries |
| `ref:5b72a26e87` | script:analyze_stage2.py | Reproduced onefile unpacking, CHUNKS decoding, ZIP extraction, dbghelp exports/string decoding, AES decryption of Update.log, shellcode C2 config extraction |
| `ref:ed5d125d55` | script:dbghelp_strings | XOR decoding yielded paths such as C:\Program Files (x86)\dbghelp.dll |
| `ref:6f44a29e55` | script:disasm | Located the hardcoded AES key/IV writes at 0x36af |
| `ref:4e58c3552f` | script:aes | AES-256-CBC decryption of Update.log, yielding x86 shellcode |
| `ref:ff1db061e4` | script:cfg | shellcode reversed config p1:afsdsa[.]com\|o1:1380\|... and the C2 header |
| `ref:d3da506d5d` | script:iat | dbghelp IAT parsing: service/token/process/BCrypt APIs |
| `ref:10da3c1ddd` | script:version | Program.exe/CrossLiveUpdate.exe/dbghelp.dll version and signature directory info |

</details>

---

_The sample in this report is not public; the IOCs are defanged; for security research only._
