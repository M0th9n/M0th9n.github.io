---
title: "Malware Sample Analysis: Agent Tesla (PE · exe · e4906eac)"
listTitle: "Agent Tesla · e4906eac"
published: 2026-12-09
draft: false
description: "Malicious (confidence medium): Agent Tesla · stealer/loader/injector · difficulty hard · pure static analysis"
tags: ["Agent Tesla", "stealer", "loader", "injector", "PE"]
family: "Agent Tesla"
behaviors: ["stealer", "loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Agent-Tesla-e4906eac"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Agent Tesla** (uncertain) · Confidence **Medium**
> 
> Aliases: AgentTesla, OriginLogger
> 
> The sample is a 64-bit DLL that exports 203 functions with the same names as secur32/SSPI and forwards calls to a renamed real secur32; DllMain locates KERNEL32!ExitProcess in the host import table and overwrites its IAT pointer, so the built-in payload executes when the host exits. After decryption with a ChaCha20 variant, the payload area yields two x86/x64 RunPE/DllMain proxy DLLs, a .NET stealer component (browser/FTP/mail/VPN credentials, Windows credential vault, keylogging, screenshots), a kernel driver with an OPSWAT EV signature (terminates processes by PID), and a 562-entry list of security-product processes. Both the decryption and the payload structure were obtained directly through local instruction-level emulation/parsing, and the conclusions rest on self-evident facts.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Agent Tesla** · aliases AgentTesla, OriginLogger · _uncertain_ |
| Confidence | **Medium** |
| Behavior class | stealer · loader · injector |
| Difficulty | hard |
| First seen | 2026-12-06 20:03:15 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/e4906eac2820dba87444ce4b32d531e54a7f7986f0b2ab742138f9db7191eeb8/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake secur32 proxy</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Hijack exit flow to trigger</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1546</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Decrypt built-in payload</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">In-memory load and inject</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Deliver BYOVD driver</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1068</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `e4906eac2820dba87444ce4b32d531e54a7f7986f0b2ab742138f9db7191eeb8` |
| MD5 | _Not recorded_ |
| Size | 6,343,680 bytes (6.0 MB) |
| Type | PE · `exe` |
| IMPHASH | `c9e05320d7ddae92216dcb10fabe53a8` |
| TLSH | `T1C156CBDDA73E167EF3972823343192D380B05E033B9CE23125C88D05B59D76E9697A9E` |
| Compile time | 2026-12-01 06:08:43 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.31 (`.rdata`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavioral Analysis

**10** behaviors in total, each backed by evidence, and all are statically available.

### 1. Fake secur32 proxy

`T1574.001` · Confidence **High** · Static

The DLL exports 203 functions with the same names as secur32/SSPI (AcceptSecurityContext, AcquireCredentialsHandle*, Lsa*, etc.), implemented internally as forwards with SecGen_/SSPICLI. prefixes that point real calls to the renamed orig\secur32_orig_real.dll, for DLL sideloading/hijacking of the host's security calls.

> **Evidence**: pe_parse shows 203 exports; UTF-16 string orig\secur32_orig_real.dll at .rdata 0x149680; export stubs begin at .text 0x2550
> 
> **Source**: `ref:ff6c7a85c9` · `ref:0e496589a1` · `ref:5f2817c1e5`

### 2. Hijack the exit flow to trigger

`T1546` · Confidence **High** · Static

DllMain walks the host import table during DLL_PROCESS_ATTACH, matches the IAT pointer of KERNEL32.dll!ExitProcess, and uses VirtualProtect to rewrite it to the internal function 0x1960; when the host exits, this hook resolves winhttp.dll-related exports and executes the built-in payload, then calls the original ExitProcess.

> **Evidence**: rva 0x1a50 DllMain: 0x1af0 compares KERNEL32.dll, 0x1b28 compares ExitProcess, 0x1b93 writes 0x1960; the 0x1960 hook calls 0x13e0
> 
> **Source**: `ref:00320d91ef` · `ref:82b01d2947` · `ref:df39245b1c`

### 3. Decrypt built-in payload

`T1140` · Confidence **High** · Static

At runtime 0x129110 validates the GEK1 header, uses three .rdata tables to derive a 16-byte key as key[i]=A^B^C^((i*0x2f+0x3d)&0xff), and performs a 20-round ChaCha variant decryption with a 12-byte nonce; it decrypts 4 PEs and 1 KLT1 configuration block.

> **Evidence**: 0x129110 validates 47 45 4b 31/32/33; key derivation starts at 0x129220; 0x1292b7 calls 0x125620 (ChaCha block function 0x1258f0, 0x125911 sets 10 double rounds)
> 
> **Source**: `ref:5968497b3c` · `ref:a95f95bd70` · `ev-000022`

### 4. In-memory load and injection modules

`T1055.012` · Confidence **High** · Static

The decrypted x64/x86 DLLs export LabClrRunPeFromMemory and LabClrTripDllMainProxy, providing the ability to load a PE from memory and proxy DllMain, which is a RunPE/process-injection component (filename hints LabClrTripHost64.dll / LabClrTripHost32.dll).

> **Evidence**: dec/rdata_16b5f0.bin exports LabClrRunPeFromMemory/LabClrTripDllMainProxy; dec/rdata_14cfe0.bin additionally has stdcall aliases; both files contain the strings LabClrTripHost64/32.dll
> 
> **Source**: `ref:6a58df5a75` · `ev-000022`

### 5. Deliver BYOVD driver

`T1068` · Confidence **High** · Static

Decryption yields an embedded x64 kernel driver (PDB LibWasys.pdb, devices \Device\Wasys / \DosDevices\WasysControl); its Authenticode signature chain is OPSWAT, Inc. (DigiCert EV); it imports PsLookupProcessByProcessId, ZwAssignProcessToJobObject, ZwTerminateJobObject, ZwSetInformationFile, ZwDeviceIoControlFile, etc., providing process termination by PID and file operations, which is BYOVD for terminating security software.

> **Evidence**: dec/rsrc_store.bin: imports 52 ntoskrnl functions; 0x14f0 \DosDevices\WasysControl, 0x1530 \Device\Wasys; signature subject OPSWAT, Inc., timestamp 2022
> 
> **Source**: `ref:c76c71318b` · `ref:1fb071ae90` · `ref:cf4ded5f2b` · `ref:a1eec8fa08`

### 6. Preloaded antivirus process list

`T1562.001` · Confidence **High** · Static

The KLT1 configuration contains 562 security-product process names (360, Acronis, Windows Defender, Avast/AVG, Kaspersky, CrowdStrike, SentinelOne, Elastic, McAfee, Sophos, Symantec, etc.), used together with the kernel driver to terminate/evade security software.

> **Evidence**: LOCALE_BASE.MANIFEST decrypts with magic KLT1, entry count 0x232=562; examples 360AdvToolExecutor.exe, acronisagent.exe, MsMpEng.exe, avp.exe, CSFalconService.exe
> 
> **Source**: `ref:d44b80f1b9` · `ev-000023`

### 7. Steal browser and email credentials

`T1555.003` · Confidence **High** · Static

The .NET component enumerates Chromium/Gecko browsers and FTP/mail/VPN clients, reading Login Data, Cookies, signons3.txt, FileZilla recentservers.xml, WinSCP sessions, Outlook/Thunderbird/Eudora/IncrediMail/PocoMail profiles, and OpenVPN/NordVPN/Private Internet Access configurations to recover account passwords.

> **Evidence**: dec/rsrc_cache.bin UTF-16 strings: ChromiumBrowserList, MozillaBrowserList, Login Data, \FileZilla\recentservers.xml, Software\Martin Prikryl\WinSCP 2\Sessions, Accounts_, Recovered!
> 
> **Source**: `ref:1eaf92c3d4` · `ref:8de96069e6` · `ref:6f6e88612c`

### 8. Read the Windows credential vault

`T1555.004` · Confidence **High** · Static

The .NET component reads Windows Credential Manager (web/domain/certificate credentials) through vaultcli.dll's VaultEnumerateVaults / VaultOpenVault / VaultEnumerateItems / VaultGetItem(_WIN8), and accesses %APPDATA%\Microsoft\Credentials and the Protect directory.

> **Evidence**: dec/rsrc_cache.bin strings: VaultEnumerateVaults, VaultGetItem_WIN8, passwordVaultPtr, vaultcli.dll, \Microsoft\Credentials\, Windows Web Password Credential
> 
> **Source**: `ref:8de96069e6` · `ref:620cd51d93`

### 9. Keylogging and scheduled screenshots

`T1056.001` · Confidence **High** · Static

The component configuration contains KeyloggerInterval, ScreenInterval, and KeylogText, and uses key-name markers such as {ENTER}/{TAB}/{CAPSLOCK}/{ALT+F4}, providing keylogging and timed screen capture; it also reads the clipboard (Clipboard/Copied Text).

> **Evidence**: dec/rsrc_cache.bin: KeyloggerInterval, ScreenInterval, KeylogText, Clipboard, {CAPSLOCK}, {KEYDOWN}, <br><hr>Copied Text:
> 
> **Source**: `ref:8de96069e6` · `ref:dc11b407e1`

### 10. Exfiltrate data via Telegram

`T1567.002` · Confidence **High** · Static

The stealer component uses the hardcoded hxxps://api[.]telegram[.]org/bot<token>/ and chat_id 7993986459 as its return channel, uploading logs (system information, credentials, keylog, and screenshots) with multipart/form-data and a User-Agent disguised as Firefox 99.

> **Evidence**: dec/rsrc_cache.bin offset 211232 (UTF-16): hxxps://api[.]telegram[.]org/bot8844161022:AAHz.../; offset 211053 User-Agent; also 7993986459 and Content-Disposition: form-data
> 
> **Source**: `ev-000021` · `ref:1eaf92c3d4` · `ref:8de96069e6`


## IOC (defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained by static analysis; no successful connection or session was observed under the isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| telegram | `hxxps://api[.]telegram[.]org/bot8844161022:AAHz…/` | 443 | exfil | Static | ⏳ Not observed |

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `%SystemRoot%\System32\sSystem.dll (companion module path built from "%s\%sSystem.dll" + GetSystemDirectory)` (high confidence)
- `orig\secur32_orig_real.dll (forwarding target path of the renamed real secur32)` (high confidence)
- `%TEMP%\<random>.tmp (temporary payload file generated by GetTempPathA + GetTempFileNameA, deleted after running)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]telegram[.]org` | Yes | Static |
| `telegram_bot_token` | `8844161022:AAHz…` | Yes | Static |
| `telegram_chat_id` | `7993986459` | Yes | Static |
| `encryption_algo` | `ChaCha20 (20-round) variant; 16-byte derived key + 12-byte nonce; container magic GEK1` | Yes | Static |
| `kill_list_count` | `562` | No | Static |
| `driver_device` | `\Device\Wasys / \DosDevices\WasysControl` | No | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:99.0) Gecko/20100101 Firefox/99.0` | No | Static |
| `proxy_target` | `orig\secur32_orig_real.dll` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://api[.]telegram[.]org/bot8844161022:AAHz…/` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writing of `%SystemRoot%\System32\sSystem.dll (companion module path built from "%s\%sSystem.dll" + GetSystemDirectory)`, `orig\secur32_orig_real.dll (forwarding target path of the renamed real secur32)`, `%TEMP%\<random>.tmp (temporary payload file generated by GetTempPathA + GetTempFileNameA, deleted after running)` and their parent process chains, to determine whether they are sample drop or persistence locations.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware/wiper software just because strings such as anti_ransomware.exe appear in the KLT1 list; no file encryption or disk damage behavior was observed for this sample, and the string is merely a targeted process name.
- Do not claim a successful Telegram callback: this was pure static/instruction-level emulation, no request/response or network session was obtained, and the C2 was only recovered statically.
- Do not treat the 203 secur32 exports as implemented SSPI/LSA functionality; they are forwarding proxies, and there is no evidence of lsass injection.
- Do not assert that the kernel driver was loaded on the target system and terminated processes: the driver was only statically extracted and parsed, with no runtime verification.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | Yes (stage2 `64b097badac76d7e348c2bb1ed71e3e0039db9433be0b78b2d5c5b44913478e2`) |

**Reason for non-reproduction**: missing companion files or runtime dependencies.

**Limitations and pending verification**

1. The sample's main flow was not run, and no runtime behavior such as file, registry, service, or network activity was obtained.
2. The dependent sSystem.dll is missing (companion_missing), so the host-side loading chain could not be completed in this environment.
3. The Telegram C2 and chat_id were statically extracted, with no successful session; pending_dynamic_verify=true.
4. The embedded driver's signing certificate chain exists (OPSWAT EV), but its loading and signature-policy outcome on the target system was not verified.
5. Family attribution rests only on the stealing features of the embedded .NET component; the outer loader/driver and the stealer component are not from the same source, family.uncertain=true.
6. The KLT1 list was parsed statically, and it could not be confirmed that the driver actually terminates processes according to the list.

## Evidence Index

<details>
<summary>Expand 12 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashes and fingerprints | sha256=e4906eac...; md5=467f2cd3fae0664e030d94041c7555b8 |
| `ev-000004` | scan.entropy | .text entropy 5.965; .rdata entropy 7.305 (embedded encrypted payload) |
| `ev-000021` | String extraction | dec/rsrc_cache.bin yielded the Telegram bot URL, User-Agent, and a large number of credential target paths |
| `ev-000022` | evidence.record | ChaCha20 variant decryption results and per-stage PE hashes/exports |
| `ev-000023` | evidence.record | KLT1 562-entry security-product process list parsed |
| `ref:ff6c7a85c9` | PE structure parsing | x64 DLL, 203 exports, EP 0x12d904, 7 sections |
| `ref:ec717684e4` | Import table parsing | 163 imports from KERNEL32/WINHTTP/SHELL32/ADVAPI32 etc., including CreatePipe/GetTempFileNameA |
| `ref:00320d91ef` | disasm.function | DllMain 0x1a50 walks the import table and locates KERNEL32!ExitProcess |
| `ref:c76c71318b` | Import table parsing | Embedded driver imports 52 ntoskrnl functions including PsLookupProcessByProcessId/ZwTerminateJobObject |
| `ref:d44b80f1b9` | bash/script | KLT1 configuration with 562 security-product process names |
| `ref:a1eec8fa08` | bash/script | Driver Authenticode signature subject OPSWAT, Inc. (DigiCert EV) |
| `dynamic_plan:e4906eac` | PE structure parsing | Pure-byte pre-check type pe_dll, recommended tier static_only |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
