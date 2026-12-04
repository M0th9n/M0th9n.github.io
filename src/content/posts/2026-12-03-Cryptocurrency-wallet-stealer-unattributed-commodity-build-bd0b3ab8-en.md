---
title: "Malware Sample Analysis: Cryptocurrency wallet stealer (unattributed commodity build) · (PE · exe · bd0b3ab8)"
listTitle: "Cryptocurrency wallet stealer (unattributed commodity build) · bd0b3ab8"
published: 2026-12-03
draft: false
description: "Malicious (medium confidence): Cryptocurrency wallet stealer (unattributed commodity build) · stealer · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Cryptocurrency wallet stealer (unattributed commodity build)", "stealer", "PE"]
family: "Cryptocurrency wallet stealer (unattributed commodity build)"
behaviors: ["stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-Cryptocurrency-wallet-stealer-unattributed-commodity-build-bd0b3ab8"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Cryptocurrency wallet stealer (unattributed commodity build)** (doubtful) · Confidence **Medium**
> 
> Aliases: wallet stealer, crypto wallet stealer, browser-extension wallet stealer
> 
> The sample executed fully in an isolated dynamic analysis environment: it copied itself to %LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe and launched it, registered a scheduled task named Search Font Task pointing to that copy, and the child process then resolved feed[.]blend-season23[.]today via DNS and sent HTTP requests over 443/80; the runtime memory image shows wallet directories for Atomic/Coinomi/Exodus/Guarda/Ledger/Monero/Trezor/Electrum, data paths for more than 50 browser-extension wallets, host fingerprint fields, and anti-analysis code. It masquerades externally as Vector Backup Hub backup software, while its actual function is cryptocurrency wallet theft and data exfiltration.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Cryptocurrency wallet stealer (unattributed commodity build)** · aliases wallet stealer, crypto wallet stealer, browser-extension wallet stealer · _doubtful_ |
| Confidence | **Medium** |
| Behavior classes | stealer |
| Difficulty | hard |
| First seen | 2026-12-01 08:44:30 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Masquerade as backup software</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Self-replicate and spawn child</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Scheduled-task persistence</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Enumerate wallet data directories</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Steal extension wallet data</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9` |
| MD5 | _not recorded_ |
| Size | 13,184,512 bytes (12.6 MB) |
| Type | PE · `exe` |
| IMPHASH | `546cb1a7a31e31581451e9f86f643699` |
| TLSH | `T113D623EC64D162F4C4D34600318B53AA7191616D82FD0C2A3ED73D412B6ADFB664EEBB` |
| Compile time | 2021-07-21 11:27:56 UTC |
| Digital signature | No signature table |
| Highest section entropy | 7.84 (`.rsrc`) · **high entropy** |
| PDB path | _not recorded_ |

## Behavior Analysis

**10** behaviors in total, each backed by evidence; **6** are statically obtainable and **4** were obtained through dynamic analysis.

### 1. Masquerade as backup software

`T1036.005` · Confidence **High** · Dynamic

The PE version resource declares Product=Vector Backup Hub, Company=Vector Group, OriginalFilename=VectorBackupHub.exe, and carries 6 PNG icons plus an application manifest, masquerading as legitimate backup software; yet the child process is named WordIconHelper.exe and placed in the Realtek\Windows\Temp directory.

> **Evidence**: sandbox process telemetry: Image=C:\Users\analyst\AppData\Local\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe, FileVersion=1.4, Description=Vector Backup Hub workstation edition, OriginalFileName=VectorBackupHub.exe; manifest text at memory-image RVA 0x1431800
> 
> **Source**: `ev-000028` · `ref:63363a6922` · `ref:d15f5fd1ae`

### 2. Self-replicate and spawn child

`T1036.005` · Confidence **High** · Dynamic

The main process writes itself to %LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe (file-creation event) and then launches that copy to form child processes (PID 7792, 7912), with the copy's path as the child command line.

> **Evidence**: dynamic timeline: 20:47:54.126 file created TargetFilename=...A03D86C4\WordIconHelper.exe (PID7212); 20:47:54.425 Process Create PID7792 Image=...WordIconHelper.exe; 20:48:01.363 Process Create PID7912
> 
> **Source**: `ev-000028` · `ref:715ec4f40a`

### 3. Create a scheduled task for persistence

`T1053.005` · Confidence **High** · Dynamic

It invokes schtasks /create /tn "Search Font Task", with the task action pointing to the self-copied replica; Task Scheduler then creates C:\Windows\System32\Tasks\Search Font Task, achieving logon/trigger-based persistence.

> **Evidence**: schtasks.exe PID8176 CommandLine=schtasks /create /tn "Search Font Task" /tr "C:\Users\analyst\AppData\Local\Realtek\Windows\Temp\A03..."; Task Scheduler file creation C:\Windows\System32\Tasks\Search Font Task (RuleName=T1053)
> 
> **Source**: `ev-000028` · `ref:715ec4f40a`

### 4. Enumerate wallet data directories

`T1083` · Confidence **High** · Static

It embeds the install and data paths of multiple desktop wallets (Atomic, Coinomi, Exodus, Guarda, Ledger Live, Ledger Wallet, Monero, Trezor, BitBox, Electrum, Electrum-LTC), and at runtime uses FindFirstFileW/FindNextFileW to walk their Local Storage, leveldb, IndexedDB, wallets and other directories to collect wallet files.

> **Evidence**: runtime memory image RVA 0x30430 '%APPDATA%\atomic\Local Storage\leveldb\*.*', 0x30670 '%APPDATA%\Exodus\exodus.wallet\*.*', 0x308b0 '%APPDATA%\Ledger Live\IndexedDB\*.*', 0x30b40 '%USERPROFILE%\Documents\Monero\wallets\*.keys'; the resolved import table contains FindFirstFileW/FindNextFileW/FindClose
> 
> **Source**: `ev-000028` · `ev-000014` · `ref:d15f5fd1ae`

### 5. Steal extension wallet data

`T1555.003` · Confidence **High** · Static

It enumerates multiple user profiles of Chrome/Edge/Opera/Brave and collects data from the Local Extension Settings directories of more than 50 browser-extension wallet IDs (MetaMask, Phantom, Trust Wallet, Coinbase, Binance, Tron, Keplr, Ronin, etc.).

> **Evidence**: runtime memory image RVA 0x310f50-0x333f0: browser User Data paths and extension ID directories (e.g. nkbihfbeogaeaoehlefnkodbefgpgknn = MetaMask, bfnaelmomeimhlpmgjnjophhpkkoljpa = Phantom)
> 
> **Source**: `ev-000028` · `ref:d15f5fd1ae`

### 6. Search for wallet passphrase fields

`T1555` · Confidence **Medium** · Static

It embeds the keywords password / passphrase / passwd to search wallet configurations, window-state, and extension storage for passphrase-type data.

> **Evidence**: runtime memory image RVA 0x35800-0x35840: 'password','passphrase','passwd'
> 
> **Source**: `ev-000028` · `ref:d15f5fd1ae`

### 7. Collect host fingerprints

`T1082` · Confidence **High** · Static

It reads the version number from the registry key SOFTWARE\Microsoft\Windows NT\CurrentVersion and queries AntiVirusProduct under ROOT\SecurityCenter2 via WMI to obtain antivirus information; it also assembles fields such as guid/system/bits/localeName/iCountry/antivirus/computername/username/userDomain/buildId.

> **Evidence**: runtime memory image RVA 0x35440 'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 0x356e8 'ROOT\SecurityCenter2', 0x35720 'SELECT * FROM AntiVirusProduct', 0x346d0-0x347e0 JSON field names
> 
> **Source**: `ev-000028` · `ref:d15f5fd1ae`

### 8. HTTPS callback to C2

`T1071.001` · Confidence **High** · Dynamic

After resolving feed[.]blend-season23[.]today, the child process sends HTTP requests to ports 443 and 80 of that domain, first GET /health, then GET a long encoded path, with the User-Agent masquerading as Chrome 139.

> **Evidence**: network-monitoring log: DNS feed[.]blend-season23[.]today -> 192.0.2[.]123; WordIconHelper.exe(7792) TCP 443/80; HTTPListener records GET /health and the long path, Host: feed[.]blend-season23[.]today, UA Chrome/139
> 
> **Source**: `ev-000028` · `ref:715ec4f40a`

### 9. AES encryption and checksum

`T1573` · Confidence **High** · Static

The runtime memory image contains complete AES forward/inverse S-boxes and CRC32 lookup-table constants, indicating that the sample uses AES encryption and CRC32 checksums to process configuration or exfiltrated data.

> **Evidence**: memory-image scan: AES S-box @ off 0x368e0, AES inverse S-box @ off 0x369e0, CRC32 poly 0xEDB88320 @ off 0x2774a
> 
> **Source**: `ev-000024` · `ev-000025` · `ev-000026` · `ref:1fdd2643cc`

### 10. Anti-virtualization / anti-debugging

`T1497.001` · Confidence **High** · Static

Statically visible in the code are rdtsc timing-delta checks, int 2Dh anti-debugging, and cpuid VM/debugger probes; in a pure emulation environment it triggers an 'Initialization error 3' message box and exits with 0xdeadc0de, whereas a real environment continues execution.

> **Evidence**: anti-analysis identification: rdtc timing delta RVA 0x7a5f38, int 2Dh RVA 0x7aa158, cpuid RVA 0x7cae9c; emulation behavior MessageBoxW('Initialization error 3') + ExitProcess(0xdeadc0de)
> 
> **Source**: `ref:331b17cea9` · `ref:d25d0971d4`


## IOC (Defanged)

### Network

> Grading criteria: the network targets are all sample-specific addresses, handled as **high confidence**; the "Dynamic observation" column indicates whether they have been verified in the controlled environment.

:::note
**Connection dynamically observed**: the sample actually initiated TCP connections to this target (multiple retries within a short period).
:::

:::caution
**The real server side remains unverified**: the above connections/handshakes were completed with a local controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://feed[.]blend-season23[.]today/health` | 443 | c2 | Dynamic | Observed |
| http | `hxxps://feed[.]blend-season23[.]today/<encoded-path>` | 443 | exfil | Dynamic | Observed |
| http | `hxxp://feed[.]blend-season23[.]today/` | 80 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for troubleshooting reference only.

**Mutex**

- `Global\4943D67F60FAE738` (high confidence)

**Dropped paths**

- `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe` (context)
- `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.cfg` (context)
- `%APPDATA%\atomic\Local Storage\leveldb\*.*` (context)
- `%APPDATA%\Exodus\exodus.wallet\*.*` (high confidence)
- `%APPDATA%\Ledger Live\IndexedDB\*.*` (context)
- `%USERPROFILE%\Documents\Monero\wallets\*.keys` (high confidence)
- `%APPDATA%\@trezor\suite-desktop\IndexedDB\*.*` (context)
- `%LOCALAPPDATA%\Google\Chrome\User Data` (context)
- `C:\Windows\System32\Tasks\Search Font Task` (high confidence)

**Service**

- `MicroUpdateService` (high confidence)

**Scheduled task**

- `Search Font Task` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `feed.blend-season23[.]today` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `/health` | Yes | Static |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0[.]0 Safari/537.36` | No | Static |
| `mutex` | `Global\4943D67F60FAE738` | Yes | Static |
| `install_path` | `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe` | Yes | Static |
| `config_file_name` | `WordIconHelper.cfg` | No | Static |
| `scheduled_task` | `Search Font Task` | Yes | Static |
| `service_name` | `MicroUpdateService` | No | Static |
| `encryption_algo` | `AES (forward/inverse S-box present); CRC32 checksum` | No | Static |
| `telemetry_fields` | `action,guid,system,bits,localeName,iCountry,antivirus,computername,username,userDomain,buildId,thread` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://feed[.]blend-season23[.]today/health`, `hxxps://feed[.]blend-season23[.]today/<encoded-path>`, `hxxp://feed[.]blend-season23[.]today/` (ports 443, 80); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: investigate the creation/writes and parent-process chains of `%APPDATA%\Exodus\exodus.wallet\*.*`, `%USERPROFILE%\Documents\Monero\wallets\*.keys`, and `C:\Windows\System32\Tasks\Search Font Task` to confirm whether they are sample drop or persistence locations.
- **Persistence hunting**: check the service `MicroUpdateService` and the scheduled task `Search Font Task`, and compare them against the host's service/scheduled-task baseline.
- **Detection clues**: use the mutex `Global\4943D67F60FAE738` as a process/memory scanning signature.

> The above is a draft of response recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not classify it as ransomware: no file encryption/deletion or ransom note was observed; the AES constants serve configuration or exfiltration data processing and cannot be used to infer ransomware behavior.
- Do not claim that real wallets or browser credentials were actually stolen: no real wallet/browser data exists in the sandbox; only target paths and search keywords were observed.
- Do not treat Vector Group / Vector Backup Hub as a real vendor attribution or legitimate software: that identity contradicts the WordIconHelper.exe masquerade and the credential-theft behavior; it is a disguise.
- Do not claim that the MicroUpdateService service was created: the string appears only in the memory image, and registry and service telemetry recorded no corresponding service installation.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `e9298464ca428834d8a1c10d971c2fc62cae3c9325be0825bf59900a14ba60d9`) |

**Limitations and Items to Verify**

1. The original file's .text/.rdata/.data/.8_j have SizeOfRawData=0 on disk, with the payload encrypted into .roi; regular static decompilation and OEP emulation both failed (the emulation ran off at invalid_mem), so functionality and configuration rest on the runtime memory image and dynamic telemetry.
2. For C2, only DNS resolution and HTTP requests were observed, with no server response or returned content, so the relevant c2/config items are marked static and pending_dynamic_verify=true.
3. There is no real wallet or browser data in the sandbox, and no actual data packaging/exfiltration result was observed; the 'stealing' capability is determined from target paths and search logic.
4. MicroUpdateService appears only as a memory-image string, and no service installation was observed; registry telemetry recorded only the analysis tool's own behavior.
5. The family naming lacks vendor-engine/YARA cross-confirmation; it is classified by function as a cryptocurrency wallet stealer and marked uncertain=true.

## Evidence Index

<details>
<summary>Expand 14 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashes and fingerprints | sha256=bd0b3ab8...b2c9, md5=b6e2bc4849bec481a3e1af8b81da6513 |
| `ev-000002` | Import-table hashing | imphash=546cb1a7a31e31581451e9f86f643699 |
| `ev-000008` | Section entropy analysis | .roi entropy 7.805 (high), packing/encryption suspected |
| `ev-000011` | Triage | packer likelihood 25%, only 3 import symbols |
| `ev-000014` | String extraction | 13643 ASCII / 24 UTF-16 entries in the original file; the payload area is mostly random ciphertext |
| `ev-000024` | Cryptographic constant scan | memory image contains AES S-box @0x368e0 |
| `ev-000025` | Cryptographic constant scan | memory image contains AES inverse S-box @0x369e0 |
| `ev-000026` | Cryptographic constant scan | memory image contains the CRC32 polynomial constant |
| `ev-000028` | Dynamic artifact interpretation | wallet-theft and persistence evidence from sandbox timeline/process telemetry/network logs/memory image (self-reported) |
| `c2_evidence:bd0b3ab8` | Connection evidence extraction | dynamic network monitoring recorded 2 connection attempts to feed[.]blend-season23[.]today:443; no complete session was captured |
| `telemetry:bd0b3ab8` | Dynamic telemetry | dynamic telemetry recorded: monitoring component process/file events 137; ETW short-lived process events 3; filtered tool/system noise 22 |
| `etw:bd0b3ab8:7212` | Process event monitoring | Short-lived process event: bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9.exe (pid 7212; MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699) |
| `etw:bd0b3ab8:7792` | Process event monitoring | Short-lived process event: WordIconHelper.exe (pid 7792; MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699) |
| `etw:bd0b3ab8:7912` | Process event monitoring | Short-lived process event: WordIconHelper.exe (pid 7912; MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are provided for security research only._
