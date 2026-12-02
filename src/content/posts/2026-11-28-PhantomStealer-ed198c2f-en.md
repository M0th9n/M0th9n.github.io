---
title: "Malware Sample Analysis: PhantomStealer (PE · exe · ed198c2f)"
published: 2026-11-28
draft: false
description: "Malicious (confidence high): PhantomStealer · stealer/loader/injector · difficulty hard · dynamic sandbox + static decompilation"
tags: ["Phantom","stealer","loader","injector","PE"]
family: "Phantom"
behaviors: ["stealer","loader","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-PhantomStealer-ed198c2f"
---

> [!WARNING]
> **Verdict: malicious** · Family **PhantomStealer** · Confidence **high**
> 
> Aliases: Phantom Stealer, PhantomStealer4
> 
> The sample uses a .NET cattle-droving simulation program (Highland Droving) as camouflage; on startup it decodes data from an embedded bitmap and loads it via reflection. In the dynamic sandbox the parent process spawns a child process with the same name, and memory forensics recovered the injected PhantomStealer4 stealer module in the child; network monitoring recorded it resolving ftp.quebradaputique[.]cl and connecting to port 21. The decrypted payload configuration enables password, Cookie, credit card, keylogger, clipboard and FTP exfiltration features.

## At a glance

| Item | Content |
|:--|:--|
| Family | **PhantomStealer** · Aliases Phantom Stealer, PhantomStealer4 |
| Confidence | **High** |
| Behavior class | stealer · loader · injector |
| Difficulty | hard |
| First seen | 2026-11-27 16:53:51 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/ed198c2f3df273ecf6fad7fa3ce5fde56191f8cda578941e87297a8a522d6fc9/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Fake cattle-farm app</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Payload hidden in bitmap</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Reflective in-memory assembly load</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Spawns same-name child process</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Injects stealer payload</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `ed198c2f3df273ecf6fad7fa3ce5fde56191f8cda578941e87297a8a522d6fc9` |
| MD5 | _not recorded_ |
| Size | 2,665,984 bytes (2.5 MB) |
| Type | PE · `exe` |

## Behavior analysis

A total of **11** behaviors, each backed by evidence; **8** are statically obtainable and **3** were obtained through dynamic analysis.

### 1. Disguised as a cattle-farming manager

`T1036` · Confidence **high** · Static

Uses the Highland Droving cattle-simulation WinForms interface as the shell, assembly version 1.0.0[.]0, internal name IfVQ.exe; on launch it enters payload logic instead of normal business functionality.

> **Evidence**: PE metadata Highland Droving/IfVQ.exe; .text entropy 7.91, no import table; UI resources and a large bitmap
> 
> **Source**: `ref:6b26cd245f` · `ref:b0577d8704` · `ref:f71644dbc2`

### 2. Payload hidden in bitmap steganography

`T1027.003` · Confidence **high** · Static

Decodes data from the Grok bitmap resource by pixel channel (myP calls JPh.EPV, length 71680), writing it into field Tyq for later loading.

> **Evidence**: IL: LT7.QTh.myP -> Resources.get_Grok -> JPh.EPV(71680) -> stfld Tyq; JPh.EPV takes pixels by slot/3 and selects the B/G/R channel by slot%3
> 
> **Source**: `ref:bed3f40d3c` · `ref:6d461d0c6f`

### 3. Reflective loading of in-memory assembly

`T1620` · Confidence **high** · Static

Calls Assembly.Load(byte[]) via Type.InvokeMember to load the decoded assembly, then instantiates and executes it via GetExportedTypes[1] and Activator.CreateInstance; the payload never touches disk.

> **Evidence**: IL: LT7.QTh.uyy -> InvokeMember('System.Reflection.Assembly','Load') -> GetExportedTypes[1] -> Activator.CreateInstance
> 
> **Source**: `ref:bed3f40d3c`

### 4. Self-spawns same-name child process

`T1055` · Confidence **high** · Dynamic

After running for about 50 seconds the parent process creates a child process using the same image path; memory forensics detected an implanted PE in the child.

> **Evidence**: Dynamic events: pid 2600 created pid 1236 (same-name ed198...exe); memory forensics report Implanted PE=1, injected module base 0x140000000
> 
> **Source**: `ref:48775c415e` · `ref:c76f549d17`

### 5. Injects stealer payload

`T1055` · Confidence **high** · Dynamic

The implanted module in the child process memory is the PhantomStealer4 stealer (416 types, 1748 methods), containing password/Cookie/credit card/keylogger/RunPE/config decryption components.

> **Evidence**: 0x140000000 memory dump sha256=c83058a0...; TypeDef namespace PhantomStealer4; Config/Passwords/Cookies/Keylogger/RunPE types
> 
> **Source**: `ref:c76f549d17` · `ref:2fe1d6af65` · `ref:b4105f6365`

### 6. Resolves and connects to FTP

`T1071.002` · Confidence **high** · Dynamic

At runtime it resolves the domain ftp.quebradaputique[.]cl and initiates a TCP connection to port 21; network monitoring shows the FTP session closed immediately after establishment, with no post-authentication command/response captured.

> **Evidence**: Dynamic events: DNS A query ftp.quebradaputique[.]cl; ed198...exe(1236) requested TCP 192.0.2[.]123:21; FTP session opened/closed
> 
> **Source**: `ref:48775c415e`

### 7. Decrypts FTP exfiltration config

`T1140` · Confidence **high** · Static

Config.InitialDecrypt decrypts the Base64+AES-256-CBC/PKCS7 ciphertexts in .cctor, yielding the FTP host, account Admin@quebradaputique[.]cl, password NewPass#2024 and the mutex name.

> **Evidence**: Config..cctor three Base64 ciphertexts + Decrypt.DecryptConfig/AesDecrypt; early memory dumps show the decrypted host and account in plaintext
> 
> **Source**: `ref:af352db936` · `ref:2fe1d6af65`

### 8. Steals browser credentials

`T1555.003` · Confidence **high** · Static

The payload can recover Chromium/Gecko browser passwords, cookies and credit card data, and reads browser databases through the embedded chromelevator.exe and RunPE.

> **Evidence**: PhantomStealer4 ChromiumRecovery/Cookies/CreditCard/GeckoRecovery; strings 'chromelevator.exe', 'passwords.json', 'cookies.sqlite'
> 
> **Source**: `ref:b4105f6365` · `ref:2fe1d6af65`

### 9. Collects crypto wallets

`T1555` · Confidence **high** · Static

Enumerates and copies browser-extension and desktop wallet data (Exodus, Electrum, Atomic, MetaMask, TrustWallet, etc.), preparing for exfiltration.

> **Evidence**: Strings Exodus\exodus.wallet, Ethereum\keystore, MetaMask\IndexedDB, TrustWallet, etc.; DesktopWallets/BrowserWallets types
> 
> **Source**: `ref:b4105f6365` · `ref:2fe1d6af65`

### 10. Records keystrokes

`T1056.001` · Confidence **high** · Static

The configuration enables the keylogger component, continuously capturing keystrokes and producing log files, with implementations for exfiltration via FTP/Discord/Telegram/SMTP.

> **Evidence**: Config..cctor KeyloggerCheckBox=1; strings 'Keylogger file uploaded to FTP successfully', 'UploadKeyToFtpAsync'
> 
> **Source**: `ref:b4105f6365` · `ref:2fe1d6af65`

### 11. Monitors and steals clipboard

`T1115` · Confidence **high** · Static

The configuration enables clipboard monitoring, accumulating copied content (the string indicates saving every 20 copies) and producing exfiltration reports.

> **Evidence**: Config..cctor ClipboardCheckBox=1; string 'Clipboard logger started. Will save and send every 20 copies.'
> 
> **Source**: `ref:b4105f6365` · `ref:2fe1d6af65`


## IOC (defanged)

### Network

:::caution
**Pending dynamic verification**: The addresses above were obtained from static analysis; no successful connection or session was observed under the analysis environment's network isolation, so the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `ftp[.]quebradaputique[.]cl` | 21 | exfil | static | ⏳ not observed |

### Host

**Mutex**

- `5ZUUGV91LMAFT11D81DY`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `ftp[.]quebradaputique[.]cl` | yes | static |
| `c2_port` | `21` | yes | static |
| `ftp_user` | `Admin@quebradaputique[.]cl` | yes | static |
| `ftp_password` | `NewPass#2024` | yes | static |
| `exfil_protocol` | `FTP` | yes | static |
| `mutex` | `5ZUUGV91LMAFT11D81DY` | yes | static |
| `encryption_algo` | `AES-256-CBC/PKCS7 (Base64-wrapped, two-layer key derivation)` | no | static |
| `enabled_features` | `passwords,cookies,credit_cards,keylogger,clipboard,screenshots,ftp` | no | static |

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Not ransomware: although the payload contains Ransomware/RansomNote classes and a RansomCheckBox field, the configuration has them disabled, and no file encryption or ransom behavior was observed.
- Not an interactive RAT/backdoor: the current behavior is one-way information theft and FTP exfiltration; no remote command control or interactive shell channel was found.
- No startup persistence was observed: AutoRunCheckBox is 0, and no registry Run key writes were found within the dynamic window; it cannot be judged persisted on this basis.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491`) |

**Limitations and pending verification**

1. Within the dynamic window only multiple FTP connections establishing and then disconnecting were captured, with no post-authentication command/response or upload-success evidence, so the C2/exfiltration channel is recorded per its static configuration and left pending dynamic confirmation.
2. The complete child-process memory dump was truncated by a timeout during collection; the full early dump and module dump were cross-checked to confirm payload identity and configuration.
3. No dropped files, registry Run keys or scheduled tasks were observed; the AutoRun/Melt/Defender-related switches in the configuration are 0, so these capabilities are only statically visible.
4. The complete concatenation relationship between the 71680 bytes decoded from the bitmap and the 2,007,040-byte PhantomStealer module in memory has not been fully reconstructed; the final executed payload identity is confirmed by memory forensics.
5. Dynamic execution was completed only in an offline isolated sandbox, with no real internet callback; the FTP credentials come from payload configuration decryption and were not used for actual login.

## Evidence index

<details>
<summary>Expand 14 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | Original sample sha256=ed198c2f..., md5=ad9caf16... |
| `ev-000004` | Sample triage | Original sample packer likelihood 0.6: .text entropy 7.91, imported symbols 0 |
| `ev-000005` | String extraction | Original sample strings: Highland Droving, Grok/eGPY, HighlandDrovingRoad resources |
| `ev-000006` | Crypto constant identification | Original sample MD5 T-table constants |
| `ev-000007` | Hash and fingerprint | Memory payload sha256=c83058a0... |
| `ev-000009` | Sample triage | Payload .text entropy 7.48, no imports (.NET in-memory module) |
| `ev-000022` | String extraction | Payload strings: Phantom markers, Discord/FTP/chromelevator/browser paths, etc. |
| `ev-000023` | evidence.record | AES config decryption: FTP host/user/pass, mutex |
| `ev-000024` | evidence.record | dnfile parses the payload namespace PhantomStealer4 and key types |
| `ev-000025` | evidence.record | dncil disassembles the stager: bitmap decoding, Assembly.Load, CreateInstance |
| `ref:48775c415e` | Dynamic analysis platform | Dynamic: pid 2600 -> 1236 self-spawn, injected PE dump, DNS/TCP connection to ftp[.]quebradaputique[.]cl:21 |
| `ref:af352db936` | evidence.record | Config decryption evidence (same as ev-000023) |
| `ref:2fe1d6af65` | evidence.record | PhantomStealer4 metadata evidence (same as ev-000024) |
| `ref:bed3f40d3c` | evidence.record | stager disassembly evidence (same as ev-000025) |

</details>

---

_The sample in this report is not public; IOCs are defanged; for security research only._
