---
title: "Malware Sample Analysis: Remcos RAT (other · vbe · 0aa6ce48)"
published: 2026-11-28
draft: false
description: "Malicious (confidence high): Remcos RAT · rat/stealer/backdoor · difficulty medium · static decompilation (dynamic execution yielded no runtime behavior)"
tags: ["Remcos","rat","stealer","backdoor"]
family: "Remcos"
behaviors: ["rat","stealer","backdoor"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Static decompilation (dynamic execution yielded no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-Remcos-RAT-0aa6ce48"
---

> [!WARNING]
> **Verdict: malicious** · Family **Remcos RAT** · Confidence **high**
> 
> Aliases: Remcos, Remcos Pro, Remcos 7.3.1 Pro, Remote Control System
> 
> The outer file is disguised as .vbe but is actually plaintext VBScript; through successive Base64 -> GZip -> AES-256-CBC -> Base64+XOR layers it restores a .NET loader and a native PE32. The final payload contains the Remcos version banner, BreakingSecurity.net copyright and RemcosMsgWindowClass, and has keylogging, browser credential/Cookie theft, screen and audio/video capture, registry autorun, UAC bypass and remote control capabilities; it is judged a remote access trojan.

## At a glance

| Item | Content |
|:--|:--|
| Family | **Remcos RAT** · Aliases Remcos, Remcos Pro, Remcos 7.3.1 Pro, Remote Control System |
| Confidence | **High** |
| Behavior class | rat · stealer · backdoor |
| Difficulty | medium |
| First seen | 2026-11-25 17:39:12 |
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/0aa6ce489af25425df679df31af8c71a73ee193826266daa4ec68be704c0c094/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Multi-layer payload decryption</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Reflective .NET assembly load</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Execution via trusted host</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">In-memory Remcos load</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Reads encrypted SETTINGS</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `0aa6ce489af25425df679df31af8c71a73ee193826266daa4ec68be704c0c094` |
| MD5 | _not recorded_ |
| Size | 3,401,690 bytes (3.2 MB) |
| Type | other · `vbe` |

## Behavior analysis

A total of **12** behaviors, each backed by evidence, and all are statically obtainable.

### 1. Multi-layer payload decryption

`T1027` · Confidence **high** · Static

The outer .vbe is plaintext VBScript that decodes the embedded Base64 into PowerShell; that script then restores the .NET loader and native payload layer by layer via GZip -> AES-256-CBC -> Base64+XOR.

> **Evidence**: stage1 embedded Base64 is 3,397,800 characters long; GZipStream/Invoke-AesDecrypt inside stage1; stage2 ConvertFrom-MaskedBlob uses XOR key WWaDazKR6@@^^
> 
> **Source**: `ref:e5061c066b` · `ref:412f36d3e1` · `ref:4cba42412d` · `ev-000006`

### 2. Reflective loading of .NET assembly

`T1620` · Confidence **high** · Static

Loads the managed assembly in memory via [Reflection.Assembly]::Load and reflectively invokes type MACHINEE.WHORE, method LAUNCHER.

> **Evidence**: stage2 Invoke-InMemoryAssembly calls Assembly.Load/GetMethod/Invoke; TypeName 'MACHINEE.WHORE', MethodName 'LAUNCHER'
> 
> **Source**: `ref:b64c600fec` · `ref:024bf496b4`

### 3. Execution via trusted host

`T1218` · Confidence **high** · Static

Starts with C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe as the host and passes the native payload bytes as an argument, evading ordinary command-line signatures.

> **Evidence**: stage2 $hostExe = 'C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe'; $callArgs=@($hostExe,$extraData)
> 
> **Source**: `ref:b64c600fec`

### 4. In-memory loading of Remcos

`T1055` · Confidence **high** · Static

The .NET LAUNCHER maps the 537,600-byte native PE into memory and jumps to execute it; the on-disk form is the Remcos 7.3.1 Pro client.

> **Evidence**: stage3_assembly.dll contains nativeEntry/nativeSizeOfCode/shellcode/targetPath fields; stage3_extradata.bin is a PE32 GUI, size 537600, entry RVA 0x3ec04
> 
> **Source**: `ref:2d9d0ff0f7` · `ref:024bf496b4` · `ref:458d80c849`

### 5. Reads encrypted SETTINGS

`T1140` · Confidence **high** · Static

At runtime it reads RCDATA "SETTINGS" (0x4d3 bytes) via FindResourceA/LoadResource/LockResource, then parses the configuration in memory.

> **Evidence**: Emulation call FindResourceA(0x400000,"SETTINGS",0xa), SizeofResource returns 0x4d3; resource-loading routine at 0x1fa84
> 
> **Source**: `ref:96b1d853b8` · `ref:ef90681e2d` · `ref:e2c4784e2c`

### 6. Keylogging

`T1056.001` · Confidence **high** · Static

Installs a keyboard hook and records keystrokes, supporting both online and offline modes, and writes window titles and keystrokes into logs.

> **Evidence**: Imports SetWindowsHookExA/GetKeyboardState/ToUnicodeEx; strings Offline/Online Keylogger Started, [BckSp]/[Enter]
> 
> **Source**: `ref:f421510179` · `ref:69b8ccd5cb`

### 7. Steals browser credentials

`T1555.003` · Confidence **high** · Static

Enumerates Chrome/Edge/Brave/Yandex/Opera/Firefox user directories and reads Login Data, Cookies, logins.json, key3.db, cookies.sqlite.

> **Evidence**: Strings \Login Data, \Network\Cookies, \Mozilla\Firefox\Profiles\, \logins.json, StoredLogins
> 
> **Source**: `ref:86b098058c` · `ref:06724a1433`

### 8. Captures screen and audio/video

`T1113/T1123/T1125` · Confidence **high** · Static

Uses GDI/GDI+ to take screenshots and encode them as JPEG/PNG, calls waveIn* to capture the microphone, and obtains imagery through camera-related interfaces.

> **Evidence**: Imports BitBlt/CreateCompatibleBitmap/GdipSaveImageToStream/waveInOpen/PlaySoundW; strings image/jpeg, image/png, wnd_/time_ filename templates
> 
> **Source**: `ref:f421510179` · `ref:06724a1433`

### 9. Monitors clipboard

`T1115` · Confidence **high** · Static

Reads and rewrites clipboard content, logging copied and pasted text with [Text copied to clipboard]/[Text pasted from clipboard] markers.

> **Evidence**: Imports OpenClipboard/GetClipboardData/SetClipboardData; strings [End of clipboard], [Text pasted from clipboard]
> 
> **Source**: `ref:f421510179` · `ref:69b8ccd5cb`

### 10. Registry Run key persistence

`T1547.001` · Confidence **high** · Static

Writes startup entries into the HKCU/HKLM Run keys and Policies\Explorer\Run to achieve boot autostart.

> **Evidence**: Strings Software\Microsoft\Windows\CurrentVersion\Run\, ...\Policies\Explorer\Run\
> 
> **Source**: `ref:06724a1433`

### 11. UAC privilege escalation bypass

`T1548.002` · Confidence **medium** · Static

Triggers ICMLuaUtil elevation through the COM interface {3E5FC7F9-9A51-4367-9063-A120244FBEC7} and Elevation:Administrator!new:.

> **Evidence**: Strings 'Elevation:Administrator!new:' and CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
> 
> **Source**: `ref:06724a1433`

### 12. Watchdog and self-deletion

`T1070.004` · Confidence **medium** · Static

Uses aspnet_compiler as a sentinel process for polling and restarts the payload after the process exits; it also deletes itself and dropped files after a delay via a temporary VBS script.

> **Evidence**: stage2 Start-WatchLoop sentinel aspnet_compiler; strings Remcos restarted by watchdog!, h.vbs, update.vbs, fso.DeleteFile(Wscript.ScriptFullName)
> 
> **Source**: `ref:b64c600fec` · `ref:69b8ccd5cb` · `ref:06724a1433`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC recovered** (reason in "Analysis method and limitations" at the end).
:::

### Host

**Dropped paths**

- `C:\Temp\<8 random uppercase letters>.ps1`
- `%TEMP%\h.vbs`
- `%TEMP%\update.vbs`
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Login Data`
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\<profile>\Network\Cookies`
- `%APPDATA%\Mozilla\Firefox\Profiles\<profile>\logins.json`
- `%TEMP%\sysinfo.txt`

**Registry**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<value name>`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\<value name>`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\<value name>`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `-` | yes | static |
| `mutex` | `-` | no | static |
| `encryption_algo` | `AES-256-CBC/PKCS7; Base64+repeated-key XOR; SHA-256 integrity check` | no | static |
| `loader_host` | `C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe` | yes | static |
| `watchdog_sentinel` | `aspnet_compiler` | no | static |
| `settings_resource` | `RCDATA "SETTINGS" (1235 bytes, encrypted)` | yes | static |
| `ip_geo_lookup_url` | `hxxps://pro.ip-api[.]com/line/?key=QPVvv1rHQJD2pd2&fields=25948155` | no | static |
| `product_version` | `Remcos 7.3.1 Pro` | no | static |

## Common misjudgments

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not judge it as ransomware based solely on the presence of AES/SHA-256 constants: these algorithms protect the payload and configuration, and no file encryption loop or ransom note was found.
- No C2 address was recovered from the encrypted SETTINGS resource, so do not claim specific C2 domains, IPs or ports.
- It was not detonated on a real host this time; emulation covered only initialization and resource reading, so do not claim that real network connections, persistence writes or data exfiltration were observed.
- aspnet_compiler.exe is a built-in system .NET component; its use as a host does not mean the sample behavior is benign.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution yielded no runtime behavior) |
| Unpacking | Yes (stage2 `e3e3469bb6ccef5c3232eaa642c1c415e9704fea289cab4808c09f14471bd49a`) |

**Limitations and pending verification**

1. This was pure static analysis and safe emulation with no real dynamic channel enabled, and the sample was not detonated on a real host, so there is no runtime evidence of network sessions, memory dumps or persistence drops.
2. RCDATA "SETTINGS" (1235 bytes, entropy 7.83) is encrypted with an undisclosed/compile-time key; attempts with common RC4/XOR/AES key hypotheses all failed to recover it, and the C2 and mutex could not be recovered.
3. The .NET decompilation engine failed to parse this assembly (returned an empty function list); the LAUNCHER loading details are inferred from its strings, the PowerShell call chain and the native payload structure.
4. The ip-api query address comes only from a static UTF-16 string, and no actual request was observed; it cannot be equated with the C2 server.

## Evidence index

<details>
<summary>Expand 19 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000006` | evidence.record | Static unpacking chain: VBScript->Base64->PowerShell->GZip+AES->stage2->Base64+XOR->.NET loader+native PE, with SHA-256 at each stage |
| `ref:710e0a7299` | bash | Read the .vbe header, confirmed plaintext VBScript (Option Explicit / CreateObject) |
| `ref:e5061c066b` | bash | Extracted and Base64-decoded the embedded payload, obtaining stage1 PowerShell (sha256 5fc2...) |
| `ref:412f36d3e1` | bash | stage1 script logic: GZip + AES-256-CBC decryption, with key/iv/sha256 constants |
| `ref:4cba42412d` | bash | AES decryption of stage2 succeeded (sha256 29ed...) |
| `ref:b64c600fec` | bash | stage2 logic: XOR decoding, reflective load of MACHINEE.WHORE::LAUNCHER, aspnet_compiler host, watchdog |
| `ref:2d9d0ff0f7` | bash | Restored the .NET loader (53760B, PE32 .NET) and the native payload (537600B, PE32 GUI) |
| `ref:872963178b` | PE structure parsing | .NET loader structure: PE32 DLL, 1 imported DLL, entry RVA 0xe5ee |
| `ref:458d80c849` | PE structure parsing | Native payload structure: PE32 GUI, 5 sections, entry RVA 0x3ec04, with TLS/resources/relocations |
| `ref:f421510179` | Import table parsing | Import surface: keyboard hook, clipboard, GDI/GDI+ screenshot, waveIn recording, WinINet/urlmon, registry, process/thread operations |
| `ev-000004` | String extraction | Native payload strings: Remcos banner, BreakingSecurity.net, browser paths, Run keys, UAC bypass, self-deletion scripts |
| `ref:69b8ccd5cb` | bash | String-region details: Remcos v / 7.3.1 Pro / BreakingSecurity.net / RemcosMsgWindowClass / SETTINGS / watchdog |
| `ref:86b098058c` | bash | UTF-16 strings: browser user data directories, Login Data/Cookies/logins.json, ip-api query address |
| `ref:06724a1433` | bash | UTF-16 strings: UAC CLSID, Run keys, h.vbs/update.vbs, sysinfo, screen/audio filename templates |
| `ref:ef90681e2d` | bash | Resource directory: RCDATA name SETTINGS, RVA 0x8a5cc, size 1235 |
| `ref:e2c4784e2c` | addr.translate | SETTINGS string off 0x75354 -> RVA 0x76754 (.rdata) |
| `ref:96b1d853b8` | dyn.run | Safe emulation: FindResourceA("SETTINGS",0xa)/LoadResource/LockResource/SizeofResource=0x4d3, then enters config parsing; no network events |
| `ev-000005` | Crypto constant identification | SHA-256 round constants identified in the native payload (for integrity checking) |
| `ref:024bf496b4` | bash | .NET loader strings: MACHINEE, WHORE, LAUNCHER, nativeEntry, nativeSizeOfCode, shellcode, targetPath |

</details>

---

_The sample in this report is not public; IOCs are defanged; for security research only._
