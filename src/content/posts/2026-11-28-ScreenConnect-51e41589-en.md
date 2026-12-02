---
title: "Malware Sample Analysis: ScreenConnect (PE · exe · 51e41589)"
published: 2026-11-28
draft: false
description: "Malicious (high confidence): ScreenConnect · rat/backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ScreenConnect","rat","backdoor","PE"]
family: "ScreenConnect"
behaviors: ["rat","backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-ScreenConnect-51e41589"
---

> [!WARNING]
> **Verdict: malicious** · Family **ScreenConnect** (unconfirmed) · Confidence **high**
> 
> Aliases: ConnectWise Control, ScreenConnect Client, CW Control
> 
> This PE is the ConnectWise ScreenConnect client installer (native bootstrap + WiX Burn payload + .NET installation logic). The embedded MSI hardcodes an external relay instance instance-fnyldj-relay[.]screenconnect[.]com:443 and an RSA-2048 session public key, installs a LocalSystem auto-start service, appends an authentication package to the LSA Authentication Packages, registers a logon-UI credential provider, and writes a SafeBoot network-start persistence entry, while also dropping the Backstage remote shell and file manager. The static evidence chain is complete, and the dynamic sandbox confirms it executes as .NET managed code and expands its payload; it has backdoor-level persistence and remote control capability and is judged a malicious RAT.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ScreenConnect** · aliases ConnectWise Control, ScreenConnect Client, CW Control · _unconfirmed_ |
| Confidence | **High** |
| Behavior class | rat · backdoor |
| Difficulty | medium |
| First seen | 2026-11-26 00:05:39 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/51e415890f475087fc6bbe5ffa442b4cc01441d5fbb76f857bf05d200c5b2d71/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Load CLR to run install logic</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Expand high-entropy payload</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Hardcoded external relay</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Install auto-start RAT service</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Inject LSA auth package</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `51e415890f475087fc6bbe5ffa442b4cc01441d5fbb76f857bf05d200c5b2d71` |
| MD5 | _Not recorded_ |
| Size | 12,846,648 bytes (12.3 MB) |
| Type | PE · `exe` |

## Behavioral Analysis

**10** behaviors in total, each backed by evidence; **8** are statically available and **2** were obtained through dynamic analysis.

### 1. Loading CLR to execute install logic

`T1027.009` · Confidence **High** · Dynamic

After the installer starts it loads the .NET CLR and runs the ScreenConnect install/bootstrap logic as managed code; the process grows from 28.8MB to about 127MB.

> **Evidence**: Dynamic sandbox ETW: pid 992 started at 00:30:47, parent process powershell.exe; monitoring component shows is_managed=1, loaded C:\Windows\Microsoft.NET\Framework\v4.0.30319\clr.dll (module base 6dc60000), two successful dumps at t0/t3.
> 
> **Source**: `ref:721becb57e` · `ev-000055`

### 2. Expanding the high-entropy embedded payload

`T1027.002` · Confidence **Medium** · Dynamic

From the high-entropy (7.808) payload in .rsrc it unpacks the WiX Burn container and MSI/CAB and completes expansion in process memory for the subsequent installation.

> **Evidence**: scan_triage: .rsrc entropy 7.808 (off 73728); dynamic dumps early.t0 28.8MB→sample.t3 127MB, monitoring component dumped .NET module 6dc60000.
> 
> **Source**: `ev-000007` · `ev-000055`

### 3. Hardcoded external relay

`T1071.001` · Confidence **High** · Static

The embedded configuration hardcodes the external relay instance instance-fnyldj-relay[.]screenconnect[.]com:443, using the e=Access&y=Guest access mode and an RSA-2048 public key to establish the remote control channel.

> **Evidence**: MSI Property table SERVICE_CLIENT_LAUNCH_PARAMETERS = ?e=Access&y=Guest&h=instance-fnyldj-relay[.]screenconnect[.]com&p=443&k=<RSA-2048>&t=GO90%22; the file also contains a ClientLaunchParametersConstraint configuration.
> 
> **Source**: `ev-000053` · `ev-000009`

### 4. Installing an auto-start remote-control service

`T1543.003` · Confidence **High** · Static

Installs a LocalSystem service named ScreenConnect Client (49194c22d372eb05) through MSI ServiceInstall, StartType=2 (automatic), and configures automatic restart on failure.

> **Evidence**: MSI ServiceInstall: ServiceType=16, StartType=2, LoadOrderGroup=Remote Control, Arguments=[SERVICE_CLIENT_LAUNCH_PARAMETERS]; ServiceConfig failure actions restart/restart/none.
> 
> **Source**: `ev-000053`

### 5. Injecting an LSA authentication package

`T1556` · Confidence **High** · Static

Appends ScreenConnect.WindowsAuthenticationPackage.dll to the Authentication Packages of HKLM SYSTEM\CurrentControlSet\Control\Lsa, intervening in the system logon authentication flow.

> **Evidence**: MSI Registry table: Root=2, Key=SYSTEM\CurrentControlSet\Control\Lsa, Name=Authentication Packages, Value=[~][#ScreenConnect.WindowsAuthenticationPackage.dll].
> 
> **Source**: `ev-000053`

### 6. Registering a credential provider

`T1556` · Confidence **High** · Static

Registers CLSID {6FF59A85-BC37-4CD4-1022-4151D2CC304D} and the Credential Providers entry, loading ScreenConnect.WindowsCredentialProvider.dll (including an ARM64 version).

> **Evidence**: MSI Registry table: CLSID\[CREDENTIAL_PROVIDER_CLASS_ID]\InprocServer32 → [#ScreenConnect.WindowsCredentialProvider.dll], ThreadingModel=Apartment; Authentication\Credential Providers key of the same name.
> 
> **Source**: `ev-000053`

### 7. Writing Safe Mode persistence

`T1112` · Confidence **High** · Static

Registers the service under the SafeBoot Network subkey so it can still start with the system in Safe Mode.

> **Evidence**: MSI Registry table: Root=2, Key=System\CurrentControlSet\Control\SafeBoot\Network\[SERVICE_NAME], Value=Service.
> 
> **Source**: `ev-000053`

### 8. Registering a URL protocol handler

`T1112` · Confidence **High** · Static

Registers the sc-49194c22d372eb05 URL scheme pointing to ScreenConnect.WindowsClient.exe, so a link can directly wake the client.

> **Evidence**: MSI Property URL_SCHEME=sc-49194c22d372eb05; Registry table URL Protocol, shell\open\command=[INSTALLLOCATION]ScreenConnect.WindowsClient.exe "%1".
> 
> **Source**: `ev-000053`

### 9. Dropping the Backstage remote shell

`T1059.003` · Confidence **Medium** · Static

Drops ScreenConnect.WindowsBackstageShell.exe and WindowsFileManager.exe, giving the operator a remote command shell and file management capability.

> **Evidence**: MSI File table contains ScreenConnect.WindowsBackstageShell.exe, ScreenConnect.WindowsFileManager.exe; ScreenConnect.Windows.dll strings contain cmd.exe, WindowsPowershell\v1.0\powershell.exe.
> 
> **Source**: `ev-000053` · `ev-000050`

### 10. Abusing a vendor signature for disguise

`T1036` · Confidence **High** · Static

The outer installer is signed with a DigiCert code-signing certificate for ConnectWise, LLC and presents official ScreenConnect Client Setup version information, lowering the alertness of security products and users.

> **Evidence**: Security directory PKCS#7 signing subject C=US, ST=Florida, L=Tampa, O=ConnectWise, LLC, CN=ConnectWise, LLC; version resource FileDescription=ScreenConnect Client Setup, FileVersion=26.7.9.9792.
> 
> **Source**: `ev-000054`


## IOC (Defanged)

### Network

:::caution
**Pending dynamic verification**: the above address comes from static analysis; no successful connection or session was observed under the isolated analysis network, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://instance-fnyldj-relay[.]screenconnect[.]com` | 443 | c2 | static | ⏳ not observed |

### Host

**Drop paths**

- `%ProgramFiles%\ScreenConnect Client (49194c22d372eb05)\ScreenConnect.ClientService.exe`
- `%ProgramFiles%\ScreenConnect Client (49194c22d372eb05)\ScreenConnect.WindowsClient.exe`
- `%ProgramFiles%\ScreenConnect Client (49194c22d372eb05)\ScreenConnect.WindowsBackstageShell.exe`
- `%ProgramFiles%\ScreenConnect Client (49194c22d372eb05)\ScreenConnect.WindowsFileManager.exe`

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa (Authentication Packages += ScreenConnect.WindowsAuthenticationPackage.dll)`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-1022-4151D2CC304D}`
- `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-1022-4151D2CC304D}\InprocServer32`
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (49194c22d372eb05)`
- `HKCR\sc-49194c22d372eb05`

**Services**

- `ScreenConnect Client (49194c22d372eb05)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-fnyldj-relay[.]screenconnect[.]com` | yes | static |
| `c2_port` | `443` | yes | static |
| `c2_uri` | `?e=Access&y=Guest&h=instance-fnyldj-relay[.]screenconnect[.]com&p=443&k=BgIAAACkAABSU0ExAAgAAAEAAQChq7zlyUBUTUvO9efCDjnmixniwYJfryrkmzQqHtdDTtyoX%2fccdh3%2fPpVaTy4Uhz9e9%2b8ELXPY0jYSzphpGAfFCAqBV%2bFCejFLT2gdejKgGBI5kz%2f0zXjS%2fMD5lzpPdJQh0usGJMaDCOs%2fuXc2RKv4oKmBr3Lmg%2bSp5UcWNiAdYhTxzBcdSWoF0fCKfOrQ6417FOpLyjYbcl8Vznvt0evbosSICSTACXMS0GmW4WBsiDDE3Am3bV6SVyoUFQyMGdV%2fu%2fIfvRzkow00%2fvlxAzw%2fBneIvZDv89ubF%2bwfQwwur0pmOBy9ovUi9LPcyU80swO45gUwQCar0F93NGdSoDPQ&t=GO90%22` | yes | static |
| `instance_id` | `49194c22d372eb05` | yes | static |
| `service_name` | `ScreenConnect Client (49194c22d372eb05)` | yes | static |
| `install_path` | `%ProgramFiles%\ScreenConnect Client (49194c22d372eb05)` | yes | static |
| `url_scheme` | `sc-49194c22d372eb05` | no | static |
| `product_code` | `{B63DEB50-D872-14C5-F5A0-B1EE864D7D39}` | yes | static |
| `encryption_algo` | `RSA-2048 public key exchange (k= is a CAPI PUBLICKEYBLOB)` | no | static |

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- The sample cannot be judged benign merely from the valid ConnectWise code signature: the signature only proves the installer was built by the vendor; the actual relay points to an external instance-fnyldj instance, which is abuse of a legitimate remote management tool.
- It cannot be claimed that this dynamic run completed service installation or called back to C2: no service creation, child process or network session to the relay was observed within the analysis window; C2 reachability still awaits verification.
- The 10 clr.dll patches reported by the monitoring component cannot be treated as malicious injection: these are normal code rewrites by the .NET JIT/runtime.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `514838efcbb89729bb793687d3b58899006b726b9f37fe50b3b459b3a8728d9b`) |

**Limitations and pending verification**

1. The dynamic sandbox ran for about 3 minutes with no arguments and no interaction: the installer did not reach the service installation stage, and no service creation, child process or network connection to the relay was observed, so post-install behavior and C2 reachability were not dynamically verified.
2. The C2 address and installation parameters come from static parsing of the embedded MSI (recoverability=static); there was no controlled emulation service/network monitoring session, pending_dynamic_verify=true.
3. The ConnectWise signature on the outer installer is genuine and valid; the signature cannot prove instance ownership or intent, nor can it distinguish a normal customer instance from an attacker instance.
4. The monitoring component reports 10 patches in clr.dll, which are .NET JIT runtime rewrites and cannot be used to conclude a malicious hook or injection.
5. The tail of the dynamic artifact archive is incomplete; some stage2 files (ServiceExeWithService, Client.en-US.resources) are truncated during unpacking, but this does not affect MSI table and configuration parsing.

## Evidence Index

<details>
<summary>Expand 9 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | sha256/md5/sha1/imphash and file size 12,846,648 |
| `ev-000004` | scan.entropy | .text/.rdata/.data entropy normal, .rsrc entropy 7.808 high |
| `ev-000053` | Scripted forensics | Extracted and parsed the embedded MSI: relay/service/install dir/LSA/credential provider/URL scheme |
| `ev-000054` | Scripted forensics | Authenticode signer ConnectWise, LLC; version info ScreenConnect Client Setup 26.7.9.9792 |
| `ev-000055` | Scripted forensics | Dynamic sandbox detonation: pid 992, managed process, CLR loading, two memory dumps, no install/callback observed |
| `ref:721becb57e` | Dynamic analysis platform | watch timeline: pid 992 dump, 18 dump files, hollows scan, rolled back |
| `ref:7044a70a07` | dyn.run | Speakeasy emulation: startup phase LoadLibrary(mscoree)/CLRCreateInstance, stops at CLR |
| `ref:8de769acd8` | Import table parsing | Imports mscoree!CorBindToRuntimeEx and FindResourceW/LoadResource/SizeofResource/LoadLibraryW/GetProcAddress |
| `ref:cc8fbdc5bd` | PE structure parsing | PE32 GUI, 5 sections, .rsrc occupies 12.7MB, entry RVA 0x14AD |

</details>

---

_The sample in this report is not public; IOCs are defanged and for security research only._
