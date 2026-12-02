---
title: "Malware Sample Analysis: ScreenConnect (other · msi · 559718ea)"
published: 2026-11-30
draft: false
description: "Malicious (high confidence): ScreenConnect · rat/backdoor · difficulty easy · dynamic sandbox + static decompilation"
tags: ["ScreenConnect","rat","backdoor","MSI"]
family: "ScreenConnect"
behaviors: ["rat","backdoor"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "installer dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-30-ScreenConnect-559718ea"
---

> [!WARNING]
> **Verdict: malicious** · family **ScreenConnect** · confidence **high**
> 
> Aliases: ConnectWise Control, ConnectWise ScreenConnect, ScreenConnect Client
> 
> This MSI silently installs the ScreenConnect remote-control client and hard-codes its configuration to connect to the external relay 212[.]189[.]40[.]6:8041; during installation it creates a LocalSystem service, registers an LSA authentication package and a credential provider, and writes a Safe Mode autostart entry, after which the service actually runs and repeatedly initiates TCP connections to that relay. The inner components are validly signed by ConnectWise, but the outer installer is unsigned and its deployment configuration is highly customized, consistent with a legitimate RMM tool being abused as a remote-access backdoor.

## Overview

| Item | Content |
|:--|:--|
| Family | **ScreenConnect** · aliases ConnectWise Control, ConnectWise ScreenConnect, ScreenConnect Client |
| Confidence | **high** |
| Behavior class | rat · backdoor |
| Difficulty | easy |
| First seen | 2026-11-27 20:48:39 |
| Analysis method | installer dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/559718ea89976c82b0992bee567d17a26d0584ba629b0c007cc300ed4a45a2dd/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Silent install of remote-control client</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Register LocalSystem service</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Register LSA auth package</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Install credential provider</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Configure Safe Mode autostart</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `559718ea89976c82b0992bee567d17a26d0584ba629b0c007cc300ed4a45a2dd` |
| MD5 | _not recorded_ |
| Size | 13,508,608 bytes (12.9 MB) |
| Type | other · `msi` |

## Behavior analysis

**9** behaviors in total, each backed by evidence; **2** were obtained statically and **7** through dynamic analysis.

### 1. Silent installation of the remote-control client

`T1219` · confidence **high** · dynamic

The MSI silently installs the ScreenConnect client to C:\Program Files (x86)\ScreenConnect Client (9ce560316d2f3b0e)\, and the installation log records Installation completed successfully.

> **Evidence**: dynamic installation log: Installation completed successfully; INSTALLLOCATION=C:\Program Files (x86)\ScreenConnect Client (9ce560316d2f3b0e)\
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 2. Registering the LocalSystem service

`T1543.003` · confidence **high** · dynamic

Creates and starts a LocalSystem service named ScreenConnect Client (9ce560316d2f3b0e), with ImagePath pointing to ScreenConnect.ClientService.exe and carrying the relay address and session parameters.

> **Evidence**: dynamic service table: display_name=ScreenConnect Client (9ce560316d2f3b0e), object_name=LocalSystem, ImagePath contains h=212.189.40[.]6&p=8041; installation log ServiceInstall/StartServices, and service process PID 8032 actually running.
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 3. Registering the LSA authentication package

`T1556` · confidence **high** · dynamic

Appends ScreenConnect.WindowsAuthenticationPackage.dll to the Authentication Packages value under HKLM\SYSTEM\CurrentControlSet\Control\Lsa, registering a custom LSA authentication package.

> **Evidence**: installation log RegAddValue Name=Authentication Packages; telemetry SetValue event, process msiexec.exe, target HKLM\System\CurrentControlSet\Control\Lsa\Authentication Packages.
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 4. Installing the credential provider

`T1556` · confidence **high** · dynamic

Registers CLSID {6FF59A85-BC37-4CD4-CF8B-658A0598D466} and the Credential Providers entry, installing ScreenConnect.WindowsCredentialProvider.dll.

> **Evidence**: installation log RegAddValue HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-...}\((Default)=ScreenConnect Client (...) Credential Provider; registry table CLSID\...\InprocServer32 points to that DLL.
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 5. Configuring Safe Mode autostart

`T1112` · confidence **high** · dynamic

Writes HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e), enabling the service to start in Safe Mode with networking.

> **Evidence**: installation log RegAddValue SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e)\((Default)=Service; telemetry SetValue event confirms the write.
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 6. Outbound connection to the fixed relay

`T1071.001` · confidence **high** · dynamic

Once running, ScreenConnect.ClientService.exe repeatedly initiates TCP connections to 212[.]189[.]40[.]6:8041, retrying multiple times within the dynamic window but never completing an application-layer session.

> **Evidence**: network monitoring record: ScreenConnect.ClientService.exe (8032) requested TCP 212.189.40[.]6:8041, recurring at 05:48:41, 05:48:57, 05:49:57, 05:50:57, 05:51:57 and other timestamps; no subsequent request/response session.
> 
> **Source**: `ref:8d1156d7ca`

### 7. Embedded remote session parameters

`T1219` · confidence **high** · static

The installer embeds ?e=Access&y=Guest&h=212[.]189[.]40[.]6&p=8041&k=<RSA public key> in system.config and MSI properties, locking the client into the relay's Access session.

> **Evidence**: the ClientLaunchParametersConstraint value in system.config; MSI Property SERVICE_CLIENT_LAUNCH_PARAMETERS; k is a CAPI PUBLICKEYBLOB (bType=6, aiKeyAlg=0xA400, magic RSA1).
> 
> **Source**: `ref:c294de4e89` · `ref:5ac80ac230`

### 8. Registering the URL protocol handler

`T1546` · confidence **high** · dynamic

Writes HKCR\sc-9ce560316d2f3b0e\shell\open\command so the custom URL scheme launches ScreenConnect.WindowsClient.exe.

> **Evidence**: installation log RegAddValue HKCR\sc-9ce560316d2f3b0e\shell\open\command = "...\ScreenConnect.WindowsClient.exe" "%1"; telemetry SetValue event confirms.
> 
> **Source**: `ref:8d1156d7ca` · `ref:5ac80ac230`

### 9. Deploying the full remote-control component set

`T1219` · confidence **high** · static

Installs 20 components with the package, including WindowsClient, BackstageShell, FileManager, the authentication package, and the credential provider, providing desktop control, file management, and logon-screen integration.

> **Evidence**: 20 records in the MSI File table (ScreenConnect.WindowsClient.exe, WindowsBackstageShell.exe, WindowsFileManager.exe, etc.); PE parsing of ServiceExeWithService imports CreateServiceW/StartServiceW/RegSetValueExW and other service and registry APIs.
> 
> **Source**: `ref:5ac80ac230` · `ref:a1f9833af5` · `ref:a01928bc56` · `ref:05bf56480c`


## IOCs (defanged)

### Network

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the network-isolated analysis environment, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `212[.]189[.]40[.]6:8041` | 8041 | c2 | static | ⏳ not observed |

### Host

**Dropped paths**

- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.ClientService.exe`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsClient.exe`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsAuthenticationPackage.dll`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsCredentialProvider.dll`

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (9ce560316d2f3b0e)`
- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa (Authentication Packages appended with ScreenConnect.WindowsAuthenticationPackage.dll)`
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e)`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-CF8B-658A0598D466}`
- `HKCR\sc-9ce560316d2f3b0e\shell\open\command`

**Service**

- `ScreenConnect Client (9ce560316d2f3b0e)`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `212[.]189[.]40[.]6` | yes | static |
| `c2_port` | `8041` | yes | static |
| `relay_endpoint` | `212[.]189[.]40[.]6:8041` | yes | static |
| `instance_id` | `9ce560316d2f3b0e` | yes | static |
| `product_name` | `ScreenConnect Client (9ce560316d2f3b0e)` | yes | static |
| `service_name` | `ScreenConnect Client (9ce560316d2f3b0e)` | yes | static |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\` | yes | static |
| `url_scheme` | `sc-9ce560316d2f3b0e` | no | static |
| `client_launch_parameters` | `?e=Access&y=Guest&h=212[.]189[.]40[.]6&p=8041&k=<RSA public key>` | yes | static |
| `encryption_algo` | `RSA (CAPI PUBLICKEYBLOB, CALG_RSA_KEYX, magic RSA1)` | no | static |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-CF8B-658A0598D466}` | no | static |
| `session_id` | `b5942770-3a2c-4789-9361-78e7ce4326ec` | no | dynamic |

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; please note this when citing this report.

- Do not claim that a complete C2 session was established with 212[.]189[.]40[.]6:8041 or that remote instructions were received; only TCP connection attempts were observed within the dynamic window, with no application-layer request/response.
- Do not classify it as ransomware, a stealer, a miner, or a generic downloader; the sample itself is the ScreenConnect remote-control client.
- Do not claim that the LSA authentication package or credential provider actually stole credentials in this analysis; only the components and their registration can be confirmed.
- Do not claim worm propagation, exploitation, or a secondary download-and-execute chain; the MSI only installs the built-in ScreenConnect components.
- Do not conclude it is a legitimate licensed deployment just because the inner binaries are signed by ConnectWise; the outer MSI is unsigned and the relay is a fixed external IP.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | installer dynamic analysis + static decompilation |
| Unpacking | no |

**Limitations and pending verification**

1. Within the dynamic window only TCP connection attempts to 212[.]189[.]40[.]6:8041 were observed; a complete TLS/application-layer request-response was not captured, so C2 session capability was not dynamically confirmed, and therefore c2 is marked static with pending_dynamic_verify=true.
2. No external threat-intelligence or IP ownership lookup was performed, so the ownership and historical reputation of 212[.]189[.]40[.]6, and whether it is a relay belonging to the victim organization, could not be confirmed.
3. The outer MSI is unsigned; the ConnectWise certificate chain of the inner exe/dll shows as partially trusted on this machine, so full certificate-chain and revocation-status verification could not be completed.
4. No actual credential theft, lateral movement, file exfiltration, or command execution was observed; the LSA authentication package and credential provider are only confirmed as registered, and their abuse capability is an inference from product functionality.
5. The session ID s=b5942770-3a2c-4789-9361-78e7ce4326ec appears only in the service ImagePath after installation; the static MSI properties contain no such value.

## Evidence index

<details>
<summary>Expand 8 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:5ac80ac230` | evidence.record | MSI table and CAB parsing: product/service/relay/registry/install path/inner component signatures and hashes |
| `ref:fc8c02def2` | string extraction | ScreenConnect component names and product identifier strings inside the MSI |
| `ref:c294de4e89` | string extraction | ClientLaunchParametersConstraint in system.config contains 212.189.40[.]6:8041 and the RSA public key |
| `ref:a1f9833af5` | PE structure parsing | ScreenConnect.ClientService.exe PE structure and signature data directory |
| `ref:a01928bc56` | import table parsing | service program imports CreateServiceW/StartServiceW/RegSetValueExW and other APIs |
| `ref:0f5b768806` | PE structure parsing | ScreenConnect.WindowsClient.exe PE structure (.NET, signature directory present) |
| `ref:05bf56480c` | string extraction | service program ASCII/UTF-16 strings and .NET runtime markers |
| `ref:8d1156d7ca` | dynamic analysis platform | dynamic detonation: successful installation, service running, registry writes, TCP connection attempts to 212.189.40[.]6:8041 |

</details>

---

_The sample in this report is not public; IOCs are defanged and provided for security research only._
