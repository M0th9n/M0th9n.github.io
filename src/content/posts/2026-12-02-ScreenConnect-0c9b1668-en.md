---
title: "Malware Sample Analysis: ScreenConnect (PE · exe · 0c9b1668)"
listTitle: "ScreenConnect · 0c9b1668"
published: 2026-12-02
draft: false
description: "Malicious (high confidence): ScreenConnect · rat · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ScreenConnect", "rat", "PE"]
family: "ScreenConnect"
behaviors: ["rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-02-ScreenConnect-0c9b1668"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ScreenConnect** (doubtful) · Confidence **High**
> 
> Aliases: ConnectWise Control, ScreenConnect Client, ScreenConnect RAT
> 
> The sample is the ConnectWise officially signed ScreenConnect Client Setup 26.7.9.9792, but the embedded client launch parameters pin the installed client to the private relay instance instance-vld7pl-relay[.]screenconnect[.]com:443 and carry that instance's 276-byte RSA access public key; the installer also contains the client service, Windows client, file manager, and logon credential provider components. This combination is a typical weaponized remote-control tool: the attacker uses a vendor-signed installer to gain AV evasion and unattended remote control. A genuine signature only proves the file was not tampered with; it does not mean the instance is used by legitimate operations.

## Quick Overview

| Item | Details |
|:--|:--|
| Family | **ScreenConnect** · aliases ConnectWise Control, ScreenConnect Client, ScreenConnect RAT · _doubtful_ |
| Confidence | **High** |
| Behavior class | rat |
| Difficulty | medium |
| First seen | 2026-12-02 10:44:03 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Embedded private relay config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Registers a system service</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Drops remote-control components</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Registers credential provider</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Loads CLR at runtime</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identifiers

| Item | Value |
|:--|:--|
| SHA-256 | `0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014` |
| MD5 | _Not recorded_ |
| Size | 12,846,648 bytes (12.3 MB) |
| Type | PE · `exe` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | _Not collected_ |
| Compile time | 2022-11-18 20:10:20 UTC |
| Digital signature | Contains signature table (unverified) |
| Highest section entropy | 7.81 (`.rsrc`) · **High entropy** |
| PDB path | `C:\Users\jmorgan\Source\cwcontrol\Custom\DotNetRunner\Release\DotNetRunner.pdb` |

## Behavior Analysis

**9** behaviors in total, each with attached evidence; **7** are statically available and **2** were obtained through dynamic analysis.

### 1. Embedded private relay configuration

`T1219` · Confidence **High** · Static

The SERVICE_CLIENT_LAUNCH_PARAMETERS in resources specify e=Access&y=Guest&h=instance-vld7pl-relay[.]screenconnect[.]com&p=443 and the k= access public key, unconditionally binding the installed client to this private instance; the same parameters appear again in ClientLaunchParametersConstraint of the plaintext configuration XML.

> **Evidence**: Launch parameter string at offset 0x5e3483 and configuration XML at 0xc3ab28; relay domain, port 443, and 276-byte public key (fd e8 3d d7..., sha256 8bdf3dbd...)
> 
> **Source**: `ref:9d5582ae58` · `ref:0704037f96` · `ref:6c68f8f730` · `ref:10a7393abc`

### 2. Registers a system service

`T1543.003` · Confidence **High** · Static

The installer contains ServiceInstall/ServiceConfig logic that registers ScreenConnect.ClientService.exe as the service "ScreenConnect Client (437b7d4536b1deec)" and records it under SYSTEM\CurrentControlSet\Control\SafeBoot\Network, so the remote-control service starts together with the network stack.

> **Evidence**: SafeBoot\Network\[SERVICE_NAME] string at offset 0x5e2e7a, service name at 0x5e3397, and the ProgramFilesFolder/TARGETDIR/ServiceConfig string table at 0x5e14e8
> 
> **Source**: `ref:917e4802e6` · `ref:0976821b5f`

### 3. Drops remote-control components

`T1219` · Confidence **High** · Static

Four CABs can be carved from the 10 MB resource payload, containing ScreenConnect.ClientService.dll, ScreenConnect.WindowsClient.exe, ScreenConnect.WindowsFileManager.exe, ScreenConnect.WindowsBackstageShell.exe and other 26.7.9.9792 remote-control components, which land under ProgramFilesFolder after installation.

> **Evidence**: Resource /10/SC_PAYLOAD starts at RVA 0x278878; CAB offsets 0x232f1c, 0x36f11c, 0x58c11c, 0x7a911c; unpacked module version 26.7.9.9792
> 
> **Source**: `ref:7dd1c45416` · `ref:6219d1a7ad` · `ref:e5e4322199`

### 4. Registers a credential provider

`T1556` · Confidence **Medium** · Static

The installer carries ScreenConnect.WindowsAuthenticationPackage.dll and the x64/ARM64 versions of WindowsCredentialProvider, and includes install actions that register into the Lsa "Authentication Packages", able to hook the remote-control logon credential provider into the system authentication flow.

> **Evidence**: "SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages[~][#ScreenConnect.WindowsAuthenticationPackage.dll]" at offset 0x5e2ee4; the same-named DLL and arm64 DLL inside the CAB
> 
> **Source**: `ref:917e4802e6` · `ref:6219d1a7ad`

### 5. Abuses official code signing

`T1553.002` · Confidence **High** · Static

The main program carries an Authenticode signature matching the file digest; the signer subject is CN=ConnectWise, LLC, with certificate validity 2026-02-20 to 2027-02-19; the installer can therefore leverage vendor reputation to bypass blocking policies that rely solely on signatures.

> **Evidence**: Security directory RVA 0xc3f000, length 5688; recomputed SHA-256 Authenticode digest 568923761e48... exactly matches the DigestInfo in the signature; certificate chain DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1
> 
> **Source**: `ref:dd80be33a1` · `ref:95b03232f2`

### 6. Loads CLR at runtime

`T1204.002` · Confidence **High** · Dynamic

In the sandbox the sample starts as a standalone process (pid 6316) and loads the v4.0.30319 CLR; memory scanning classifies it as a managed process; no child processes were spawned during the observation window.

> **Evidence**: Dynamic timeline: pid 6316 appears at 01:53:17; ETW process event includes command line and parent process powershell; memory scan is_managed=1 and dumps the clr.dll module
> 
> **Source**: `ref:b84bcfda8f` · `ref:3da1100bf6` · `ref:2b1d19aa17` · `ref:679db6677d`

### 7. Incomplete deployment and no outbound contact

`T1219` · Confidence **High** · Dynamic

Within the 150-second observation window, network monitoring recorded no DNS resolution or 443 connection for instance-vld7pl-relay, and system telemetry showed no ScreenConnect service installation or Run key changes; the sample stays resident as a GUI installer awaiting interaction and did not complete installation automatically.

> **Evidence**: Network logs show only system update/Edge/certificate validation domains, no relay domain; service and autostart diffs have no ScreenConnect entries; watch timeline has only one candidate process, no child processes
> 
> **Source**: `ref:a24ebdd3d8` · `ref:c126da75c4` · `ref:ebb276f913` · `ref:b84bcfda8f`

### 8. Launches remote-control client after install

`T1219` · Confidence **High** · Static

The install configuration includes LaunchApplication: ScreenConnect.WindowsClient.exe and the Rerun parameter [END_OF_INSTALL_CLIENT_LAUNCH_PARAMETERS], immediately starting the Windows remote-control client after installation completes.

> **Evidence**: MSI string table near offset 0x5e1400: LaunchApplication, ScreenConnect.WindowsClient.exe, Rerun, END_OF_INSTALL_CLIENT_LAUNCH_PARAMETERS
> 
> **Source**: `ref:917e4802e6`

### 9. Install path bound per instance

`T1219` · Confidence **High** · Static

The installer uses ProgramFilesFolder + product name "ScreenConnect Client (437b7d4536b1deec)" as the install directory and registers the URL protocol sc-437b7d4536b1deec with the same instance ID, allowing different instances to coexist on the same host.

> **Evidence**: ProgramFilesFolder/TARGETDIR at offset 0x5e14e8; product name at 0x5e33ad and sc-437b7d4536b1deec at 0x5e33ee
> 
> **Source**: `ref:0976821b5f` · `ref:917e4802e6`


## IOC (Defanged)

### Network

> Grading: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamically Observed" column marks whether they were verified in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above were obtained from static analysis; under the analysis environment's network isolation no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence Source | Dynamic Observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `instance-vld7pl-relay[.]screenconnect[.]com` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.ClientService.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.WindowsClient.exe` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (437b7d4536b1deec)` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (437b7d4536b1deec)` (high confidence)

**Services**

- `ScreenConnect Client (437b7d4536b1deec)` (high confidence)

### Configuration

| Key | Value | Required | Evidence Source |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-vld7pl-relay[.]screenconnect[.]com` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `instance_id` | `437b7d4536b1deec` | Yes | Static |
| `service_name` | `ScreenConnect Client (437b7d4536b1deec)` | Yes | Static |
| `url_scheme` | `sc-437b7d4536b1deec` | No | Static |
| `access_key_sha256` | `8bdf3dbd76a361ce6166e3dc894cc48d626234f92ef21921a33205f88ba5d46f` | Yes | Static |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\` | Yes | Static |
| `product_version` | `26.7.9.9792` | No | Static |
| `campaign_id` | `instance-vld7pl` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `instance-vld7pl-relay[.]screenconnect[.]com` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same targets.
- **Host side**: Investigate the creation/writes and parent-process chains of `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\`, `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.ClientService.exe`, `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.WindowsClient.exe` to confirm whether they are sample drop or persistence locations.
- **Persistence checks**: Check the registry keys `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (437b7d4536b1deec)`, `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (437b7d4536b1deec)`; the service `ScreenConnect Client (437b7d4536b1deec)`; and compare against the host's service/scheduled-task baseline.

> The above is a draft response recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **prone to misinterpretation**; please note them when citing this report.

- Do not treat ConnectWise's valid signature as security evidence: the signature only proves the file was built by the vendor and not tampered with; it cannot prove the relay instance belongs to a legitimate operator.
- Do not judge all ScreenConnect installers malicious merely because the relay domain belongs to screenconnect[.]com; the criteria in this case are a randomly named instance + embedded access public key + customized install parameters.
- This dynamic window observed no actual service registration, file drops, or relay session, so it cannot be claimed that the sample completed installation on the target machine or has established a link with the C2.
- No evidence supports ransomware, credential theft, or lateral movement capabilities; it should not be classified as ransomware/stealer — its core capability is remote control.
:::

## Analysis Method and Limitations

| Item | Details |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacked | No |

**Limitations and pending verification**

1. During dynamic analysis the installer requires GUI interaction and did not finish installing within the 150-second observation window; no service creation, file drops, or relay session were obtained; the C2 and install behavior remain static evidence, marked pending_dynamic_verify.
2. It is not possible to offline-verify the ownership, registration time, and operator of the instance-vld7pl instance; external intelligence or authorized queries are needed.
3. No mutex, campaign ID, or upstream payload of the delivery chain was obtained; stage2 was not fully unpacked, only the CAB components inside the installer were carved out.
4. The signing certificate is valid, indicating the sample is a customized installer from the vendor's build chain; this fact does not reduce the malicious-purpose determination but weakens signature-based detection.
5. The newly added services in telemetry are only the analysis facility's own network/monitoring components; no system services or autostart entries created by the sample were seen.

## Evidence Index

<details>
<summary>Expand 19 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:bbbc4eab41` | Sample triage | Hashes, entropy, import surface, and anomaly triage; .rsrc entropy 7.808, no packing signals |
| `ref:ae4c1e939f` | PE structure parsing | PE structure: I386 GUI, 5 sections, SECURITY directory present, resources 12.7 MB |
| `ref:d5b92a2a69` | Import table parsing | Imports mscoree!CorBindToRuntimeEx, KERNEL32 resource/CLR loading APIs, OLEAUT32 |
| `ref:a0e4817995` | String extraction | Extracted 17213 ASCII / 2832 UTF-16 strings; includes ScreenConnect components and install strings |
| `ref:64d8eb201c` | scan.strings/resource parsing | Version info ProductName=ScreenConnect, OriginalFilename=ScreenConnect.ClientSetup.exe, version 26.7.9.9792 |
| `ref:9d5582ae58` | Custom script | Extracted relay host, port 443, 276-byte RSA public key and its sha256 from embedded launch parameters |
| `ref:0704037f96` | Custom script | Read the ClientLaunchParametersConstraint configuration XML, confirmed the same relay/port/public key |
| `ref:95b03232f2` | Custom script | Recomputed the Authenticode digest and compared it with the signature DigestInfo; results match |
| `ref:dd80be33a1` | Custom script | Parsed the signature certificate chain: CN=ConnectWise, LLC, DigiCert code-signing CA, valid 2026-02-20 to 2027-02-19 |
| `ref:7dd1c45416` | Custom script | Carved ScreenConnect.Core/Windows/WindowsInstaller and bootstrapper assemblies by resource RVA |
| `ref:6219d1a7ad` | Custom script | Carved and expanded the CABs in the payload, obtaining ClientService/WindowsClient/FileManager/credential provider components |
| `ref:917e4802e6` | Custom script | Install string table: SafeBoot\Network service registration, Authentication Packages, LaunchApplication, ProgramFilesFolder |
| `ref:b84bcfda8f` | Dynamic analysis platform | Real dynamic: sample started as pid 6316; timeline, memory dumps and network/telemetry artifacts retrieved |
| `ref:3da1100bf6` | sandbox.watch/ETW | Process event: pid 6316, command line points to the sample, parent process powershell, hashes match the sample |
| `ref:2b1d19aa17` | sandbox.watch/memory scan | pid 6316 is_managed=1, loads clr.dll; no injection or replaced-image signs |
| `ref:a24ebdd3d8` | sandbox.watch/network log | No relay domain resolution or 443 connection in the observation window; only system update and certificate validation traffic |
| `ref:c126da75c4` | sandbox.watch/telemetry diff | Service and Run key diffs show no ScreenConnect entries; new entries are all analysis facility components |
| `telemetry:0c9b1668` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 121; ETW short-lived process events 1; filtered tool/system noise 20 |
| `etw:0c9b1668:6316` | Process event monitoring | Short-lived process event: 0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014.exe (pid 6316; MD5=DCEF917EA8D0125826EA54775573A11E,SHA256=0C9B16684AD6A2498FBAD199A9969D8FD40DE966DE42B0FA48CEF90CC0D34014,IMPHASH=9771EE6344923FA220489AB01239BDFD) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
