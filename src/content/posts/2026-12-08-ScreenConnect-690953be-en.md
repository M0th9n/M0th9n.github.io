---
title: "Malware Sample Analysis: ScreenConnect (PE · exe · 690953be)"
listTitle: "ScreenConnect · 690953be"
published: 2026-12-08
draft: false
description: "Malicious (high confidence): ScreenConnect · rat/backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ScreenConnect", "rat", "backdoor", "PE"]
family: "ScreenConnect"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-08-ScreenConnect-690953be"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ScreenConnect** · Confidence **High**
> 
> Aliases: ConnectWise Control, ConnectWise ScreenConnect, ScreenConnect Client
> 
> The file is a ConnectWise-signed ScreenConnect client installer, but its embedded MSI has been preconfigured with the attacker-controlled cloud relay instance-ggupz6-relay[.]screenconnect[.]com:443 and Access/Guest visitor access parameters, and it installs a LocalSystem auto-start service, registers a logon credential provider and an LSA authentication package, thereby establishing a persistent, hidden control channel on the target host that can remotely take over the logon screen. The valid signature only shows the installer's origin has not been tampered with; it does not negate its use for unauthorized remote control.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ScreenConnect** · aliases ConnectWise Control, ConnectWise ScreenConnect, ScreenConnect Client |
| Confidence | **High** |
| Behavior class | rat · backdoor |
| Difficulty | medium |
| First seen | 2026-12-07 02:41:03 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Run remote-control installer</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Expand relay config in memory</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Observed</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Register auto-start remote service</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Register logon credential provider</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Register custom URL protocol</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1546</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a` |
| MD5 | _Not recorded_ |
| Size | 12,846,648 bytes (12.3 MB) |
| Type | PE · `exe` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T180D61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| Compile time | 2022-11-18 20:10:20 UTC |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 7.81 (`.rsrc`) · **high entropy** |
| PDB path | `C:\Users\jmorgan\Source\cwcontrol\Custom\DotNetRunner\Release\DotNetRunner.pdb` |

## Behavioral Analysis

**7** behaviors in total, each backed by evidence; **5** are statically available and **2** were obtained through dynamic analysis.

### 1. Run remote-control installer

`T1204.002` · Confidence **High** · Dynamic

The sample runs as ScreenConnect Client Setup 26.7.9.9792; the process loads the .NET CLR and expands the embedded MSI and configuration in memory.

> **Evidence**: dynamic events: process pid 2140 born at 00:29:07 (parent powershell.exe); memory forensics dumped clr.dll from the process; process memory dump hit relay configuration strings.
> 
> **Source**: `watch_timeline.json` · `etw/etw_events.jsonl` · `ev-000007`

### 2. Expand relay configuration in memory

`T1071.001` · Confidence **High** · Dynamic

At runtime, instance-ggupz6-relay[.]screenconnect[.]com, ScreenConnect Client (c29869d54ba9cfa4), and the Remote Control field appear in process memory, indicating the installer parsed the embedded MSI's relay and service configuration in-process.

> **Evidence**: memory dumps `monitor-det/2140/t0/early.t0.dmp` and sample.t0.dmp both hit the domain, service name, and Remote Control; the same values appear on the static side in the embedded MSI's Property/config files.
> 
> **Source**: `monitor-det/2140/t0/early.t0.dmp` · `ev-000053` · `ev-000007`

### 3. Register auto-start remote-control service

`T1543.003` · Confidence **High** · Static

The MSI's ServiceInstall registers an auto-start service named ScreenConnect Client (c29869d54ba9cfa4) under LocalSystem, with display name Remote Control and the relay access parameters as launch arguments, keeping the client reaching out continuously after boot.

> **Evidence**: MSI ServiceInstall table: ServiceInstall=[SERVICE_NAME], ServiceType=16, StartType=2, ErrorControl=1, DisplayName=Remote Control; ServiceControl event value 163.
> 
> **Source**: `ev-000053`

### 4. Register logon credential provider

`T1556` · Confidence **High** · Static

Writes the Credential Provider CLSID and appends ScreenConnect.WindowsAuthenticationPackage.dll to the LSA Authentication Packages, allowing the remote side to take over the session at the logon/lock screen and receive user credentials.

> **Evidence**: MSI Registry table: HKLM\SYSTEM\CurrentControlSet\Control\Lsa Authentication Packages and HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}.
> 
> **Source**: `ev-000053`

### 5. Register custom URL protocol

`T1546` · Confidence **High** · Static

Registers the HKCR\sc-c29869d54ba9cfa4 protocol handler pointing to ScreenConnect.WindowsClient.exe, providing an entry point for control sessions to launch the local client.

> **Evidence**: MSI Registry table Root=0: [URL_SCHEME]\shell\open\command = "[INSTALLLOCATION]ScreenConnect.WindowsClient.exe" "%1".
> 
> **Source**: `ev-000053`

### 6. Drop remote-control components

`T1105` · Confidence **High** · Static

The installer package carries ScreenConnect.ClientService.exe, WindowsClient.exe, FileManager.exe, BackstageShell.exe, and the credential/authentication DLLs; once installed it provides file transfer, backstage sessions, and logon-screen control capabilities.

> **Evidence**: MSI File table: ScreenConnect.ClientService.exe(95,288), WindowsClient.exe(705,592), FileManager.exe(93,752), BackstageShell.exe(73,272), CredentialProvider.dll(857,656), AuthenticationPackage.dll(260,168).
> 
> **Source**: `ev-000053`

### 7. Preset guest access parameters

`T1133` · Confidence **High** · Static

The launch parameters are e=Access&y=Guest&k=<RSA key>, meaning the client connects to the specified relay in guest/access mode, so the operator can establish a control channel without any interaction on the target side.

> **Evidence**: MSI Property's SERVICE_CLIENT_LAUNCH_PARAMETERS and ClientLaunchParametersConstraint config values are exactly identical.
> 
> **Source**: `ev-000053` · `ev-000050`


## IOCs (defanged)

### Network

> Rating note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamically observed" column marks whether they have been verified in a controlled environment.

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| other | `hxxps://instance-ggupz6-relay[.]screenconnect[.]com:443` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Auto-rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for investigation reference only.

**Drop paths**

- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.ClientService.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsClient.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsFileManager.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsBackstageShell.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsCredentialProvider.dll` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsAuthenticationPackage.dll` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` — Authentication Packages appends ScreenConnect.WindowsAuthenticationPackage.dll (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}` (high confidence)
- `HKCR\sc-c29869d54ba9cfa4` — URL protocol handler points to ScreenConnect.WindowsClient.exe (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (c29869d54ba9cfa4)` (high confidence)

**Services**

- `ScreenConnect Client (c29869d54ba9cfa4)`, display name Remote Control, LocalSystem, auto-start (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-ggupz6-relay[.]screenconnect[.]com` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `?e=Access&y=Guest&h=instance-ggupz6-relay[.]screenconnect[.]com&p=443&k=<RSA key blob>` | Yes | Static |
| `service_name` | `ScreenConnect Client (c29869d54ba9cfa4)` | Yes | Static |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)` | Yes | Static |
| `product_code` | `{9B7D127D-49CB-90AC-3E84-180240609F58}` | No | Static |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-B5D6-67B649634726}` | No | Static |
| `encryption_algo` | `RSA (k= parameter is a .NET RSA key blob; Base64 decoding starts with RSA1)` | No | Static |
| `relay_instance` | `instance-ggupz6` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: block or closely monitor `hxxps://instance-ggupz6-relay[.]screenconnect[.]com:443` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writes of `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\`, `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.ClientService.exe`, `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsClient.exe` and their parent-process chains, to determine whether they are sample drop or persistence locations.
- **Persistence checks**: check registry `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (Authentication Packages appends ScreenConnect.WindowsAuthenticationPackage.dll), `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}`; service `ScreenConnect Client (c29869d54ba9cfa4)`, display name Remote Control, LocalSystem, auto-start, and compare against the host's service/scheduled-task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not call it a custom trojan or memory injector: the outer installer has a valid ConnectWise, LLC digital signature and the file itself is the official ScreenConnect client installer package; the maliciousness comes from the preconfigured relay and access parameters.
- Do not claim browser credentials or user files were stolen: the package contains a credential provider and file management components, but this analysis observed no actual credential collection, file upload, or data exfiltration.
- Do not claim a C2 session was established or a service was dropped: within the dynamic window only the installer process starting and configuration expansion in memory were observed; no relay connection, msiexec child process, or service creation was observed.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `c030e711ae4f6c46c848e4fd6e41cc8290586319044bc3a7a1fc3985acf5d0c9`) |

**Limitations and pending verification**

1. Within the dynamic window the installer remained in the bootstrapping/UI stage; no msiexec child process, service creation, or connection to instance-ggupz6-relay[.]screenconnect[.]com:443 was observed; the C2 never got a session, so c2 remains static and pending_dynamic_verify=true.
2. The relay domain belongs to a ScreenConnect cloud instance and the sample alone cannot determine instance ownership; whether it has been taken over by the vendor or law enforcement is unknown.
3. No mutex was extracted from the installer package or MSI, so host_iocs.mutex is empty.
4. k= is an encrypted client key blob; its session key was not further decrypted, nor was the key exchange with the relay verified.

## Evidence Index

<details>
<summary>Expand 10 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hashes and fingerprints | sha256/md5/sha1 and file size; sha256=690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a |
| `ev-000002` | Hashes and fingerprints | imphash=cd305a01d034d1a4ac62cbed1ae36be7 |
| `ev-000007` | scan.entropy | .rsrc 12,763,136 bytes, entropy 7.808, suggesting embedded compressed/encrypted payload |
| `ev-000050` | String extraction | 34,592 ASCII / 3,173 UTF-16 strings, including ScreenConnect, WiX, credential provider, and service-related strings |
| `ev-000053` | Scripted forensics | Resource parsing and embedded MSI extraction: product name, service name, relay address, registry entries, component inventory, and signing subject |
| `watch_timeline.json` | Dynamic analysis platform | pid 2140 born at 00:29:07 and targeted-dumped; 18 memory dump files in total |
| `etw/etw_events.jsonl` | Dynamic analysis platform | Process events: command line, parent process powershell.exe, SHA256/IMPHASH |
| `monitor-det/2140/t0/early.t0.dmp` | Dynamic analysis platform | Process memory dump hit the relay domain, service name, and Remote Control field |
| `telemetry:690953be` | Dynamic telemetry | Dynamic telemetry recorded: monitoring component process/file events 125; ETW short-lived process events 1; filtered tool/system noise 24 |
| `etw:690953be:2140` | Process event monitoring | Short-lived process event: 690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a.exe (pid 2140; MD5=620D51FA0C1E69994E70B74152FEF904,SHA256=690953BE4E0D3D3F740E4334DE8E0CA26B0290DDBA965AA8A6A0AD02E910194A,IMPHASH=9771EE6344923FA220489AB01239BDFD) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
