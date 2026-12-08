---
title: "Malware Sample Analysis: ScreenConnect / ConnectWise Control Abuse (other · msi · df994d71)"
listTitle: "ScreenConnect / ConnectWise Control 滥用 · df994d71"
published: 2026-12-07
draft: false
description: "Malicious (high confidence): ScreenConnect / ConnectWise Control Abuse · backdoor/rat · difficulty easy · dynamic sandbox + static decompilation"
tags: ["ScreenConnect / ConnectWise Control 滥用", "backdoor", "rat", "MSI"]
family: "ScreenConnect / ConnectWise Control 滥用"
behaviors: ["backdoor", "rat"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Installer dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-ScreenConnect-ConnectWise-Control-滥用-df994d71"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ScreenConnect / ConnectWise Control Abuse** (suspected) · Confidence **high**
> 
> Aliases: ConnectWise Control, ScreenConnect RMM, ScreenConnect Client
> 
> This MSI is a ScreenConnect (ConnectWise Control) client installer properly signed by ConnectWise, LLC, but pre-configured to connect to the attacker-controlled relay instance instance-q33q4b-relay[.]screenconnect[.]com:443, and during installation it creates a persistent service and registers an LSA authentication package and a logon credential provider. In the dynamic sandbox the silent installation succeeded, and after the service process started it continuously issued DNS queries and TCP 443 connections to that relay domain. This is a backdoor-style deployment that abuses legitimate RMM/remote-control software with a fixed connection to an attacker instance.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **ScreenConnect / ConnectWise Control Abuse** · aliases ConnectWise Control, ScreenConnect RMM, ScreenConnect Client · _suspected_ |
| Confidence | **High** |
| Behavior class | backdoor · rat |
| Difficulty | easy |
| First seen | 2026-12-07 02:40:55 |
| Analysis method | Installer dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/df994d71f2aee51da642cb0ca0edb92b3836b98f924abab73049dcc7854f261e/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Install persistent remote-control service</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Beacon to attacker relay</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Embedded attacker instance and key</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Register logon credential provider</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Inject LSA auth package</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `df994d71f2aee51da642cb0ca0edb92b3836b98f924abab73049dcc7854f261e` |
| MD5 | _Not recorded_ |
| Size | 10,244,096 bytes (9.8 MB) |
| Type | other · `msi` |
| TLSH | `T184A6232123FAC168F1B61B35D93965B56936BD12DA22C04F1364BE6E3C31F949A72333` |

## Behavioral Analysis

**8** behaviors in total, each backed by evidence; **6** are statically available and **2** were obtained through dynamic analysis.

### 1. Install persistent remote-control service

`T1543.003` · Confidence **high** · Dynamic

The MSI installed successfully in silent mode, wrote the service program under %ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\, and registered and started a local service named ScreenConnect Client (59a99a2aeb90ac80).

> **Evidence**: MSI install log: Executing op: ServiceInstall(Name=ScreenConnect Client (59a99a2aeb90ac80)...), followed by StartServices Return value 1; the memory scan recorded PID 7172 with image path C:\Program Files (x86)\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe
> 
> **Source**: `call:call_9c8541cdcc7c4a17852c5e1a` · `call:call_7dd58192a70e4ad88d4e17ea` · `ev-000027`

### 2. Beacon to attacker relay

`T1071.001` · Confidence **high** · Dynamic

After installation, the service process ScreenConnect.ClientService.exe (PID 7172) repeatedly resolved instance-q33q4b-relay[.]screenconnect[.]com and initiated TCP connections to 192.0.2[.]123:443, retrying continuously at intervals of seconds to tens of seconds.

> **Evidence**: Network monitoring log: from 06:20:26 multiple 'Received A request for domain instance-q33q4b-relay[.]screenconnect[.]com', accompanied by 'ScreenConnect.ClientService.exe (7172) requested TCP 192.0.2[.]123:443'; no complete TLS session response was recorded.
> 
> **Source**: `call:call_9c8541cdcc7c4a17852c5e1a` · `ev-000026`

### 3. Embedded attacker instance and key

`T1219` · Confidence **high** · Static

The installer's system.config hardcodes ClientLaunchParametersConstraint, fixing connections in Guest/Access mode to the specified relay host on port 443 and carrying the instance RSA public key, so it connects to that instance after installation without any user configuration.

> **Evidence**: In system.config <value>?h=instance-q33q4b-relay[.]screenconnect[.]com&amp;p=443&amp;k=BgIAAACkAABSU0Ex...</value>; the MSI Property table SERVICE_CLIENT_LAUNCH_PARAMETERS has the same value.
> 
> **Source**: `ev-000026` · `ev-000027`

### 4. Register logon credential provider

`T1556` · Confidence **high** · Static

The installation writes the InprocServer32 of CLSID {6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14} pointing to ScreenConnect.WindowsCredentialProvider.dll, and registers it with the system Credential Providers, allowing the remote-control component to load at the Windows logon screen.

> **Evidence**: MSI Registry table: CLSID\[CREDENTIAL_PROVIDER_CLASS_ID]\InprocServer32 = [#ScreenConnect.WindowsCredentialProvider.dll]; Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\[CREDENTIAL_PROVIDER_CLASS_ID].
> 
> **Source**: `ev-000027` · `call:call_7f39964a9772412085a4c5e7`

### 5. Inject LSA auth package

`T1556` · Confidence **high** · Static

The installation appends ScreenConnect.WindowsAuthenticationPackage.dll to the Authentication Packages of HKLM\SYSTEM\CurrentControlSet\Control\Lsa, bringing that DLL into the LSA authentication flow.

> **Evidence**: MSI Registry table: Root 2, Key=SYSTEM\CurrentControlSet\Control\Lsa, Name=Authentication Packages, Value=[~][#ScreenConnect.WindowsAuthenticationPackage.dll].
> 
> **Source**: `ev-000027`

### 6. Register safe mode service

`T1112` · Confidence **high** · Static

During installation, a service key of the same name is written under HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network, so the remote-control service is still loaded in Safe Mode with Networking.

> **Evidence**: MSI Registry table: Root 2, Key=System\CurrentControlSet\Control\SafeBoot\Network\[SERVICE_NAME], Name=(default), Value=Service.
> 
> **Source**: `ev-000027`

### 7. Load remote shell components

`T1219` · Confidence **high** · Static

The installer carries ScreenConnect.WindowsBackstageShell.exe and ScreenConnect.WindowsFileManager.exe, corresponding to remote interactive command execution and file management capabilities, which can be delivered and used by the relay instance.

> **Evidence**: MSI File table: BackstageShellFiles/ScreenConnect.WindowsBackstageShell.exe (73272 bytes), FileManagerFiles/ScreenConnect.WindowsFileManager.exe (93752 bytes), both unpacked to disk.
> 
> **Source**: `ev-000027` · `call:call_7f39964a9772412085a4c5e7`

### 8. Register URL protocol handler

`T1547.001` · Confidence **medium** · Static

During installation, the sc-59a99a2aeb90ac80 URL protocol is registered, with the open command pointing to ScreenConnect.WindowsClient.exe, so external sc- links can directly launch that client.

> **Evidence**: MSI Registry table: Root 0, Key=[URL_SCHEME]\shell\open\command = "[INSTALLLOCATION]ScreenConnect.WindowsClient.exe" "%1"; Property URL_SCHEME=sc-59a99a2aeb90ac80.
> 
> **Source**: `ev-000027`


## IOC (Defanged)

### Network

> Rating basis: all network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic Observation" column indicates whether verification has been performed in a controlled environment.

:::caution
**Pending dynamic verification**: the above addresses were obtained from static analysis; under the isolated analysis network no successful connection or session was observed, and the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `instance-q33q4b-relay[.]screenconnect[.]com` | 443 | c2 | Static | ⏳ Not observed |

### Host

> Automatic rating: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected paths/environment-dependent, for investigation reference only.

**Dropped paths**

- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.dll` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsClient.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsBackstageShell.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsFileManager.exe` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (59a99a2aeb90ac80)` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages` (high confidence)
- `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14}\InprocServer32` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14}` (high confidence)
- `HKCR\sc-59a99a2aeb90ac80\shell\open\command` (high confidence)

**Services**

- `ScreenConnect Client (59a99a2aeb90ac80)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-q33q4b-relay[.]screenconnect[.]com` | Yes | Static |
| `c2_port` | `443` | Yes | Static |
| `c2_uri` | `?e=Access&y=Guest&h=instance-q33q4b-relay[.]screenconnect[.]com&p=443` | Yes | Static |
| `relay_public_key` | `BgIAAACkAABSU0ExAAgAAAEAAQA10A/Nz5R8brw+vXd5gLg26bBtz6X0QDX5JJSEZy2rB5XCzaLd2uQOUqNlW+DgfReIvWmcBrD88TMUX0zmkUnCzOzCGyZXZTzC0Si+b3pMtRXhhoisjTxMvhWiBCEF7doUWe4q+b64rt0xN3nYuG84xHKWXP7jZBT4/JuO+S48U16bQk1GtbtpqT3C9SyR0s+TzMmD7lsVpnnmGA5k/cQ/XL85l/ohSvjQc0nMmL/Wd6pQBtZsWKIlfyXWwRMRzCy+adCbwhh4nvOj0r2Dja38zb0JMXw55VRGMsmfCTcHvK8Ze5WlWV2sajdUDCkvd9xb1bNxdaidde6uWQE884O7` | Yes | Static |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\` | Yes | Static |
| `service_name` | `ScreenConnect Client (59a99a2aeb90ac80)` | Yes | Static |
| `instance_id` | `59a99a2aeb90ac80` | Yes | Static |
| `session_guid` | `04074e5f-82aa-4bca-bafb-6e2baf8eee20` | No | Dynamic |
| `product_code` | `{83E4C100-5293-E4D1-DCE1-5B7984D55DCE}` | Yes | Static |
| `url_scheme` | `sc-59a99a2aeb90ac80` | No | Static |

## Detection and Mitigation Recommendations

- **Network side**: Block or closely monitor `instance-q33q4b-relay[.]screenconnect[.]com` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: Investigate the creation/writes and parent process chains of `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\`, `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe`, `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.dll`, to determine whether they are sample drop or persistence locations.
- **Persistence investigation**: Check the registry `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (59a99a2aeb90ac80)`, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`; the service `ScreenConnect Client (59a99a2aeb90ac80)`, and compare against the host service/scheduled task baseline.

> The above is a draft response recommendation based on the evidence in this report; blocking/alerting rules must be validated in the target environment before deployment.

## What Not to Misjudge

:::important
The following conclusions are **easy to misjudge**; please note them when citing this report.

- Do not judge it as ransomware or a data destruction program: this analysis observed no file encryption, deletion, or ransom note behavior.
- Do not claim a complete C2 session was confirmed or remote control was performed: dynamically only DNS resolution and TCP 443 connection attempts were observed; no TLS session or relay-delivered commands were obtained.
- Do not call it a self-developed new malicious family: the sample itself is a legitimate ScreenConnect client signed by ConnectWise, LLC; the maliciousness comes from the attacker instance configuration and deployment method.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Installer dynamic analysis + static decompilation |
| Unpacking | No |

**Limitations and To Be Verified**

1. The dynamic sandbox only observed DNS queries and TCP 443 connection attempts, and did not capture a complete TLS handshake/application-layer response, so the C2 session was not proven; the c2 entry's recoverability is recorded as static and pending_dynamic_verify is retained.
2. Did not obtain follow-up modules, commands, or remote-control screens delivered by the relay; the remote Shell/file management capability is judged from the installed components, service startup, and product functionality.
3. The CAB embedded in the MSI uses LZX compression; static unpacking was done with an external extraction tool; the sample itself was not executed on the analysis host.
4. The credential provider and LSA authentication package were confirmed written to the registry by the installation tables and logs, but their actual runtime impact on the logon flow was not verified item by item.

## Evidence Index

<details>
<summary>Expand 6 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000025` | String extraction | Performed string extraction on the MSI, hitting the ConnectWise code-signing certificate chain and installation-table-related strings. |
| `ev-000026` | String extraction | Performed string extraction on the unpacked system.config, hitting the fixed relay instance, port 443, and RSA public key configuration. |
| `ev-000027` | evidence.record | Script parsed MSI tables, signatures, and CAB components, confirming product/service/registry/install paths and the signing subject. |
| `call:call_9c8541cdcc7c4a17852c5e1a` | Dynamic analysis platform | Dynamic detonation and observation: installation log, service startup, memory scan, and network monitoring records. |
| `call:call_7f39964a9772412085a4c5e7` | PE structure parsing | Parsed the unpacked service launcher PE, confirming a 32-bit Windows GUI program and the presence of a signature directory. |
| `telemetry:df994d71` | Dynamic telemetry | Dynamic telemetry recorded: new services 1 (ScreenConnect Client (59a99a2aeb90ac80)); certificates added to store 2; monitoring component registry events 11; monitoring component process/file events 131; system service events 1; filtered tool/system noise 40 |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
