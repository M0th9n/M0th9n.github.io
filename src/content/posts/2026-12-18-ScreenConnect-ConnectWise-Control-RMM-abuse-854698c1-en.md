---
title: "Malware Sample Analysis: ScreenConnect (ConnectWise Control) RMM abuse (other · msi · 854698c1)"
listTitle: "ScreenConnect (ConnectWise Control) RMM abuse · 854698c1"
published: 2026-12-18
draft: false
description: "Malicious (high confidence): ScreenConnect (ConnectWise Control) RMM abuse · rat/backdoor/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["ScreenConnect (ConnectWise Control) RMM abuse", "rat", "backdoor", "implant", "MSI"]
family: "ScreenConnect (ConnectWise Control) RMM abuse"
behaviors: ["rat", "backdoor", "implant"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "Installer dynamic analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-18-ScreenConnect-ConnectWise-Control-RMM-abuse-854698c1"
---

> [!WARNING]
> **Verdict: Malicious** · Family **ScreenConnect (ConnectWise Control) RMM abuse** · Confidence **High**
> 
> Aliases: ScreenConnect RAT, ConnectWise Control, ConnectWise ScreenConnect
> 
> This MSI is a ScreenConnect/ConnectWise Control remote-control client installer (25.3.8.9294, instance ID ca378e6250540993) whose configuration is fixed to point at an overseas relay 18.163.97[.]136:8041 and connect in Access/Guest mode. In the dynamic sandbox it installed successfully, registered an auto-start service running as LocalSystem, launched the remote-control components, and wrote an LSA authentication package and credential provider; the service process repeatedly called out to that relay (the test network had no responsive peer, so no complete session was established). Legitimate RMM software configured as an unauthorized remote-access channel is judged malicious.

## At a glance

| Item | Content |
|:--|:--|
| Family | **ScreenConnect (ConnectWise Control) RMM abuse** · Aliases ScreenConnect RAT, ConnectWise Control, ConnectWise ScreenConnect |
| Confidence | **High** |
| Behavior classes | rat · backdoor · implant |
| Difficulty | medium |
| First seen | 2026-12-18 04:51:15 |
| Analysis method | Installer dynamic analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Silent install and register auto-start service</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Launch remote-control client process</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Connect out to relay server port 8041</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Register LSA authentication package DLL</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Register credential provider COM component</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3` |
| MD5 | _Not recorded_ |
| Size | 13,488,128 bytes (12.9 MB) |
| Type | other · `msi` |
| TLSH | `T1D5D623226AFD8598F8F39F34F93AA9A5853AFC248D62C01F1755780E1972B418673373` |

## Behavior analysis

**8** behaviors in total, each backed by evidence; **1** is statically available and **7** were obtained through dynamic analysis.

### 1. Silent install and register auto-start service

`T1543.003` · Confidence **High** · Dynamic

Silent installation via msiexec /i ... /qn /norestart succeeded (MainEngineThread returned 0), dropping 20 files into %ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993), and registered and started the auto-start service "ScreenConnect Client (ca378e6250540993)" as LocalSystem (LoadOrderGroup=Remote Control).

> **Evidence**: msi_install.log: 'Installation completed successfully', ServiceInstall/StartServices; Windows system event 7045; monitoring component process creation PID 3364; telemetry services diff shows the new service
> 
> **Source**: `ev-000030` · `ev-000029` · `ref:8118030832`

### 2. Launch remote-control client process

`T1219` · Confidence **High** · Dynamic

After installation the service process ScreenConnect.ClientService.exe (PID 3364) starts, then launches ScreenConnect.WindowsClient.exe (PID 7240); the components provide remote-control capabilities such as screen session/streaming, file management and Backstage background commands.

> **Evidence**: monitoring component process creation events PID 3364/7240 with path C:\Program Files (x86)\ScreenConnect Client (ca378e6250540993)\; monitoring component dump ScreenConnect.ClientService.exe.dmp; Client.dll/ClientService.dll strings include CreateInitiateSessionMessage, ScreenStream, ProcessMessage, MaintainClientProcesses
> 
> **Source**: `ev-000030` · `ev-000027` · `ev-000028`

### 3. Connect out to relay server port 8041

`T1071` · Confidence **High** · Dynamic

The service process ScreenConnect.ClientService.exe periodically initiates TCP connections to 18.163.97[.]136:8041 with the command-line parameters ?e=Access&y=Guest&h=18.163.97[.]136&p=8041; the test network had no responsive peer, so no complete session was established.

> **Evidence**: network monitoring log: 'ScreenConnect.ClientService.exe (3364) requested TCP 18.163.97[.]136:8041' at 04:22:13/04:22:28/04:23:28/04:24:28/04:25:28/04:26:28; only connection attempts, no record of 8041 listening or responses
> 
> **Source**: `ev-000030` · `ev-000029`

### 4. Register LSA authentication package DLL

`T1556` · Confidence **High** · Dynamic

The installer appends ScreenConnect.WindowsAuthenticationPackage.dll to HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages, causing the DLL to be loaded by LSA into the logon authentication flow.

> **Evidence**: MSI Registry table row regB33BA5DF8D6A3B0A5B5032B6CB3E561B; monitoring component registry event 04:22:07.457 Image=msiexec.exe TargetObject=HKLM\System\CurrentControlSet\Control\Lsa\Authentication Packages
> 
> **Source**: `ev-000029` · `ev-000030`

### 5. Register credential provider COM component

`T1556` · Confidence **High** · Dynamic

The installer points the InprocServer32 of CLSID {6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3} at ScreenConnect.WindowsCredentialProvider.dll and writes it into the Credential Providers list, so that it is loaded on the Windows logon screen.

> **Evidence**: MSI Registry table reg86A6324C/regA0D3A6DD/regBE7B0E97/regCC376884; monitoring component registry events 04:22:07.427 and 04:22:07.487 Image=msiexec.exe writing CLSID and Authentication\Credential Providers
> 
> **Source**: `ev-000029` · `ev-000030`

### 6. Write Safe Mode service entry

`T1112` · Confidence **High** · Dynamic

The installer creates a key named after the service under HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network (value Service), so that the remote-control service can still start in Safe Mode with Networking.

> **Evidence**: MSI Registry table reg3831C0C36D9CE44BC3E6FAE6F161BEA8; monitoring component registry event 04:22:07.400 Image=msiexec.exe writing HKLM\System\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (ca378e6250540993)
> 
> **Source**: `ev-000029` · `ev-000030`

### 7. Register custom URL protocol

`T1112` · Confidence **Medium** · Dynamic

The installer registers the URL protocol sc-ca378e6250540993, whose shell\open\command points to ScreenConnect.WindowsClient.exe, so that a link using this protocol can launch the client and connect a remote session.

> **Evidence**: MSI Registry table reg239C9CCDE4AB59853602A60F6F05D51B / regC511015E3F744DB5C5D9473BF2B6E27B / regED314AE69CE5D835D523FB365C82C36B; monitoring component registry event 04:22:07.385 writing HKCR\sc-ca378e6250540993\shell\open\command
> 
> **Source**: `ev-000029` · `ev-000030`

### 8. Disable UI prompts to reduce visibility

`T1564.003` · Confidence **Medium** · Static

The dropped app.config sets all 15 prompt settings such as ShowSystemTrayIcon, *ShowBalloonOnConnect, *ShowBalloonOnHide, *HideWallpaperOnConnect, ShowFeedbackSurveyForm, ShowCloseDialogOnExit to false, so no balloon tips/tray icons or other visible signs appear when the controlled endpoint connects.

> **Evidence**: app.config extracted from Default.cab: in ScreenConnect.ApplicationSettings 15 visibility/prompt-related settings have value false; system.config hard-codes ClientLaunchParametersConstraint=?h=18.163.97[.]136&p=8041&k=<public key>
> 
> **Source**: `ev-000032` · `ev-000029`


## IOCs (defanged)

### Network

> Grading note: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they have been validated in the controlled environment.

:::note
**Dynamically observed connection**: the sample actually initiated TCP connections to this target (multiple retries within a short time).
:::

:::caution
**Real server side still unverified**: the connections/handshakes above were completed with a locally controlled emulation service; the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| tcp | `18[.]163[.]97[.]136` | 8041 | c2 | Dynamic | Observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for triage reference only.

**Drop paths**

- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.ClientService.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsClient.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsBackstageShell.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsFileManager.exe` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsAuthenticationPackage.dll` (high confidence)
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsCredentialProvider.dll` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages (append ScreenConnect.WindowsAuthenticationPackage.dll)` (high confidence)
- `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}\InprocServer32` (high confidence)
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (ca378e6250540993)` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (ca378e6250540993)` (high confidence)
- `HKCR\sc-ca378e6250540993\shell\open\command` (high confidence)

**Services**

- `ScreenConnect Client (ca378e6250540993) (DisplayName same name, LocalSystem, Start=Auto, LoadOrderGroup=Remote Control)` (high confidence)
- `ScreenConnect Client (ca378e6250540993)` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `18[.]163[.]97[.]136` | Yes | Static |
| `c2_port` | `8041` | Yes | Static |
| `instance_id` | `ca378e6250540993` | Yes | Static |
| `service_name` | `ScreenConnect Client (ca378e6250540993)` | Yes | Static |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)` | Yes | Static |
| `launch_params_template` | `e=Access&y=Guest&h=18.163.97[.]136&p=8041&k=<276-byte RSA PUBLICKEYBLOB, truncated>` | Yes | Static |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}` | Yes | Static |
| `url_scheme` | `sc-ca378e6250540993` | No | Static |
| `service_config` | `LocalSystem, Start=Auto, ErrorControl=Normal, LoadOrderGroup=Remote Control` | Yes | Dynamic |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `18[.]163[.]97[.]136` (port 8041); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\`, `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.ClientService.exe`, `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsClient.exe` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence triage**: check registry `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages (append ScreenConnect.WindowsAuthenticationPackage.dll)`, `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}\InprocServer32`; services `ScreenConnect Client (ca378e6250540993) (DisplayName same name, LocalSystem, Start=Auto, LoadOrderGroup=Remote Control)`, `ScreenConnect Client (ca378e6250540993)`, and compare against the host service/scheduled task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not judge the sample harmless just because the embedded ScreenConnect components carry a legitimate ConnectWise digital signature: what determines the risk is that they are configured to connect to an external relay 18.163.97[.]136:8041 and are silently installed as a LocalSystem remote-control service.
- Do not judge it a dropper merely because the sample is an MSI installer: the 20 embedded files are complete, runnable ScreenConnect client components, and no behavior of downloading an additional payload was observed this time.
- Do not claim that a complete C2 session was established in the sandbox or that remote commands were received: network monitoring recorded only TCP connection attempts to 18.163.97[.]136:8041, with no 8041 listening/response, and the C2 remains marked static and pending dynamic verification.
- Do not describe the installer's built-in TerminateProcesses custom action as destructive behavior: it is used to close old-version BackstageShell/FileManager processes during upgrades.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Installer dynamic analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The C2 server 18.163.97[.]136:8041 had no responsive peer in the test network; network monitoring observed only repeated TCP connection attempts without a complete request/response session, so c2 and c2_hosts/c2_port in the config are all marked static with pending_dynamic_verify=true.
2. The candidate process count in the watch timeline is 0 (polling did not recognize the pre-existing long-running service as a new candidate), but the installation log, monitoring component events, telemetry service diff, monitoring component dump of PID 3364 and network monitoring log together prove the service was installed and running.
3. The sample components are ConnectWise-legitimately-signed ScreenConnect client components; static and dynamic evidence alone cannot prove operator attribution or ultimate intent; the "abused" conclusion is based on the external relay configuration, Guest access parameters and silent auto-start service.
4. Not all .NET assemblies in the MSI were decompiled function by function; capability and behavior judgments rely on MSI tables, system.config/app.config, signatures, import tables, strings and dynamic events.

## Evidence index

<details>
<summary>Expand 15 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000029` | msilib + 7z (script) | Parsed the original MSI tables and extracted 20 files from Default.cab: Product=ScreenConnect Client (ca378e6250540993) 25.3.8.9294, relay 18.163.97[.]136:8041, LocalSystem service, LSA authentication package, credential provider and registry entries. |
| `ev-000032` | Scripted forensics | Parsed system.config and app.config: hard-coded relay parameters and RSA public key blob; 15 connection prompt/tray icon settings disabled. |
| `ev-000031` | Authenticode + hash (script) | ScreenConnect components' signing subject is CN=ConnectWise, LLC; recorded SHA-256 of the embedded main program and service. |
| `ev-000030` | sandbox_watch + telemetry | Inside the dynamic sandbox the MSI installed silently, created and started a LocalSystem service; ScreenConnect.ClientService.exe (PID 3364) and ScreenConnect.WindowsClient.exe (PID 7240) ran; the service repeatedly attempted TCP 18.163.97[.]136:8041; the monitoring component recorded LSA/credential provider/service registry writes. |
| `ref:8118030832` | Dynamic analysis platform | Detonated the MSI in the isolated sandbox (msiexec /i /qn /norestart), returning archive artifacts and a timeline; the installation and network attempts come from this detonation's artifacts. |
| `ev-000027` | String extraction | ScreenConnect.ClientService.dll strings include ProcessMessage, MaintainClientProcesses, ProcessCredentialProviderMessage, TrySendSas, CreateProcessAsUser and other client service/credential handling identifiers. |
| `ev-000028` | String extraction | ScreenConnect.Client.dll strings include CreateInitiateSessionMessage, ScreenStream, GetMonitorVirtualBounds, CommandMessage and other screen streaming/remote command identifiers. |
| `ev-000021` | String extraction | Original MSI strings contain ScreenConnect component file names, client service/file manager/credential provider components and install table entries. |
| `ref:a04dcaf174` | Hashes and fingerprints | Embedded ScreenConnect.WindowsClient.exe SHA-256=8a28daa181ad58a77867259978fa1dbcd9e9cb6ea1b7ba4f65274673023fa7ea, size 609872. |
| `ref:59bfef4bd9` | Hashes and fingerprints | Embedded ServiceExeWithService SHA-256=241d57ae42b980c20adb5cbf8556acd7d03491b7b4e695830cc12ecf46851dd4, size 95312. |
| `ref:a624b78e58` | Import table parsing | ServiceExeWithService imports the ADVAPI32 service management APIs (CreateServiceW/OpenSCManagerW/StartServiceW, etc.) and mscoree CorBindToRuntimeEx. |
| `ref:b56f42ec92` | PE structure parsing | ScreenConnect.WindowsClient.exe is a .NET PE (I386, 3 sections, no anomalies). |
| `ref:41c25ad1e6` | PE structure parsing | ServiceExeWithService is a 32-bit PE (5 sections, no anomalies), security directory 10320 bytes. |
| `c2_evidence:854698c1` | Connection evidence extraction | Dynamic network monitoring recorded 6 connection attempts to 18.163.97[.]136:8041; no complete session captured |
| `telemetry:854698c1` | Dynamic telemetry | Dynamic telemetry recorded: 1 new service (ScreenConnect Client (ca378e6250540993)); 11 monitoring component registry events; 127 monitoring component process/file events; 1 system service event; 41 filtered tool/system noise events |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
