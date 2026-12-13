---
title: "Malware Sample Analysis: FleetDeck Agent (PE · exe · f9f50f5d)"
listTitle: "FleetDeck Agent · f9f50f5d"
published: 2026-12-12
draft: false
description: "Gray/PUA (high confidence): FleetDeck Agent · rat/downloader · difficulty medium · dynamic sandbox + static decompilation"
tags: ["FleetDeck", "rat", "downloader", "PE"]
family: "FleetDeck Agent"
behaviors: ["rat", "downloader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-12-FleetDeck-Agent-f9f50f5d"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **FleetDeck Agent** · Confidence **High**
> 
> Aliases: FleetDeck RMM, FleetDeck Agent Installer, fleetdeck_agent_svc
> 
> The sample is a Go-language RMM/remote-management agent installer signed officially by FleetDeck. During dynamic analysis it silently dropped an embedded MSI, installed the agent via msiexec, registered a LocalSystem auto-start service and ran the agent, with local IPC, remote command/process management, remote SAS, SafeBoot persistence and self-update capabilities; no credential theft, ransomware, lateral movement or third-party C2 session was observed, so it is classified as unwanted remote-management software (PUA/RMM) rather than a conventional malicious payload.

## At a glance

| Item | Value |
|:--|:--|
| Family | **FleetDeck Agent** · Aliases FleetDeck RMM, FleetDeck Agent Installer, fleetdeck_agent_svc |
| Confidence | **High** |
| Behavior classes | rat · downloader |
| Difficulty | medium |
| First seen | 2026-12-12 01:58:28 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Silently drops and installs agent</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Registers auto-start service</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Runs agent as SYSTEM</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Adds inbound firewall rule</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Establishes local management channel</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1559</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839` |
| MD5 | _Not recorded_ |
| Size | 4,398,568 bytes (4.2 MB) |
| Type | PE · `exe` |
| IMPHASH | `9cbefe68f395e67356e2a5d8d1b285c0` |
| TLSH | `T11C16CF90FCDB54B5E603553158AB62BF2734AD094F31CBC7D6407BAEAC73AE10936229` |
| Compile time | Invalid (0) |
| Digital signature | Signature table present (unverified) |
| Highest section entropy | 7.90 (`.data`) · **high entropy** |
| PDB path | _Not recorded_ |

## Behavior analysis

**10** behaviors in total, each backed by evidence; **5** are statically available and **5** were obtained through dynamic analysis.

### 1. Silently drops and installs the agent

`T1105` · Confidence **High** · Dynamic

The installer carries the full MSI in its data section; at runtime it writes it to %TEMP%\1901135331.msi and invokes msiexec with /V to silently install FleetDeck Agent.

> **Evidence**: Dynamic event: msiexec.exe creates C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe; installer memory shows C:\Users\analyst\AppData\Local\Temp\1901135331.msi and DEPLOYMENTID=02a79d6c-... ASKFORNAME=0
> 
> **Source**: `ref:58b970865f` · `ref:96183d7deb` · `ref:e24c187e75`

### 2. Registers an auto-start system service

`T1543.003` · Confidence **High** · Dynamic

After MSI installation, services.exe registers a user-mode service named FleetDeck Agent Service with start type automatic and service account LocalSystem; ImagePath points to the agent program under Program Files (x86).

> **Evidence**: System service event 7045; registry event HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service\ImagePath and Start=2
> 
> **Source**: `ref:96183d7deb` · `ref:e24c187e75`

### 3. Runs the agent as SYSTEM

`T1569.002` · Confidence **High** · Dynamic

The agent starts as LocalSystem with the deploymentID 02a79d6c-cc73-41fe-bdde-146960e8e41e generated at install time and -askForName=0 on its command line, then enters the service main loop and stays resident.

> **Evidence**: Dynamic event: fleetdeck_agent_svc.exe -deploymentID 02a79d6c-cc73-41fe-bdde-146960e8e41e -askForName=0
> 
> **Source**: `ref:58b970865f` · `ref:96183d7deb`

### 4. Adds an inbound firewall rule

`T1562.004` · Confidence **High** · Dynamic

The agent invokes PowerShell to run New-NetFirewallRule and add an inbound allow rule for its own program, using the template -Direction Inbound -Program '%s' -Action Allow.

> **Evidence**: Dynamic event: powershell.exe -Command "New-NetFirewallRule ..."; rule template string present at 0x37ae62 in the agent binary
> 
> **Source**: `ref:eaacd38d82` · `ref:96183d7deb`

### 5. Establishes a local management channel

`T1559` · Confidence **Medium** · Static

The agent starts a credentialed IPC service on 127.0.0[.]1:5315, accepts local management messages and forwards commands through ipcMsgHandler.

> **Evidence**: Agent binary strings 127.0.0[.]1:5315; symbols main.startIpcServer, main.ipcMsgHandler, main.ipcCredentials
> 
> **Source**: `ref:302e8a7762` · `ref:eaacd38d82`

### 6. Remote command and process control

`T1059` · Confidence **Medium** · Static

The agent implements WTS session enumeration, CreateProcessAsUser, process enumeration and killProcess, allowing the management side to execute commands in user sessions or the SYSTEM context and terminate processes.

> **Evidence**: Symbols svcutil.nativeWTSEnumerateSessions, nativeDuplicateTokenEx, CreateProcessAsUserW, main.killProcess
> 
> **Source**: `ref:302e8a7762` · `ref:12b1b89127`

### 7. Remote SAS sending

`T1021` · Confidence **Medium** · Static

The agent provides the SoftwareSASGeneration registry setting and nativeSendSAS calls, allowing remote triggering of Ctrl+Alt+Del/SAS interaction.

> **Evidence**: Symbols main.setSoftwareSASGenerationSetting, main.nativeSendSAS; string SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
> 
> **Source**: `ref:302e8a7762` · `ref:eaacd38d82`

### 8. SafeBoot persistence exception

`T1112` · Confidence **Medium** · Static

Through addSafeBootSvcException, the agent adds a service exception under HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network so the agent can also start in safe mode.

> **Evidence**: String HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s; symbol main.addSafeBootSvcException
> 
> **Source**: `ref:eaacd38d82` · `ref:302e8a7762`

### 9. Network check and self-update

`T1071.001` · Confidence **High** · Dynamic

After service start, it performs DNS lookups and TCP 443 connections to agentupdate[.]fleetdeck[.]io, and simultaneously attempts DoT resolution against 1.1.1[.]1, 8.8.8[.]8 and 9.9.9[.]9 on port 853 to fetch latest.json and update packages.

> **Evidence**: Dynamic event: fleetdeck_agent_svc.exe (PID 2120) queries agentupdate[.]fleetdeck[.]io and connects to 192.0.2[.]123:443, 1.1.1[.]1:853, 8.8.8[.]8:853, 9.9.9[.]9:853; all network monitor observations are connection timeouts with no complete session
> 
> **Source**: `ref:8722b62c1a` · `ref:96183d7deb`

### 10. Watches and restarts the agent

`T1105` · Confidence **Medium** · Static

The agent embeds agentWatchdog/killProcess and updater.AsyncUpdate/unzip/Clean, allowing it to restart itself after an update or abnormal exit and clean up old version directories.

> **Evidence**: Symbols main.agentWatchdog, main.killProcess, updater.AsyncUpdate, updater.unzip, updater.Clean
> 
> **Source**: `ref:302e8a7762`


## IOCs (defanged)

### Network

> Grading note: network targets are sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column marks whether they were validated in the controlled environment.

:::caution
**Pending dynamic verification**: the above addresses come from static analysis; no successful connection or session was observed under the analysis environment's network isolation, and the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://agentupdate[.]fleetdeck[.]io` | 443 | download | Static | ⏳ Not observed |

### Host

> Automatic grading: **high confidence** = sample-specific and directly usable for alerting/blocking; **context** = affected paths/environment dependencies, for triage reference only.

**Drop paths**

- `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe` (high confidence)
- `%TEMP%\<random>.msi` (high confidence)

**Registry**

- `HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service` (high confidence)
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{F50AF01E-F174-4B1F-8AFA-1059A924993A}` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service` (high confidence)

**Services**

- `FleetDeck Agent Service` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `No management server configured; only the vendor update domain agentupdate[.]fleetdeck[.]io observed` | Yes | Static |
| `install_path` | `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe` | Yes | Dynamic |
| `service_name` | `FleetDeck Agent Service` | Yes | Dynamic |
| `service_account` | `LocalSystem` | Yes | Dynamic |
| `service_start` | `auto` | Yes | Dynamic |
| `deployment_id` | `02a79d6c-cc73-41fe-bdde-146960e8e41e` | No | Dynamic |
| `ipc_endpoint` | `127.0.0[.]1:5315` | Yes | Static |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io` | No | Static |
| `dot_resolvers` | `1.1.1[.]1:853, 8.8.8[.]8:853, 9.9.9[.]9:853` | No | Dynamic |
| `msi_temp_path` | `%TEMP%\<random>.msi` | No | Dynamic |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxps://agentupdate[.]fleetdeck[.]io` (port 443); use DNS/proxy logs to trace historical resolutions and connections to the same target.
- **Host side**: investigate the creation/writing of `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe` and `%TEMP%\<random>.msi` and their parent process chains, to confirm whether they are sample drop or persistence locations.
- **Persistence triage**: check registry keys `HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service` and `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{F50AF01E-F174-4B1F-8AFA-1059A924993A}`; service `FleetDeck Agent Service`; and compare against the host service/scheduled task baseline.

> The above is a draft of handling recommendations based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Do not misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not classify it as an infostealer: this analysis observed no browser credential, clipboard, keylogging or file collection behavior.
- Do not claim an established C2 session: only connection attempts to agentupdate[.]fleetdeck[.]io and timeouts were observed in the sandbox, with no complete request/response.
- Do not call it ransomware: no file encryption, ransom note or shadow copy deletion was found.
- Do not assert signature forgery: both the installer and the embedded agent are signed by FLEETDECK INC.'s EV code-signing certificate, and the certificate chain is complete.
- Do not interpret normal RMM features such as IPC, SAS and service keep-alive in isolation as an APT backdoor; they must be read together with deployment and management-side context.
:::

## Analysis method and limitations

| Item | Value |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `f7d793f458450f8da205887757af84967848fd42c8be78dfcd00524e6cf2ab65`) |

**Limitations and open questions**

1. The sandbox provided no valid FleetDeck deployment/management server, so the agent only attempted update-domain and DoT resolution and never established a complete RMM management session; the actual effect of remote command execution could therefore not be observed.
2. The dynamic window did not capture the on-disk content of deployment.json/credentials.json; deployment configuration fields come only from command-line arguments, memory strings and binary symbols.
3. The analysis is based on this sandbox run and the statically extracted embedded agent; no real outbound validation against an external FleetDeck instance was performed.
4. Both the embedded agent and the installer were compiled with Go 1.20.x; function names come from the Go symbol table and not every execution path was decompiled individually.

## Evidence index

<details>
<summary>Expand 18 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:c50f76eee2` | PE structure parsing | Installer PE structure: 7 sections, 1 imported DLL, security directory 12264 bytes, entry RVA 393984 |
| `ref:554faf6463` | String extraction | Installer strings: FleetDeck Agent/MSI/ProductCode, fleetdeck[.]io module paths |
| `ref:1930a50347` | Import table parsing | Installer imports only 39 functions from kernel32.dll, consistent with the Go runtime |
| `ref:a5f5eb3b36` | PE structure parsing | Embedded agent PE structure: x86 GUI, 7 sections, security directory 11752 bytes |
| `ref:12b1b89127` | Import table parsing | Agent imports 39 functions from kernel32.dll; imphash matches the installer |
| `ref:1304458fda` | String extraction | Agent strings: FleetDeck Agent Service, agentupdate[.]fleetdeck[.]io, 127.0.0[.]1:5315 |
| `ref:e9c954a76c` | cabinet-extract | Extracted agent_svc.cab from the MSI OLE stream and decompressed a 6,260,200-byte agent |
| `ref:acaf319355` | hash | Extracted agent SHA-256=f7d793f458450f8da205887757af84967848fd42c8be78dfcd00524e6cf2ab65 |
| `ref:d7fcde2fec` | authenticode-parse | Installer and agent certificate subject is both FLEETDECK INC., issued by Sectigo Public Code Signing CA EV R36 |
| `ref:e24c187e75` | Dynamic analysis platform | Dynamic detonation: 1 candidate process, 6 time-point dumps produced, rollback completed |
| `ref:96183d7deb` | sandbox.telemetry | System/process/registry events: msiexec install, FleetDeck Agent Service registration, LocalSystem agent start, PowerShell firewall rule |
| `ref:8722b62c1a` | sandbox[.]network | Network logs: agent queried agentupdate[.]fleetdeck[.]io and connected to 443/853, all without a successful session |
| `ref:58b970865f` | memory-strings | Installer memory dump shows DEPLOYMENTID=02a79d6c-cc73-41fe-bdde-146960e8e41e and %TEMP%\1901135331.msi |
| `ref:eaacd38d82` | static-strings | New-NetFirewallRule template, 127.0.0[.]1:5315 and SafeBoot registry path inside the agent |
| `ref:302e8a7762` | go-symbols | Go symbol table: startIpcServer/ipcMsgHandler/killProcess/sendSAS/addSafeBootSvcException/updater etc. |
| `dynamic_plan:f9f50f5d` | PE structure parsing | Byte-only precheck type pe_exe, recommended tier windows_sandbox, anti-debug grading crt_runtime_boilerplate |
| `telemetry:f9f50f5d` | Dynamic telemetry | Dynamic telemetry recorded: 1 new service (FleetDeck Agent Service); 2 new certificates; 6 registry events from monitored components; 141 process/file events from monitored components; 1 ETW short-lived process event; 1 system service event; 28 tool/system noise entries filtered |
| `etw:f9f50f5d:7224` | Process event monitoring | Short-lived process event: f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839.exe (pid 7224; MD5=E59D1AC78AF8B3FACA02F004F3A97089,SHA256=F9F50F5D8E3F4D004E524EEC344D325F244BEA7C1B1BEA176194A346D03D3839,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0) |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
