---
title: "Malware Sample Analysis: FleetDeck Agent (PE · exe · 95bcd1f5)"
published: 2026-11-27
draft: false
description: "Gray/PUA (high confidence): FleetDeck Agent · rat/implant · difficulty medium · dynamic sandbox + static decompilation"
tags: ["FleetDeck","rat","implant","PE"]
family: "FleetDeck"
behaviors: ["rat","implant"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-27-FleetDeck-Agent-95bcd1f5"
---

> [!CAUTION]
> **Verdict: gray/PUA** · Family **FleetDeck Agent** · Confidence **high**
> 
> Aliases: FleetDeck RMM, Fleetdeck Inc. Agent Installer, FleetDeck Agent Service
> 
> The file is a tenant-tailored installer for FleetDeck's (fleetdeck[.]io) commercial remote monitoring and management (RMM) agent, with a valid Fleetdeck Inc. Authenticode signature and timestamp; the Go build info is fleetdeck[.]io/prototype3/agent_installer, and the embedded MSI extracts fleetdeck_agent_svc.exe (also vendor-signed). Run in an isolated sandbox, it completed installation without interaction: dropping the MSI, writing to Program Files (x86)\FleetDeck Agent, registering a LocalSystem auto-start service, adding an inbound firewall allow rule, starting the agent as SYSTEM, and contacting agentupdate[.]fleetdeck[.]io:443 plus 1.1.1[.]1/8.8.8[.]8/9.9.9[.]9:853. Its capability surface (IPC control channel, PowerShell execution, process/session enumeration, self-update) is that of a remote management tool, and no credential theft, ransomware or destructive behavior was observed, so it is graded potentially unwanted remote management software (PUA/riskware) rather than a generic trojan.

## Quick Overview

| Item | Content |
|:--|:--|
| Family | **FleetDeck Agent** · Aliases FleetDeck RMM, Fleetdeck Inc. Agent Installer, FleetDeck Agent Service |
| Confidence | **High** |
| Behavior class | rat · implant |
| Difficulty | medium |
| First seen | 2026-11-27 07:08:49 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Read trailing deployment config</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Drop embedded MSI package</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Register LocalSystem service</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Add firewall allow rule</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Run agent as SYSTEM</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045` |
| MD5 | _Not recorded_ |
| Size | 4,391,192 bytes (4.2 MB) |
| Type | PE · `exe` |

## Behavior Analysis

**9** behaviors in total, each backed by evidence; **2** are statically available and **7** were obtained through dynamic analysis.

### 1. Read trailing deployment config

`T1027` · Confidence **high** · Dynamic

The installer reads a 37-byte deployment identifier from the end of its own file and passes it as the -deploymentID argument to the embedded MSI install flow, enabling tenant-tailored one-click deployment.

> **Evidence**: file offset 0x4300F3 to EOF holds 4c503ba7-2709-453a-a16a-214a021c7ac7\0; dynamic command line "...\fleetdeck_agent_svc.exe" -deploymentID 4c503ba7-2709-453a-a16a-214a021c7ac7 -askForName=0; strings Error reading exe / Error getting exePath
> 
> **Source**: `ref:3bbc667078` · `ref:32524abab2` · `ref:35967c0737` · `ev-000023`

### 2. Drop the embedded MSI package

`T1027.009` · Confidence **high** · Dynamic

It drops an approximately 2.4 MB MSI/CAB from .data (containing fleetdeck_agent_svc.exe), which Windows Installer silently installs to C:\Program Files (x86)\FleetDeck Agent.

> **Evidence**: from .data offset 0x1B9460 is an OLE compound document; the CAB extracts a 6,256,920-byte agent with LZX:21; dynamic msiexec.exe process and File created: C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe (RuleName: EXE)
> 
> **Source**: `ref:3464699845` · `ref:4acd64714d` · `ref:12accd9dac` · `ev-000023`

### 3. Register a LocalSystem service

`T1543.003` · Confidence **high** · Dynamic

The MSI creates the auto-start service FleetDeck Agent Service, whose ImagePath points to the agent program in the install directory and whose account is LocalSystem.

> **Evidence**: services.exe writes HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service\ImagePath and Start=0x2; service table account_name=LocalSystem, type=16, start=2
> 
> **Source**: `ref:35967c0737` · `ref:12accd9dac` · `ref:d53cd93eb0`

### 4. Add a firewall allow rule

`T1562.004` · Confidence **high** · Dynamic

The install flow and the agent run New-NetFirewallRule through PowerShell to add an inbound allow rule for fleetdeck_agent_svc.exe.

> **Evidence**: dynamic powershell.exe -Command "New-NetFirewallRule..." (twice); service strings New-NetFirewallRule -DisplayName '%s' -Name '%s' -Direction Inbound -Program '%s' -Action Allow and svcutil.AddFirewallRule
> 
> **Source**: `ref:12accd9dac` · `ref:a5b9b09af8` · `ref:e782b02f36`

### 5. Run the agent as SYSTEM

`T1569.002` · Confidence **high** · Dynamic

The service starts the agent process as SYSTEM and embeds token duplication, process enumeration, session enumeration and create-process-in-user-session capabilities for remote administration.

> **Evidence**: the User of the dynamic process C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe is NT AUTHORITY\SYSTEM; symbols svcutil.nativeDuplicateTokenEx/nativeEnumProcesses/nativeWTSEnumerateSessions, CreateProcessAsUserW, AdjustTokenPrivileges
> 
> **Source**: `ref:12accd9dac` · `ref:94221741ac` · `ref:c1b647e8b6`

### 6. Contact the update server

`T1071.001` · Confidence **high** · Dynamic

The agent periodically resolves agentupdate[.]fleetdeck[.]io and connects to its port 443 to check for and download new update packages.

> **Evidence**: dynamic DNS query agentupdate[.]fleetdeck[.]io (QueryResults 192.0.2[.]123) and TCP 192.0.2[.]123:443 initiated by fleetdeck_agent_svc.exe; binary strings hxxps://agentupdate[.]fleetdeck[.]io, /latest.json, updater.scheduledUpdateDuration
> 
> **Source**: `ref:12accd9dac` · `ref:94221741ac` · `ref:5403e75eac`

### 7. Resolve domains with DoH

`T1071.004` · Confidence **high** · Dynamic

A built-in evasive DNS component resolves domains via port 853 of 1.1.1[.]1/8.8.8[.]8/9.9.9[.]9 and encrypted DNS channels at cloudflare-dns[.]com, dns[.]google and dns[.]quad9[.]net.

> **Evidence**: dynamic TCP 1.1.1[.]1:853, 8.8.8[.]8:853, 9.9.9[.]9:853 connections (fleetdeck_agent_svc.exe); strings [1.1.1.1]:853, [8.8.8.8]:853, [9.9.9.9]:853, cloudflare-dns[.]com, dns[.]google, dns[.]quad9[.]net, robustdns.HTTPSClient
> 
> **Source**: `ref:12accd9dac` · `ref:e782b02f36` · `ref:94221741ac`

### 8. Establish a local IPC channel

`T1559` · Confidence **high** · Static

It starts a named-pipe IPC server, accepts command messages from local management components, and maintains service lifecycle and update notifications.

> **Evidence**: strings IPC server starting..., main.startIpcServer, main.ipcServerLoop, CreateNamedPipeW/NtCreateNamedPipeFile/ConnectNamedPipe; types main.IpcServer, agentcommon.AgentSvcMessage
> 
> **Source**: `ref:c1b647e8b6` · `ref:e782b02f36`

### 9. Built-in PowerShell execution

`T1059.001` · Confidence **medium** · Static

It embeds powershell.exe invocation and command-execution wrappers to run system commands on management-side instructions (for installation and maintenance).

> **Evidence**: strings powershell.exe, fsutil.NativePowershellPath, osctl_windows.go, cmd.exe; the install flow already spawned PowerShell to execute the firewall configuration
> 
> **Source**: `ref:c1b647e8b6` · `ref:12accd9dac`


## IOC (Defanged)

### Network

:::caution
**Pending dynamic verification**: the address above comes from static analysis; no successful connection or session was observed under the analysis environment's network isolation, so the real C2's responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://agentupdate[.]fleetdeck[.]io` | 443 | download | Static | ⏳ Not observed |
| other | `fleetdeck[.]io management cloud (tenant determined by deployment ID 4c503ba7-2709-453a-a16a-214a021c7ac7; the actual server address is not hardcoded)` | 443 | c2 | Static | ⏳ Not observed |

### Host

**Drop paths**

- `C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe`

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service`

**Services**

- `FleetDeck Agent Service` (ImagePath="C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe", Start=2 automatic, account LocalSystem, type=16)
- `FleetDeck Agent Service`

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `deployment_id` | `4c503ba7-2709-453a-a16a-214a021c7ac7` | Yes | Static |
| `c2_hosts` | `agentupdate[.]fleetdeck[.]io` | Yes | Static |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io` | Yes | Static |
| `install_path` | `C:\Program Files (x86)\FleetDeck Agent` | Yes | Dynamic |
| `service_name` | `FleetDeck Agent Service` | Yes | Dynamic |
| `firewall_rule` | `New-NetFirewallRule inbound allow for fleetdeck_agent_svc.exe` | Yes | Dynamic |
| `msi_product_code` | `{91D2B1CB-907C-4D2E-BA94-4205540E5C02}` | No | Static |

## Do Not Misjudge

:::important
The following conclusions **are easy to misjudge**; note them when citing this report.

- Must not be judged a stealer: no browser credential, wallet, cookie or file collection behavior was observed; CryptUnprotectData appears only in the import/capability surface, which does not prove credentials were stolen.
- Must not be judged ransomware or wiper: no file encryption, shadow-copy deletion or ransom note was observed.
- Cannot assert the deployment ID 4c503ba7-2709-453a-a16a-214a021c7ac7 belongs to an attacker: it can only be confirmed that the installer preloads this tenant identifier, and attribution requires verification on the FleetDeck side.
- Cannot be called an unsigned/forged-signature malicious program: the PE carries a valid Fleetdeck Inc. Authenticode signature, and the file itself has not been tampered with.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863`) |

**Limitations and pending verification**

1. The sandbox could not decrypt TLS and did not obtain the full requests and responses of the FleetDeck update/management channel, so C2-related entries are marked static and kept pending dynamic verification.
2. The tenant attribution and intent of the deployment ID 4c503ba7-2709-453a-a16a-214a021c7ac7 cannot be confirmed from the sample alone and require verification by the vendor or on the cloud side.
3. The management-side components (remote screen/file transfer/command console) are not inside the installer, and remote-control capabilities were not actually triggered during the dynamic run.
4. CryptUnprotectData, Process32Next, WTSEnumerateSessions and others are visible only at the import/symbol layer; no actual credential reading or lateral movement behavior was observed.
5. Real-time protection was disabled by design in the analysis environment during the dynamic run, so there are no antivirus interception records for reference.

## Evidence Index

<details>
<summary>Expand 20 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | Hash and fingerprint | Sample md5/sha1/sha256 and size 4,391,192 |
| `ref:bad435ab73` | PE structure parsing | PE32 GUI, 7 sections, entry RVA 0x60300, imports only 39 kernel32 symbols, nothing anomalous |
| `ref:802910cec3` | Sample triage | imphash 9cbefe68f395e67356e2a5d8d1b285c0; .data entropy 7.901, .rsrc entropy 7.867; no packer signals |
| `ref:03ba408058` | strings(grep) | Go buildinfo 1.20.14; module fleetdeck[.]io/prototype3/agent_installer; string FleetDeck Agent Installer |
| `ref:d53cd93eb0` | strings(grep) | WiX 3.11 MSI tables, ProductName FleetDeck Agent, ProductCode {91D2B1CB-...}, fleetdeck_agent_svc.exe, deploymentID argument |
| `ref:3464699845` | 7z | Embedded CAB listing: fleetdeck_agent_svc.exe 6,256,920 bytes, LZX:21 |
| `ref:4acd64714d` | 7z | MSI compound document contains agent_svc.cab 2,108,754 bytes |
| `ref:94221741ac` | strings(grep) | Service module paths fleetdeck[.]io/prototype3/go-libs/{svcutil,updater,robustdns,agentcommon}; hxxps://agentupdate[.]fleetdeck[.]io |
| `ref:e782b02f36` | strings(grep) | DoH/DoT resolver constants, IPC server, powershell.exe and firewall commands |
| `ref:a5b9b09af8` | strings(grep) | New-NetFirewallRule inbound allow template, MSI/service install strings |
| `ref:c1b647e8b6` | strings(grep) | Symbols and strings related to IPC/token/session/update/command execution |
| `ref:32524abab2` | python(offset) | The deployment ID's unique occurrence in the file and its context |
| `ref:3bbc667078` | python(offset) | The last 37 bytes of the file are the deployment ID+NUL, up to EOF |
| `ev-000023` | evidence.record | Signature validation Valid (Fleetdeck Inc.), MSI extraction, service hash, EOF deployment ID |
| `ref:5403e75eac` | Dynamic analysis platform | Real run in an isolated sandbox: process start, memory dump, timeline, artifacts packaged and rolled back |
| `ref:12accd9dac` | telemetry+network | Process/registry/DNS events and network connection logs: msiexec, service, firewall, agentupdate:443, DoH 853 |
| `ref:c9587a4ee2` | PE structure parsing | Embedded service PE32: 6,256,920 bytes, 7 sections, only kernel32 imports, nothing anomalous |
| `ref:8259525918` | String extraction | Service binary string statistics (11,966 ASCII strings) |
| `telemetry:95bcd1f5` | Dynamic telemetry | Dynamic telemetry recorded: 1 new service (FleetDeck Agent Service); 2 certificates added; 6 registry events from monitoring components; 142 process/file events from monitoring components; 1 ETW short-lived process event; 1 system service event; 26 tool/system noise entries filtered |
| `etw:95bcd1f5:6240` | Process event monitoring | Short-lived process event: 95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045.exe (pid 6240; MD5=B06BA751CA9DD369E8F9668A9CF066D0,SHA256=95BCD1F51DF62BD2D926FCB57674FBCDFD2633A583D760330418FEECF6001045,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0) |

</details>

---

_The sample in this report is not public, IOCs are defanged, for security research only._
