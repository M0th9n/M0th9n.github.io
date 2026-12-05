---
title: "Malware Sample Analysis: FleetDeck Agent (PE · exe · 45e1792d)"
listTitle: "FleetDeck Agent · 45e1792d"
published: 2026-12-04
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
translationOf: "2026-12-04-FleetDeck-Agent-45e1792d"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **FleetDeck Agent** · Confidence **High**
> 
> Aliases: FleetDeck, FleetDeck Agent Service, fleetdeck_installer, FleetDeck RMM
> 
> This file is an Authenticode-signed (subject: Fleetdeck Inc.) FleetDeck Agent installer: it embeds an MSI and Go-based installation/service components, installs an auto-start service with SYSTEM privileges at runtime, polls agentupdate[.]fleetdeck[.]io for updates, and provides local mutual-TLS IPC, firewall allowances, Safe Mode service exceptions, and remote session token duplication. It shows no encryption-ransomware, credential theft, or destructive behavior, but it has complete remote-monitoring and remote-control deployment capabilities, making it a typical abusable RMM/remote-management risk program; it is therefore rated PUA rather than a confirmed malicious payload.

## Overview

| Item | Content |
|:--|:--|
| Family | **FleetDeck Agent** · aliases FleetDeck, FleetDeck Agent Service, fleetdeck_installer, FleetDeck RMM |
| Confidence | **High** |
| Behavior classes | rat · downloader |
| Difficulty | medium |
| First seen | 2026-12-04 14:53:07 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Drop and install MSI package</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Register auto-start service</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Poll the update server</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Resolve domains via DoT</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Write deployment ID</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1072</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af` |
| MD5 | _Not recorded_ |
| Size | 4,391,192 bytes (4.2 MB) |
| Type | PE · `exe` |
| IMPHASH | `9cbefe68f395e67356e2a5d8d1b285c0` |
| TLSH | _Not collected_ |
| Compile time | Invalid (0) |
| Digital signature | Has signature table (unverified) |
| Highest section entropy | 7.90 (`.data`) · **High entropy** |
| PDB path | _Not recorded_ |

## Behavior analysis

**10** behaviors in total, each with attached evidence; **4** of them are statically available and **6** were obtained through dynamic analysis.

### 1. Drop and install MSI package

`T1218.007` · Confidence **High** · Dynamic

Writes the embedded 2,445,312-byte MSI to a temporary file, then invokes Windows Installer for a silent install, dropping the service program fleetdeck_agent_svc.exe to disk.

> **Evidence**: Static: the MSCF/OLE compound document starts at file offset 0x1b9460; main.main writes 0x255000 bytes and calls MsiSetInternalUI/MsiInstallProduct; Dynamic: system audit events show msiexec.exe creating fleetdeck_agent_svc.exe under %ProgramFiles(x86)%\FleetDeck Agent.
> 
> **Source**: `ref:12a8d34cd0` · `ref:930a566da4` · `ref:697913271a` · `ref:450b033a34`

### 2. Register auto-start service

`T1543.003` · Confidence **High** · Dynamic

Registers itself as an auto-start Windows service named FleetDeck Agent Service, running as LocalSystem to achieve boot persistence.

> **Evidence**: Static: MSI ServiceInstall row installservice/Start=2/LocalSystem; Dynamic: service installation event 7045 and registry writes of ImagePath and Start=2 under HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service.
> 
> **Source**: `ref:697913271a` · `ref:9c8e3f2450` · `ref:450b033a34` · `ref:29848e36b7`

### 3. Poll the update server

`T1071.001` · Confidence **High** · Dynamic

After the service starts, it periodically resolves and connects to agentupdate[.]fleetdeck[.]io on port 443, requesting /latest.json to obtain new version information and update packages.

> **Evidence**: Static: string hxxps://agentupdate[.]fleetdeck[.]io at 0x36e74a and /latest.json at 0x764bad, with updater.Update concatenating this address; Dynamic: DNS events and network monitoring record fleetdeck_agent_svc.exe repeatedly querying agentupdate[.]fleetdeck[.]io and connecting to 192[.]0[.]2[.]123:443.
> 
> **Source**: `ref:403e808fd4` · `ref:4b28a649b3` · `ref:03e73bfe17` · `ref:450b033a34`

### 4. Resolve domains via DoT

`T1071.004` · Confidence **High** · Dynamic

Performs DNS over TLS queries to public resolvers on port 853, bypassing local DNS logs and plaintext DNS monitoring.

> **Evidence**: Static: robustdns package and dns[.]quad9[.]net, cloudflare-dns[.]com constants; Dynamic: network monitoring records multiple TCP connections from the service process to 1[.]1[.]1[.]1:853, 8[.]8[.]8[.]8:853, 9[.]9[.]9[.]9:853.
> 
> **Source**: `ref:f6e31aff31` · `ref:03e73bfe17`

### 5. Write deployment identifier

`T1072` · Confidence **High** · Dynamic

Receives a -deploymentID argument from the command line and writes it to deployment.json in the install directory as the identifier of the deployment/tenant the agent belongs to.

> **Evidence**: Static: main.writeDeployment writes deployment.json in the format {\n\t"id": "%v",\n\t"desiredName": "%v"\n}; Dynamic: the service process command line contains -deploymentID a73b1966-b842-4838-9d4b-f5f47b0f7d9b -askForName=0.
> 
> **Source**: `ev-000034` · `ref:12a8d34cd0` · `ref:450b033a34`

### 6. Allow inbound firewall traffic

`T1562.004` · Confidence **High** · Dynamic

After the service starts, it invokes PowerShell's New-NetFirewallRule to create an inbound allow rule for the agent program; the rule name is composed of the service name plus Command.

> **Evidence**: Static: main.initAgent calls UpdateFirewallRule with format string New-NetFirewallRule -DisplayName '%s' -Name '%s' -Direction Inbound -Program '%s' -Action Allow (0x37ae62); Dynamic: the service process spawns powershell.exe to execute New-NetFirewallRule.
> 
> **Source**: `ref:0d4cfd9e8b` · `ref:8c0ca44125` · `ref:450b033a34`

### 7. Register Safe Mode exception

`T1112` · Confidence **High** · Static

Creates a REG_SZ value Service for the service name under HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network via reg.exe, so the agent can still start in Safe Mode with Networking.

> **Evidence**: Static: main.addSafeBootSvcException builds HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s and executes reg ADD ... /VE /T REG_SZ /F /D Service (0x779127).
> 
> **Source**: `ref:8654e0f88f` · `ev-000041`

### 8. Establish local encrypted IPC

`T1559` · Confidence **High** · Static

Starts a TLS server on 127.0.0[.]1:5315 that requires client certificate verification, and passes credentials to sub-agents via the IPC_CREDENTIALS environment variable for the local control channel.

> **Evidence**: Static: main.startIpcServer listens on 127.0.0[.]1:5315 using crypto/tls with ClientAuth=4 (RequireAndVerifyClientCert); main.createIpcCredsEnv generates IPC_CREDENTIALS=%s and injects it into the child process environment.
> 
> **Source**: `ev-000043` · `ev-000042` · `ref:f6e31aff31`

### 9. Self-update by replacing the service

`T1105` · Confidence **High** · Static

After downloading and extracting the update package, it overwrites its own service program via svcutil.ReplaceSvcExe and restarts the service, achieving long-term residency and version maintenance.

> **Evidence**: Static: updater.Update requests /latest.json, downloads a zip, and after extraction by updater.unzip calls svcutil.ReplaceSvcExe/RestartSvc; main.(*osctl_windows).onInitSvc replaces the service executable after the update.
> 
> **Source**: `ev-000039` · `ev-000040` · `ref:5f08fc615f`

### 10. Impersonate a SYSTEM token

`T1134.001` · Confidence **Medium** · Static

The component running as LocalSystem can duplicate the system token and switch to the active console session, thereby performing operations in the logged-on user's desktop context.

> **Evidence**: Static: combination of svcutil.Run/nativeDuplicateTokenEx/nativeWTSEnumerateSessions/activeSessionID/nativeSetTokenInformation applies the service token to the active session; can be combined with SendSAS to send Ctrl+Alt+Del.
> 
> **Source**: `ev-000038` · `ref:f6e31aff31`


## IOCs (defanged)

### Network

> Grading basis: network targets are all sample-specific addresses and are treated as **high confidence**; the "Dynamic observation" column indicates whether verification has been done in a controlled environment.

:::caution
**Pending dynamic verification**: the addresses above were obtained from static analysis; under the analysis environment's network isolation, no successful connection or session was observed, and the real C2 responses and delivered content remain unknown.
:::

| Type | Value | Port | Role | Evidence source | Dynamic observation |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://agentupdate[.]fleetdeck[.]io` | 443 | download | Static | ⏳ Not observed |

### Host

> Auto-grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe` (high confidence)
- `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent.exe` (high confidence)
- `%ProgramFiles(x86)%\FleetDeck Agent\deployment.json` (high confidence)
- `%TEMP%\FleetDeck\*.log` (high confidence)
- `%TEMP%\*.msi` (high confidence)

**Registry**

- `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service` (high confidence)
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service` (high confidence)
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{91D2B1CB-907C-4D2E-BA94-4205540E5C02}` (high confidence)

**Service**

- `FleetDeck Agent Service` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `deployment_id` | `a73b1966-b842-4838-9d4b-f5f47b0f7d9b` | Yes | Static |
| `service_name` | `FleetDeck Agent Service` | Yes | Dynamic |
| `install_path` | `%ProgramFiles(x86)%\FleetDeck Agent` | Yes | Dynamic |
| `c2_hosts` | `agentupdate[.]fleetdeck[.]io` | Yes | Static |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io/latest.json` | Yes | Static |
| `ipc_endpoint` | `127.0.0[.]1:5315 (mutual TLS)` | No | Static |
| `encryption_algo` | `TLS 1.2/1.3 (HTTPS, DoT, mutual TLS local IPC)` | No | Static |
| `product_code` | `{91D2B1CB-907C-4D2E-BA94-4205540E5C02}` | No | Static |
| `upgrade_code` | `{78E67FF0-9BF1-4715-9385-FF4FD7BD8ECB}` | No | Static |
| `ask_for_name` | `false` | No | Static |

## Detection and mitigation recommendations

- **Network side**: block or closely monitor `hxxps://agentupdate[.]fleetdeck[.]io` (port 443); use DNS/proxy logs to trace historical resolution and connections to the same target.
- **Host side**: investigate the creation/writes of `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe`, `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent.exe`, and `%ProgramFiles(x86)%\FleetDeck Agent\deployment.json` and their parent process chains to confirm whether these are sample drop or persistence locations.
- **Persistence check**: check registry `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service` and `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service`; service `FleetDeck Agent Service`; and compare against the host's service/scheduled task baseline.

> The above is a draft handling recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## What not to misjudge

:::important
The following conclusions are **easy to misjudge**; take care when citing this report.

- Do not judge the file as a completely harmless ordinary installer just because it carries a digital signature and a vendor domain: after execution it registers a LocalSystem auto-start service and continuously contacts the update domain.
- No file encryption, ransom notes, credential theft, or lateral propagation was observed; do not report it as ransomware, stealer, or worm.
- No complete remote-control session or real command interaction was obtained; do not claim a confirmed active backdoor or a specific RAT family.
- The sample itself does not embed the remote-management payload fleetdeck_agent.exe; that file is downloaded by the service at runtime, so do not claim this file is the complete RAT payload.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | Yes (stage2 `bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863`) |

**Limitations and pending verification**

1. For the update domain, only DNS resolution and 443 connection attempts were obtained; no complete TLS session or HTTP response was captured, so the c2 entry is marked static with pending_dynamic_verify=true.
2. No actual download or dropping of fleetdeck_agent.exe was observed within the dynamic window; the update package contents and the real management relay address cannot be confirmed.
3. The SafeBoot network-mode registry write and deployment.json file creation did not appear in this run's system audit events; those behaviors were judged from static code and command formats.
4. No actual sessions of remote command execution, screen control, or file transfer were observed; the remote-control capability is judged from the static capability surface.
5. deployment_id is a tenant/deployment identifier rather than a network address; whether this sample is used for authorized management still needs confirmation from the deployment context and the end user.

## Evidence index

<details>
<summary>Expand 21 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | static.hashes | Sample sha256=45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af, size 4,391,192 bytes |
| `ref:751921677c` | static.pe | PE32 GUI, 7 sections, entry RVA 0x60300, .data/.rsrc high entropy, SECURITY directory contains an 8,984-byte signature |
| `ref:2068ff1abe` | static.certificate | PKCS#7 certificate chain: Fleetdeck Inc. issued by SSL.com Code Signing Intermediate CA ECC R2 |
| `ref:395465c5d6` | static.strings | Strings include fleetdeck_agent_svc.exe, FleetDeck Agent, WiX custom actions, Go runtime symbols, and multiple GUIDs |
| `ref:12a8d34cd0` | static.extract | Locates the 0x255000-byte MSI at 0x1b9460 and the 36-byte deploymentID a73b1966-b842-4838-9d4b-f5f47b0f7d9b at the end of the file |
| `ref:697913271a` | static.msi | MSI tables: ServiceInstall=FleetDeck Agent Service, LocalSystem, auto-start; CustomAction passes -deploymentID; ProductCode/UpgradeCode |
| `ref:930a566da4` | static.extract | Extracts fleetdeck_agent_svc.exe from the embedded MSI's agent_svc.cab, size 6,256,920 bytes |
| `ev-000019` | static.hashes | Service component sha256=bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863 |
| `ev-000028` | decompile | main.initAgent calls UpdateFirewallRule with target path fleetdeck_agent.exe |
| `ev-000034` | decompile | main.writeDeployment writes deployment.json as {"id":"%v","desiredName":"%v"} |
| `ref:403e808fd4` | static.strings | 0x36e74a hits hxxps://agentupdate[.]fleetdeck[.]io; 0x764bad hits /latest.json |
| `ev-000039` | decompile | updater.Update concatenates the update address, requests latest.json, extracts the archive, and calls onNewUpdate |
| `ev-000043` | decompile | main.startIpcServer establishes a mutual TLS listener on 127.0.0[.]1:5315 |
| `ref:8654e0f88f` | static.strings | SafeBoot registry path format string HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s and reg ADD arguments |
| `ref:0d4cfd9e8b` | static.strings | New-NetFirewallRule inbound allow command template with parameterized program path |
| `ref:9c8e3f2450` | dynamic.watch | Isolated sandbox detonation complete: memory dump and network monitoring finished while the process was alive; artifacts packaged |
| `ref:450b033a34` | dynamic.telemetry | Audit events: 7045 service installation, FleetDeck Agent Service registry Start=2, service command line contains deploymentID, DNS query for agentupdate[.]fleetdeck[.]io, update failure retries |
| `ref:03e73bfe17` | dynamic[.]network | Network monitoring: fleetdeck_agent_svc.exe queries agentupdate[.]fleetdeck[.]io, connects to 192[.]0[.]2[.]123:443, and attempts 1[.]1[.]1[.]1/8[.]8[.]8[.]8/9[.]9[.]9[.]9:853 |
| `ref:1292266eb4` | dynamic.memory | Timeline and memory dump: service process 7464 loads ws2_32/dnsapi/iphlpapi/FWPUCLNT; no injection or code replacement observed |
| `telemetry:45e1792d` | Dynamic telemetry | Dynamic telemetry recorded: 1 new service (FleetDeck Agent Service); 2 new certificates in the certificate store; 6 registry events from monitored components; 143 process/file events from monitored components; 1 ETW short-lived process event; 1 system service event; 24 filtered tool/system noise entries |
| `etw:45e1792d:7404` | Process event monitoring | Short-lived process event: 45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af.exe (pid 7404; MD5=51F441C5A046F14E2B90E354663ADDB4,SHA256=45E1792D302E729AD59E37382EEDFFFD44BD69CA625C396015AC3471391990AF,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0) |

</details>

---

_The sample in this report is not public; IOCs are defanged and intended for security research only._
