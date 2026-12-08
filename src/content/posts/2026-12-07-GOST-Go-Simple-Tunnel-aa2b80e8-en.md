---
title: "Malware Sample Analysis: GOST (Go Simple Tunnel) · (PE · exe · aa2b80e8)"
listTitle: "GOST (Go Simple Tunnel) · aa2b80e8"
published: 2026-12-07
draft: false
description: "Gray/PUA (high confidence): GOST (Go Simple Tunnel) · backdoor · difficulty medium · dynamic sandbox + static decompilation"
tags: ["GOST (Go Simple Tunnel)", "backdoor", "PE"]
family: "GOST (Go Simple Tunnel)"
behaviors: ["backdoor"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "高"
analysisMethod: "Dynamic sandbox analysis + static decompilation"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-07-GOST-Go-Simple-Tunnel-aa2b80e8"
---

> [!CAUTION]
> **Verdict: Gray/PUA** · Family **GOST (Go Simple Tunnel)** · Confidence **High**
> 
> Aliases: gost, go-gost, Go Simple Tunnel
> 
> Build information, version banners and package symbols all point consistently to the open-source go-gost tunnel program (Go 1.23/Windows amd64, gost x v0.3.1); the binary carries no service configuration, account, remote address or any encrypted payload. Its capabilities are multi-protocol proxying, tunnel encapsulation and a local management API, making it a dual-use tool that can be abused. In the isolated dynamic environment the sample started and stayed resident normally, but no outbound connection, persistence, injection or dropped files were observed, so it is judged as PUA (riskware) rather than a specific malicious family.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **GOST (Go Simple Tunnel)** · aliases gost, go-gost, Go Simple Tunnel |
| Confidence | **High** |
| Behavior class | backdoor |
| Difficulty | medium |
| First seen | 2026-12-05 23:50:48 |
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Launches as a service host</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Config-driven, no built-in C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Multi-protocol listeners</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Tunnel encapsulation</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1572</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">No outbound after startup</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">Dynamic</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673` |
| MD5 | _not recorded_ |
| Size | 30,315,008 bytes (28.9 MB) |
| Type | PE · `exe` |
| IMPHASH | `b196866f0bf37f1f128fa153413b744f` |
| TLSH | `T1EA673847E86141E4C9EDC634C6668257BBB17C494B2433D76BA0F6242FB6BC0A7BE350` |
| Compile time | Invalid (0) |
| Digital signature | No signature table |
| Highest section entropy | 6.16 (`.text`) |
| PDB path | _not recorded_ |

## Behavior Analysis

**8** behaviors in total, each backed by evidence; **6** are statically obtainable and **2** were obtained through dynamic analysis.

### 1. Launches as a service host

`T1569.002` · Confidence **High** · Static

main.main creates the program object and then calls go-svc's Run, handing itself to the Windows Service Control Manager or a console host; the same executable can both run in the console and be registered as a service for the SCM to launch.

> **Evidence**: VA 0x119b6e0 main.main: newobject(program) → call 0xe268e0 github[.]com/judwhite/go-svc.Run → log.Fatal
> 
> **Source**: `ref:8397017d47` · `ref:b4b4f0950e`

### 2. Config-driven, no built-in C2

`T1090` · Confidence **High** · Static

program.Init reads service, listener and forwarding configuration from gost.yaml/gost.json (or the -C argument) in the current directory; a full-file scan found no embedded service configuration, accounts or remote node addresses.

> **Evidence**: strings 'gost.yaml' 'gost.json'; symbol github[.]com/go-gost/x/config.(*Config).ReadFile; no embedded yaml/json configuration
> 
> **Source**: `ref:de79c1bc9e` · `ref:b4b4f0950e`

### 3. Multi-protocol proxy listeners

`T1090` · Confidence **High** · Static

Built-in listeners for tcp/udp/tls/ws/kcp/quic/grpc and handlers for socks4/socks5, http, relay, ss, sshd, tun/tap can provide proxy entry points on any port according to configuration.

> **Evidence**: package symbols github[.]com/go-gost/x/listener/{tcp,udp,tls,ws,kcp,quic,grpc}, handler/{socks5,http,relay,ss,sshd,tun,tap}; strings 'bind on %s OK', 'socks5: BIND is disabled'
> 
> **Source**: `ref:de79c1bc9e` · `ref:b4b4f0950e`

### 4. Tunnel protocol encapsulation

`T1572` · Confidence **High** · Static

Supports TLS, HTTP2/HTTP3 (QUIC), KCP, WebSocket, gRPC, DTLS and SSH transport, encapsulating proxy traffic into common application-layer protocols to cross boundaries.

> **Evidence**: package symbols go-gost/x/dialer/{quic,http2,http3,grpc,mtls,sshd,dtls}; strings 'quic/v1' 'h2c' 'kcp.keepalive'; shadowsocks dependency
> 
> **Source**: `ref:de79c1bc9e`

### 5. Multi-hop proxy chain forwarding

`T1090.003` · Confidence **High** · Static

The chain/forward/connector/selector components can hand inbound connections to the next-hop node, with weights, failure retry and node selection, forming a multi-level proxy chain.

> **Evidence**: package symbols go-gost/x/chain, connector, selector; strings 'connect %s/%s', 'tunnel.weight', 'node %s match request', 'connect to node=%s tunnel=%s connector=%s OK'
> 
> **Source**: `ref:de79c1bc9e` · `ref:b4b4f0950e`

### 6. Built-in HTTP management API

`T1071.001` · Confidence **Medium** · Static

A gin-based HTTP management interface and Prometheus metrics (service add/remove, configuration read/write, traffic statistics) are compiled in, allowing the running proxy to be managed over the network.

> **Evidence**: dependency github[.]com/gin-gonic/gin; strings '/config/services', 'gost_services', 'Current number of services'; swagger definition x-go-package: github[.]com/go-gost/x/api
> 
> **Source**: `ref:de79c1bc9e` · `ref:b4b4f0950e`

### 7. No outbound activity after launch

`T1090` · Confidence **High** · Dynamic

In the isolated dynamic environment the sample was launched by a parent process and ran as a console process, creating no child processes during that time; network monitoring recorded no DNS/TCP/UDP requests from the process, and no callback or download behavior appeared.

> **Evidence**: dynamic timeline pid=1480 born 04:33:04; no record of this pid anywhere in the network monitoring log; no child processes in the process list
> 
> **Source**: `ref:142372d0a4`

### 8. No persistence at runtime

`T1090` · Confidence **Medium** · Dynamic

During runtime, system telemetry showed the sample creating no services, writing no Run keys and registering no scheduled tasks; full-process memory forensics found no injection, IAT hooks, header modification or replaced code.

> **Evidence**: dynamic timeline shows only the analysis tool's own service/file events while the process was alive; full-process memory scan summary Hooked=0/Replaced=0/IAT Hooks=0/Implanted=0
> 
> **Source**: `ref:142372d0a4`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end of this report for the reason).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `config_file` | `gost.yaml / gost.json (in the process's current working directory), or a path specified via -C` | Yes | Static |
| `embedded_config` | `none (no embedded service, listen address, credential or remote node was found in the binary)` | Yes | Static |
| `authentication` | `defined by auther/whitelist in the configuration; the sample has no default credentials` | No | Static |

## Detection and Mitigation Recommendations

- This report recovered no IOCs directly usable for blocking; hunt using the static fingerprints and behavior characteristics in "Sample Identification", and verify in an isolated environment.

> The above is a draft remediation recommendation based on this report's evidence; blocking/alerting rules must be validated in the target environment before deployment.

## Avoid Misjudgment

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- Do not conclude that it is a dropper/loader just because of a random hash-like filename or its presence in quarantine: the sample itself is a complete gost tunnel program with no built-in payload, configuration or outbound address.
- Do not misread metric names such as gost_services or the swagger documentation path (/config/services) as a built-in C2 or remote-control panel address; these are the tool's own API definitions.
- Do not assume injection or anti-debugging just because VirtualAlloc/LoadLibraryW/SetThreadContext appear in the import table: these are static imports of the Go runtime, and dynamic memory scanning found no trace of injection.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Dynamic sandbox analysis + static decompilation |
| Unpacking | No |

**Limitations and pending verification**

1. The sample is a configuration/command-line-driven tunnel tool; during isolated deployment no arguments were provided and there was no gost.yaml/gost.json in the working directory, so the actual listening ports, forwarding chains or management API could not be observed; its real use depends on the configuration supplied by the distributor, which cannot be obtained from the sample.
2. No network session was captured at runtime (no DNS/TCP/UDP records), so the remote nodes, proxy ports or authentication method cannot be confirmed.
3. System telemetry consists mainly of system-level events and did not capture the sample's standard output, so its startup help/error text cannot be confirmed, nor can very short-lived local socket operations be ruled out.
4. The binary is highly consistent with the public gost release, but minor source changes at build time cannot be ruled out; attribution to a specific delivery campaign requires the delivery chain and configuration files.

## Evidence Index

<details>
<summary>Expand 9 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ref:4460c0f41d` | Sample triage | Hash/imphash/8 sections/1 imported DLL with 48 symbols, packing score=0, no structural anomalies |
| `ref:f2fbf1962d` | PE structure parsing | PE32+ AMD64 console program, entry RVA 0x7FB80, section table contains .symtab, no resource/debug/certificate directories |
| `ref:68f1be2122` | Import table parsing | Only 48 runtime APIs from kernel32.dll (VirtualAlloc/CreateThread/LoadLibraryW, etc.), consistent with Go static linking |
| `ref:de79c1bc9e` | String extraction | 75801 ASCII/127 UTF16 strings; 'Go build ID', 'go 1.23', gost configuration and protocol text, gin/swagger API definitions |
| `ref:8397017d47` | disasm.function | VA 0x119b6e0 main.main: newobject(program) then calls go-svc.Run, with log.Fatal on failure |
| `ref:b4b4f0950e` | evidence.record | Script parses Go buildinfo/pclntab: path=github[.]com/go-gost/gost/cmd/gost, x v0.3.1; 36995 functions; no custom loader in the main package; no embedded configuration |
| `ref:142372d0a4` | Dynamic analysis platform | Detonated in an isolated dynamic environment: pid 1480 starts and stays resident, no child processes; three memory dumps; no traffic from the process in network monitoring; full-process scan found 0 suspicious items |
| `telemetry:aa2b80e8` | Dynamic telemetry | Dynamic telemetry recorded: 105 process/file events from monitoring components; 1 ETW short-lived process event; 24 tool/system noise items filtered out |
| `etw:aa2b80e8:1480` | Process event monitoring | Short-lived process event: aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673.exe (pid 1480; MD5=750E7BBFCDA2E5D39D31CCF82A376488, SHA256=AA2B80E886C4F93400F919EA0E15392CD2CB3D44320B1440CFBACE17B3D2C673, IMPHASH=B196866F0BF37F1F128FA153413B744F) |

</details>

---

_The sample in this report is not public; IOCs are defanged and are for security research only._
