---
title: "恶意样本分析：FleetDeck Agent（PE · exe · 45e1792d）"
listTitle: "FleetDeck Agent · 45e1792d"
published: 2026-12-04
draft: false
description: "灰色/PUA（置信度高）：FleetDeck Agent · rat/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["FleetDeck", "rat", "downloader", "PE"]
family: "FleetDeck Agent"
behaviors: ["rat", "downloader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **FleetDeck Agent** · 置信度 **高**
> 
> 别名：FleetDeck、FleetDeck Agent Service、fleetdeck_installer、FleetDeck RMM
> 
> 该文件是经 Authenticode 签名（主体 Fleetdeck Inc.）的 FleetDeck Agent 安装器：内嵌 MSI 与 Go 编写的装机/服务组件，运行时以 SYSTEM 权限安装自启服务，向 agentupdate[.]fleetdeck[.]io 轮询更新，并提供本地双向 TLS IPC、防火墙放行、安全模式服务例外与远程会话令牌复制等能力。它没有表现出加密勒索、凭据窃取或破坏性行为，但具备完整的远程监控与远程控制部署能力，属于典型的可被滥用的 RMM/远程管理类风险软件，故判为 PUA 而非确认的恶意载荷。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **FleetDeck Agent** · 别名 FleetDeck、FleetDeck Agent Service、fleetdeck_installer、FleetDeck RMM |
| 置信度 | **高** |
| 行为类 | rat · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-04 14:53:07 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">释放并安装MSI包</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注册系统自启服务</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">轮询更新服务器</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">用DoT解析域名</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">写入部署标识</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1072</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af` |
| MD5 | _未记录_ |
| 大小 | 4,391,192 字节（4.2 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `9cbefe68f395e67356e2a5d8d1b285c0` |
| TLSH | _未采集_ |
| 编译时间 | 无效（0） |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 7.90（`.data`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **4** 条静态可得、**6** 条经动态分析取得。

### 1. 释放并安装MSI包

`T1218.007` · 置信度 **高** · 动态

把内置的 2,445,312 字节 MSI 写入临时文件，再调用 Windows Installer 静默安装，落盘服务程序 fleetdeck_agent_svc.exe。

> **证据**：静态：文件偏移 0x1b9460 起为 MSCF/OLE 复合文档，main.main 写入 0x255000 字节并调用 MsiSetInternalUI/MsiInstallProduct；动态：系统审计事件显示 msiexec.exe 在 %ProgramFiles(x86)%\FleetDeck Agent 下创建 fleetdeck_agent_svc.exe。
> 
> **来源**：`ref:12a8d34cd0` · `ref:930a566da4` · `ref:697913271a` · `ref:450b033a34`

### 2. 注册系统自启服务

`T1543.003` · 置信度 **高** · 动态

将自身注册为名为 FleetDeck Agent Service 的自动启动 Windows 服务，以 LocalSystem 身份运行，实现开机持久化。

> **证据**：静态：MSI ServiceInstall 行 installservice/Start=2/LocalSystem；动态：服务安装事件 7045 与注册表 HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service 的 ImagePath、Start=2 写入。
> 
> **来源**：`ref:697913271a` · `ref:9c8e3f2450` · `ref:450b033a34` · `ref:29848e36b7`

### 3. 轮询更新服务器

`T1071.001` · 置信度 **高** · 动态

服务启动后周期性解析并连接 agentupdate[.]fleetdeck[.]io 的 443 端口，请求 /latest.json 以获取新版本信息与更新包。

> **证据**：静态：0x36e74a 处字符串 hxxps://agentupdate[.]fleetdeck[.]io，0x764bad 处 /latest.json，updater.Update 拼接该地址；动态：DNS 事件与网络监控记录 fleetdeck_agent_svc.exe 多次查询 agentupdate[.]fleetdeck[.]io 并连接 192[.]0[.]2[.]123:443。
> 
> **来源**：`ref:403e808fd4` · `ref:4b28a649b3` · `ref:03e73bfe17` · `ref:450b033a34`

### 4. 用DoT解析域名

`T1071.004` · 置信度 **高** · 动态

通过 DNS over TLS 向公共解析服务发起 853 端口查询，绕过本地 DNS 日志与明文 DNS 监控。

> **证据**：静态：robustdns 包与 dns[.]quad9[.]net、cloudflare-dns[.]com 常量；动态：网络监控记录服务进程对 1[.]1[.]1[.]1:853、8[.]8[.]8[.]8:853、9[.]9[.]9[.]9:853 的多次 TCP 连接。
> 
> **来源**：`ref:f6e31aff31` · `ref:03e73bfe17`

### 5. 写入部署标识

`T1072` · 置信度 **高** · 动态

从命令行接收 -deploymentID 参数，并将其写入安装目录下的 deployment.json，作为该代理所属部署/租户的标识。

> **证据**：静态：main.writeDeployment 以格式 {\n\t"id": "%v",\n\t"desiredName": "%v"\n} 写入 deployment.json；动态：服务进程命令行包含 -deploymentID a73b1966-b842-4838-9d4b-f5f47b0f7d9b -askForName=0。
> 
> **来源**：`ev-000034` · `ref:12a8d34cd0` · `ref:450b033a34`

### 6. 放开防火墙入站

`T1562.004` · 置信度 **高** · 动态

服务启动后调用 PowerShell 的 New-NetFirewallRule 为代理程序创建入站放行规则，规则名由服务名加 Command 组成。

> **证据**：静态：main.initAgent 调用 UpdateFirewallRule，格式串 New-NetFirewallRule -DisplayName '%s' -Name '%s' -Direction Inbound -Program '%s' -Action Allow（0x37ae62）；动态：服务进程派生 powershell.exe 执行 New-NetFirewallRule。
> 
> **来源**：`ref:0d4cfd9e8b` · `ref:8c0ca44125` · `ref:450b033a34`

### 7. 注册安全模式例外

`T1112` · 置信度 **高** · 静态

通过 reg.exe 在 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network 下为服务名创建 REG_SZ 值 Service，使代理在带网络的安全模式下仍可启动。

> **证据**：静态：main.addSafeBootSvcException 拼接 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s 并执行 reg ADD ... /VE /T REG_SZ /F /D Service（0x779127）。
> 
> **来源**：`ref:8654e0f88f` · `ev-000041`

### 8. 建立本地加密IPC

`T1559` · 置信度 **高** · 静态

在 127.0.0[.]1:5315 上启动要求客户端证书校验的 TLS 服务，并通过 IPC_CREDENTIALS 环境变量把凭据传给子代理，用于本地控制通道。

> **证据**：静态：main.startIpcServer 使用 crypto/tls 监听 127.0.0[.]1:5315 且 ClientAuth=4（RequireAndVerifyClientCert）；main.createIpcCredsEnv 生成 IPC_CREDENTIALS=%s 注入子进程环境。
> 
> **来源**：`ev-000043` · `ev-000042` · `ref:f6e31aff31`

### 9. 自更新替换服务

`T1105` · 置信度 **高** · 静态

下载并解压更新包后，通过 svcutil.ReplaceSvcExe 覆盖自身服务程序并重启服务，实现长期驻留与版本维持。

> **证据**：静态：updater.Update 请求 /latest.json、下载 zip、updater.unzip 解压后调用 svcutil.ReplaceSvcExe/RestartSvc；main.(*osctl_windows).onInitSvc 在更新后替换服务可执行文件。
> 
> **来源**：`ev-000039` · `ev-000040` · `ref:5f08fc615f`

### 10. 伪装SYSTEM令牌运行

`T1134.001` · 置信度 **中** · 静态

以 LocalSystem 运行的组件可复制系统令牌并切换到活动控制台会话，从而在登录用户桌面上下文中执行操作。

> **证据**：静态：svcutil.Run/nativeDuplicateTokenEx/nativeWTSEnumerateSessions/activeSessionID/nativeSetTokenInformation 组合，将服务令牌用于活动会话；可配合 SendSAS 发送 Ctrl+Alt+Del。
> 
> **来源**：`ev-000038` · `ref:f6e31aff31`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://agentupdate[.]fleetdeck[.]io` | 443 | download | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe`（高置信）
- `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent.exe`（高置信）
- `%ProgramFiles(x86)%\FleetDeck Agent\deployment.json`（高置信）
- `%TEMP%\FleetDeck\*.log`（高置信）
- `%TEMP%\*.msi`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service`（高置信）
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{91D2B1CB-907C-4D2E-BA94-4205540E5C02}`（高置信）

**服务**

- `FleetDeck Agent Service`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `deployment_id` | `a73b1966-b842-4838-9d4b-f5f47b0f7d9b` | 是 | 静态 |
| `service_name` | `FleetDeck Agent Service` | 是 | 动态 |
| `install_path` | `%ProgramFiles(x86)%\FleetDeck Agent` | 是 | 动态 |
| `c2_hosts` | `agentupdate[.]fleetdeck[.]io` | 是 | 静态 |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io/latest.json` | 是 | 静态 |
| `ipc_endpoint` | `127.0.0[.]1:5315（双向 TLS）` | 否 | 静态 |
| `encryption_algo` | `TLS 1.2/1.3（HTTPS、DoT、双向 TLS 本地 IPC）` | 否 | 静态 |
| `product_code` | `{91D2B1CB-907C-4D2E-BA94-4205540E5C02}` | 否 | 静态 |
| `upgrade_code` | `{78E67FF0-9BF1-4715-9385-FF4FD7BD8ECB}` | 否 | 静态 |
| `ask_for_name` | `false` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://agentupdate[.]fleetdeck[.]io`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe`、`%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent.exe`、`%ProgramFiles(x86)%\FleetDeck Agent\deployment.json` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service`、`HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service`；服务 `FleetDeck Agent Service`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能因为文件带数字签名与厂商域名就判定为完全无害的普通安装包：运行后会注册 LocalSystem 自启服务并持续外联更新域。
- 未观察到文件加密、勒索提示、凭据窃取或横向传播行为，不能报为 ransomware、stealer 或蠕虫。
- 未取得完整的远程控制会话或真实指令交互，不能声称已确认的活跃后门或具体远控家族。
- 样本本体未内嵌远端管理载荷 fleetdeck_agent.exe，该文件由服务在运行时下载，不能声称本文件即完整 RAT 载荷。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863`） |

**局限与待验证**

1. 更新域只取得 DNS 解析与 443 连接尝试，未获得完整 TLS 会话或 HTTP 响应，故 c2 条目标为 static 且 pending_dynamic_verify=true。
2. 动态窗口内未观察到 fleetdeck_agent.exe 的实际下载与落地，更新包内容与真实管理中继地址无法确认。
3. SafeBoot 网络模式注册表写入与 deployment.json 文件创建未在本次系统审计事件中出现，相关行为依据静态代码与命令格式判定。
4. 未观察到远程指令执行、屏幕控制或文件传输的实际会话，远程控制能力为静态能力面判定。
5. deployment_id 是租户/部署标识而非网络地址；该样本是否为授权管理用途仍需结合部署上下文与最终用户确认。

## 证据索引

<details>
<summary>展开 21 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | static.hashes | 样本 sha256=45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af，大小 4,391,192 字节 |
| `ref:751921677c` | static.pe | PE32 GUI，7 个节，入口 RVA 0x60300，.data/.rsrc 高熵，SECURITY 目录含 8,984 字节签名 |
| `ref:2068ff1abe` | static.certificate | PKCS#7 证书链：Fleetdeck Inc. 由 SSL.com Code Signing Intermediate CA ECC R2 签发 |
| `ref:395465c5d6` | static.strings | 字符串含 fleetdeck_agent_svc.exe、FleetDeck Agent、WiX 自定义动作、Go 运行时符号与多个 GUID |
| `ref:12a8d34cd0` | static.extract | 定位 0x1b9460 处 0x255000 字节 MSI 与文件尾部 36 字节 deploymentID a73b1966-b842-4838-9d4b-f5f47b0f7d9b |
| `ref:697913271a` | static.msi | MSI 表：ServiceInstall=FleetDeck Agent Service、LocalSystem、自动启动；CustomAction 传 -deploymentID；ProductCode/UpgradeCode |
| `ref:930a566da4` | static.extract | 从内嵌 MSI 的 agent_svc.cab 解出 fleetdeck_agent_svc.exe，大小 6,256,920 字节 |
| `ev-000019` | static.hashes | 服务组件 sha256=bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863 |
| `ev-000028` | decompile | main.initAgent 调用 UpdateFirewallRule，目标路径为 fleetdeck_agent.exe |
| `ev-000034` | decompile | main.writeDeployment 将 deployment.json 写为 {"id":"%v","desiredName":"%v"} |
| `ref:403e808fd4` | static.strings | 0x36e74a 命中 hxxps://agentupdate[.]fleetdeck[.]io；0x764bad 命中 /latest.json |
| `ev-000039` | decompile | updater.Update 拼接更新地址、请求 latest.json、解压并调用 onNewUpdate |
| `ev-000043` | decompile | main.startIpcServer 在 127.0.0[.]1:5315 建立双向 TLS 监听 |
| `ref:8654e0f88f` | static.strings | SafeBoot 注册表路径格式串 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s 与 reg ADD 参数 |
| `ref:0d4cfd9e8b` | static.strings | New-NetFirewallRule 入站放行命令模板，程序路径参数化 |
| `ref:9c8e3f2450` | dynamic.watch | 隔离沙箱引爆完成：进程存活期内完成内存转储与网络监控，产物已打包 |
| `ref:450b033a34` | dynamic.telemetry | 审计事件：7045 服务安装、FleetDeck Agent Service 注册表 Start=2、服务命令行含 deploymentID、DNS 查询 agentupdate[.]fleetdeck[.]io、更新失败重试 |
| `ref:03e73bfe17` | dynamic[.]network | 网络监控：fleetdeck_agent_svc.exe 查询 agentupdate[.]fleetdeck[.]io，连接 192[.]0[.]2[.]123:443，并尝试 1[.]1[.]1[.]1/8[.]8[.]8[.]8/9[.]9[.]9[.]9:853 |
| `ref:1292266eb4` | dynamic.memory | 时间线与内存转储：服务进程 7464 加载 ws2_32/dnsapi/iphlpapi/FWPUCLNT，未见注入或代码替换 |
| `telemetry:45e1792d` | 动态遥测 | 动态遥测记录到：新增服务 1 个（FleetDeck Agent Service）；证书库新增 2 张；监控组件 注册表事件 6 条；监控组件 进程/文件事件 143 条；ETW 短命进程事件 1 条；系统服务事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:45e1792d:7404` | 进程事件监控 | 短命进程事件：45e1792d302e729ad59e37382eedfffd44bd69ca625c396015ac3471391990af.exe（pid 7404；MD5=51F441C5A046F14E2B90E354663ADDB4,SHA256=45E1792D302E729AD59E37382EEDFFFD44BD69CA625C396015AC3471391990AF,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
