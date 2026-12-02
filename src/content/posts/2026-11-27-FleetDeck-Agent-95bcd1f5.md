---
title: "恶意样本分析：FleetDeck Agent（PE · exe · 95bcd1f5）"
published: 2026-11-27
draft: false
description: "灰色/PUA（置信度高）：FleetDeck Agent · rat/implant · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["FleetDeck","rat","implant","PE"]
listTitle: "FleetDeck Agent · 95bcd1f5"
family: "FleetDeck"
behaviors: ["rat","implant"]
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
> 别名：FleetDeck RMM、Fleetdeck Inc. Agent Installer、FleetDeck Agent Service
> 
> 该文件是 FleetDeck（fleetdeck[.]io）商业远程监控管理（RMM）代理的按租户定制安装器，具有有效的 Fleetdeck Inc. Authenticode 签名与可信时间戳；Go 构建信息为 fleetdeck[.]io/prototype3/agent_installer，内嵌 MSI 解出 fleetdeck_agent_svc.exe（同样厂商签名）。隔离沙箱中运行后无需交互即完成安装：释放 MSI、写入 Program Files (x86)\FleetDeck Agent、注册 LocalSystem 自启动服务、添加入站防火墙放行规则、以 SYSTEM 启动代理，并外联 agentupdate[.]fleetdeck[.]io:443 与 1.1.1[.]1/8.8.8[.]8/9.9.9[.]9:853。其能力面（IPC 控制通道、PowerShell 执行、进程/会话枚举、自更新）属远控管理工具，未观察到窃密、勒索或破坏行为，因此按潜在不受欢迎的远程管理软件（PUA/风险软件）定级，而非通用木马。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **FleetDeck Agent** · 别名 FleetDeck RMM、Fleetdeck Inc. Agent Installer、FleetDeck Agent Service |
| 置信度 | **高** |
| 行为类 | rat · implant |
| 难度 | medium |
| 首次出现 | 2026-11-27 07:08:49 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">读取尾部部署配置</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">释放内嵌MSI安装包</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">注册LocalSystem服务</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">添加防火墙放行规则</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">以SYSTEM运行代理</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045` |
| MD5 | _未记录_ |
| 大小 | 4,391,192 字节（4.2 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **2** 条静态可得、**7** 条经动态分析取得。

### 1. 读取尾部部署配置

`T1027` · 置信度 **高** · 动态

安装器从自身文件末尾读取 37 字节部署标识，并把该标识作为 -deploymentID 参数传入内嵌 MSI 安装流程，实现按租户定制的一键部署。

> **证据**：文件偏移 0x4300F3 起至 EOF 为 4c503ba7-2709-453a-a16a-214a021c7ac7\0；动态命令行 "...\fleetdeck_agent_svc.exe" -deploymentID 4c503ba7-2709-453a-a16a-214a021c7ac7 -askForName=0；字符串 Error reading exe / Error getting exePath
> 
> **来源**：`ref:3bbc667078` · `ref:32524abab2` · `ref:35967c0737` · `ev-000023`

### 2. 释放内嵌MSI安装包

`T1027.009` · 置信度 **高** · 动态

从 .data 内释放约 2.4 MB 的 MSI/CAB（内含 fleetdeck_agent_svc.exe），由 Windows Installer 静默安装到 C:\Program Files (x86)\FleetDeck Agent。

> **证据**：.data 偏移 0x1B9460 起为 OLE 复合文档，CAB 以 LZX:21 解出 6,256,920 字节 agent；动态 msiexec.exe 进程及 File created: C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe（RuleName: EXE）
> 
> **来源**：`ref:3464699845` · `ref:4acd64714d` · `ref:12accd9dac` · `ev-000023`

### 3. 注册LocalSystem服务

`T1543.003` · 置信度 **高** · 动态

通过 MSI 创建自启动服务 FleetDeck Agent Service，ImagePath 指向安装目录下的代理程序，运行账户为 LocalSystem。

> **证据**：services.exe 写入 HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service\ImagePath 与 Start=0x2；服务表 account_name=LocalSystem、type=16、start=2
> 
> **来源**：`ref:35967c0737` · `ref:12accd9dac` · `ref:d53cd93eb0`

### 4. 添加防火墙放行规则

`T1562.004` · 置信度 **高** · 动态

安装流程与代理通过 PowerShell 执行 New-NetFirewallRule，为 fleetdeck_agent_svc.exe 添加入站放行规则。

> **证据**：动态 powershell.exe -Command "New-NetFirewallRule..."（两次）；服务内字符串 New-NetFirewallRule -DisplayName '%s' -Name '%s' -Direction Inbound -Program '%s' -Action Allow 及 svcutil.AddFirewallRule
> 
> **来源**：`ref:12accd9dac` · `ref:a5b9b09af8` · `ref:e782b02f36`

### 5. 以SYSTEM运行代理

`T1569.002` · 置信度 **高** · 动态

服务以 SYSTEM 身份启动代理进程，并内置令牌复制、进程枚举、会话枚举与用户会话内创建进程能力，便于远程运维。

> **证据**：动态进程 C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe 的 User=NT AUTHORITY\SYSTEM；符号 svcutil.nativeDuplicateTokenEx/nativeEnumProcesses/nativeWTSEnumerateSessions、CreateProcessAsUserW、AdjustTokenPrivileges
> 
> **来源**：`ref:12accd9dac` · `ref:94221741ac` · `ref:c1b647e8b6`

### 6. 外联更新服务器

`T1071.001` · 置信度 **高** · 动态

代理周期性解析 agentupdate[.]fleetdeck[.]io 并连接其 443 端口，检查并下载新版本更新包。

> **证据**：动态 DNS 查询 agentupdate[.]fleetdeck[.]io（QueryResults 192.0.2[.]123）及 fleetdeck_agent_svc.exe 发起 TCP 192.0.2[.]123:443；二进制字符串 hxxps://agentupdate[.]fleetdeck[.]io、/latest.json、updater.scheduledUpdateDuration
> 
> **来源**：`ref:12accd9dac` · `ref:94221741ac` · `ref:5403e75eac`

### 7. 使用DoH解析域名

`T1071.004` · 置信度 **高** · 动态

内置规避性 DNS 组件，使用 1.1.1[.]1/8.8.8[.]8/9.9.9[.]9 的 853 端口以及 cloudflare-dns[.]com、dns[.]google、dns[.]quad9[.]net 的加密 DNS 通道解析域名。

> **证据**：动态 TCP 1.1.1[.]1:853、8.8.8[.]8:853、9.9.9[.]9:853 连接（fleetdeck_agent_svc.exe）；字符串 [1.1.1.1]:853、[8.8.8.8]:853、[9.9.9.9]:853、cloudflare-dns[.]com、dns[.]google、dns[.]quad9[.]net、robustdns.HTTPSClient
> 
> **来源**：`ref:12accd9dac` · `ref:e782b02f36` · `ref:94221741ac`

### 8. 建立本地IPC通道

`T1559` · 置信度 **高** · 静态

启动命名管道 IPC 服务端，接受本机管理组件下发的指令消息，并维护服务生命周期与更新通知。

> **证据**：字符串 IPC server starting...、main.startIpcServer、main.ipcServerLoop、CreateNamedPipeW/NtCreateNamedPipeFile/ConnectNamedPipe；类型 main.IpcServer、agentcommon.AgentSvcMessage
> 
> **来源**：`ref:c1b647e8b6` · `ref:e782b02f36`

### 9. 内置PowerShell执行

`T1059.001` · 置信度 **中** · 静态

内置 powershell.exe 调用与命令执行封装，可按管理端指令执行系统命令（安装与运维用途）。

> **证据**：字符串 powershell.exe、fsutil.NativePowershellPath、osctl_windows.go、cmd.exe；安装流程中已实际派生 PowerShell 执行防火墙配置
> 
> **来源**：`ref:c1b647e8b6` · `ref:12accd9dac`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://agentupdate[.]fleetdeck[.]io` | 443 | download | 静态 | ⏳ 未观测 |
| other | `fleetdeck[.]io 管理云（租户由部署标识 4c503ba7-2709-453a-a16a-214a021c7ac7 决定，具体服务端地址未硬编码）` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe`

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\FleetDeck Agent Service`

**服务**

- `FleetDeck Agent Service（ImagePath="C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe"，Start=2 自动，运行账户 LocalSystem，type=16）`
- `FleetDeck Agent Service`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `deployment_id` | `4c503ba7-2709-453a-a16a-214a021c7ac7` | 是 | 静态 |
| `c2_hosts` | `agentupdate[.]fleetdeck[.]io` | 是 | 静态 |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io` | 是 | 静态 |
| `install_path` | `C:\Program Files (x86)\FleetDeck Agent` | 是 | 动态 |
| `service_name` | `FleetDeck Agent Service` | 是 | 动态 |
| `firewall_rule` | `New-NetFirewallRule 入站放行 fleetdeck_agent_svc.exe` | 是 | 动态 |
| `msi_product_code` | `{91D2B1CB-907C-4D2E-BA94-4205540E5C02}` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得判定为窃密木马：未观察到浏览器凭据、钱包、Cookie 或文件收集行为，CryptUnprotectData 仅出现在导入/能力面，不能据此宣称已窃取凭据。
- 不得判定为勒索或擦除：未观察到文件加密、卷影删除或勒索信。
- 不能断言部署标识 4c503ba7-2709-453a-a16a-214a021c7ac7 属于攻击者：只能确认安装包预置了该租户标识，归属需由 FleetDeck 侧核实。
- 不能称为无签名/伪造签名的恶意程序：该 PE 具有有效的 Fleetdeck Inc. Authenticode 签名，文件本身未被篡改。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `bd0285b480122f05ae85bae5edffa751095ddd216d05c04dafb204950b17c863`） |

**局限与待验证**

1. 沙箱未能解密 TLS，未取得 FleetDeck 更新/管理通道的完整请求与响应，因此 C2 相关条目按静态标注并保留动态待验证。
2. 部署标识 4c503ba7-2709-453a-a16a-214a021c7ac7 的租户归属与使用意图无法仅凭样本确认，需厂商或云端侧核实。
3. 管理端组件（远程屏幕/文件传输/命令面板）不在安装包内，远程控制类能力未在动态运行中实际触发。
4. CryptUnprotectData、Process32Next、WTSEnumerateSessions 等仅在导入/符号层可见，未观察到实际的凭据读取或横向移动行为。
5. 动态运行期间分析环境按设计关闭了实时防护，因此没有病毒查杀拦截记录可供参考。

## 证据索引

<details>
<summary>展开 20 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 md5/sha1/sha256 与大小 4,391,192 |
| `ref:bad435ab73` | PE 结构解析 | PE32 GUI、7 节、入口 RVA 0x60300、导入仅 kernel32 39 个符号、无异常 |
| `ref:802910cec3` | 样本分诊 | imphash 9cbefe68f395e67356e2a5d8d1b285c0；.data 熵 7.901、.rsrc 熵 7.867；无壳信号 |
| `ref:03ba408058` | strings(grep) | Go buildinfo 1.20.14；module fleetdeck[.]io/prototype3/agent_installer；字符串 FleetDeck Agent Installer |
| `ref:d53cd93eb0` | strings(grep) | WiX 3.11 MSI 表、ProductName FleetDeck Agent、ProductCode {91D2B1CB-...}、fleetdeck_agent_svc.exe、deploymentID 参数 |
| `ref:3464699845` | 7z | 内嵌 CAB 列表：fleetdeck_agent_svc.exe 6,256,920 字节，LZX:21 |
| `ref:4acd64714d` | 7z | MSI 复合文档内含 agent_svc.cab 2,108,754 字节 |
| `ref:94221741ac` | strings(grep) | 服务模块路径 fleetdeck[.]io/prototype3/go-libs/{svcutil,updater,robustdns,agentcommon}；hxxps://agentupdate[.]fleetdeck[.]io |
| `ref:e782b02f36` | strings(grep) | DoH/DoT 解析器常量、IPC 服务器、powershell.exe 与防火墙命令 |
| `ref:a5b9b09af8` | strings(grep) | New-NetFirewallRule 入站放行模板、MSI/服务安装字符串 |
| `ref:c1b647e8b6` | strings(grep) | IPC/令牌/会话/更新/命令执行相关符号与字符串 |
| `ref:32524abab2` | python(offset) | 部署标识在文件中的唯一出现位置及其上下文 |
| `ref:3bbc667078` | python(offset) | 文件最后 37 字节为部署标识+NUL，直至 EOF |
| `ev-000023` | evidence.record | 签名校验 Valid（Fleetdeck Inc.）、MSI 提取、服务哈希、EOF 部署标识 |
| `ref:5403e75eac` | 动态分析平台 | 隔离沙箱真实运行：进程启动、内存转储、时间线、产物打包并回滚 |
| `ref:12accd9dac` | telemetry+network | 进程/注册表/DNS 事件与网络连接日志：msiexec、服务、防火墙、agentupdate:443、DoH 853 |
| `ref:c9587a4ee2` | PE 结构解析 | 内嵌服务 PE32：6,256,920 字节、7 节、仅 kernel32 导入、无异常 |
| `ref:8259525918` | 字符串提取 | 服务二进制字符串统计（ascii 11,966 条） |
| `telemetry:95bcd1f5` | 动态遥测 | 动态遥测记录到：新增服务 1 个（FleetDeck Agent Service）；证书库新增 2 张；监控组件 注册表事件 6 条；监控组件 进程/文件事件 142 条；ETW 短命进程事件 1 条；系统服务事件 1 条；已过滤工具/系统噪声 26 条 |
| `etw:95bcd1f5:6240` | 进程事件监控 | 短命进程事件：95bcd1f51df62bd2d926fcb57674fbcdfd2633a583d760330418feecf6001045.exe（pid 6240；MD5=B06BA751CA9DD369E8F9668A9CF066D0,SHA256=95BCD1F51DF62BD2D926FCB57674FBCDFD2633A583D760330418FEECF6001045,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
