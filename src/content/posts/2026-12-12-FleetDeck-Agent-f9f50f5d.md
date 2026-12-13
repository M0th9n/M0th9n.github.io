---
title: "恶意样本分析：FleetDeck Agent（PE · exe · f9f50f5d）"
listTitle: "FleetDeck Agent · f9f50f5d"
published: 2026-12-12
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
> 别名：FleetDeck RMM、FleetDeck Agent Installer、fleetdeck_agent_svc
> 
> 样本是 FleetDeck 官方签名的 Go 语言 RMM/远程管理代理安装包。动态分析中，它静默释放内嵌 MSI、由 msiexec 安装代理、注册 LocalSystem 自启动服务并运行代理，具备本地 IPC、远程命令/进程管理、远程 SAS、SafeBoot 持久化和自更新能力；未观察到窃密、勒索、横向移动或第三方 C2 会话，因此按不受欢迎的远程管理软件（PUA/RMM）而非传统恶意载荷判定。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **FleetDeck Agent** · 别名 FleetDeck RMM、FleetDeck Agent Installer、fleetdeck_agent_svc |
| 置信度 | **高** |
| 行为类 | rat · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-12 01:58:28 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">静默释放并安装代理</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注册自启动系统服务</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">以 SYSTEM 运行代理</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">添加入站防火墙规则</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">建立本地管理通道</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1559</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839` |
| MD5 | _未记录_ |
| 大小 | 4,398,568 字节（4.2 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `9cbefe68f395e67356e2a5d8d1b285c0` |
| TLSH | `T11C16CF90FCDB54B5E603553158AB62BF2734AD094F31CBC7D6407BAEAC73AE10936229` |
| 编译时间 | 无效（0） |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 7.90（`.data`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **5** 条静态可得、**5** 条经动态分析取得。

### 1. 静默释放并安装代理

`T1105` · 置信度 **高** · 动态

安装包在数据段中携带完整 MSI，运行时将其写入 %TEMP%\1901135331.msi，并以 /V 方式调用 msiexec 静默安装 FleetDeck Agent。

> **证据**：动态事件：msiexec.exe 创建 C:\Program Files (x86)\FleetDeck Agent\fleetdeck_agent_svc.exe；安装包内存中出现 C:\Users\analyst\AppData\Local\Temp\1901135331.msi 与 DEPLOYMENTID=02a79d6c-... ASKFORNAME=0
> 
> **来源**：`ref:58b970865f` · `ref:96183d7deb` · `ref:e24c187e75`

### 2. 注册自启动系统服务

`T1543.003` · 置信度 **高** · 动态

MSI 安装后由 services.exe 注册名为 FleetDeck Agent Service 的用户模式服务，启动类型为自动，服务账户为 LocalSystem，ImagePath 指向 Program Files (x86) 下的代理程序。

> **证据**：系统服务事件 7045；注册表事件 HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service\ImagePath 与 Start=2
> 
> **来源**：`ref:96183d7deb` · `ref:e24c187e75`

### 3. 以 SYSTEM 运行代理

`T1569.002` · 置信度 **高** · 动态

代理以 LocalSystem 身份启动，命令行携带安装时生成的 deploymentID 02a79d6c-cc73-41fe-bdde-146960e8e41e 和 -askForName=0，随后进入服务主循环并保持常驻。

> **证据**：动态事件：fleetdeck_agent_svc.exe -deploymentID 02a79d6c-cc73-41fe-bdde-146960e8e41e -askForName=0
> 
> **来源**：`ref:58b970865f` · `ref:96183d7deb`

### 4. 添加入站防火墙规则

`T1562.004` · 置信度 **高** · 动态

代理调用 PowerShell 执行 New-NetFirewallRule，为自身程序添加入站放行规则，模板为 -Direction Inbound -Program '%s' -Action Allow。

> **证据**：动态事件：powershell.exe -Command "New-NetFirewallRule ..."；代理二进制 0x37ae62 处存在规则模板字符串
> 
> **来源**：`ref:eaacd38d82` · `ref:96183d7deb`

### 5. 建立本地管理通道

`T1559` · 置信度 **中** · 静态

代理在 127.0.0[.]1:5315 启动带凭据的 IPC 服务，接受本地管理消息并通过 ipcMsgHandler 转发命令。

> **证据**：代理二进制字符串 127.0.0[.]1:5315；符号 main.startIpcServer、main.ipcMsgHandler、main.ipcCredentials
> 
> **来源**：`ref:302e8a7762` · `ref:eaacd38d82`

### 6. 远程命令与进程控制

`T1059` · 置信度 **中** · 静态

代理实现 WTS 会话枚举、CreateProcessAsUser、进程枚举与 killProcess，可由管理端在用户会话或 SYSTEM 上下文执行命令并终止进程。

> **证据**：符号 svcutil.nativeWTSEnumerateSessions、nativeDuplicateTokenEx、CreateProcessAsUserW、main.killProcess
> 
> **来源**：`ref:302e8a7762` · `ref:12b1b89127`

### 7. 远程发送 SAS

`T1021` · 置信度 **中** · 静态

代理提供 SoftwareSASGeneration 注册表设置与 nativeSendSAS 调用，允许远程触发 Ctrl+Alt+Del/SAS 交互。

> **证据**：符号 main.setSoftwareSASGenerationSetting、main.nativeSendSAS；字符串 SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
> 
> **来源**：`ref:302e8a7762` · `ref:eaacd38d82`

### 8. SafeBoot 持久化例外

`T1112` · 置信度 **中** · 静态

代理通过 addSafeBootSvcException 在 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network 下为服务添加例外，使代理在安全模式下也可启动。

> **证据**：字符串 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\%s；符号 main.addSafeBootSvcException
> 
> **来源**：`ref:eaacd38d82` · `ref:302e8a7762`

### 9. 联网检查并自我更新

`T1071.001` · 置信度 **高** · 动态

服务启动后向 agentupdate[.]fleetdeck[.]io 发起 DNS 查询与 TCP 443 连接，并同时尝试 1.1.1[.]1、8.8.8[.]8、9.9.9[.]9 的 853 端口 DoT 解析，用于拉取 latest.json 与更新包。

> **证据**：动态事件：fleetdeck_agent_svc.exe（PID 2120）查询 agentupdate[.]fleetdeck[.]io 并连接 192.0.2[.]123:443、1.1.1[.]1:853、8.8.8[.]8:853、9.9.9[.]9:853；网络监听侧均为连接超时，无完整会话
> 
> **来源**：`ref:8722b62c1a` · `ref:96183d7deb`

### 10. 守护并重启代理

`T1105` · 置信度 **中** · 静态

代理内置 agentWatchdog/killProcess 与 updater.AsyncUpdate/unzip/Clean，可在更新或异常退出后重启自身并清理旧版本目录。

> **证据**：符号 main.agentWatchdog、main.killProcess、updater.AsyncUpdate、updater.unzip、updater.Clean
> 
> **来源**：`ref:302e8a7762`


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
- `%TEMP%\<random>.msi`（高置信）

**注册表**

- `HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service`（高置信）
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{F50AF01E-F174-4B1F-8AFA-1059A924993A}`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\FleetDeck Agent Service`（高置信）

**服务**

- `FleetDeck Agent Service`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `未配置管理服务器；仅观察到厂商更新域名 agentupdate[.]fleetdeck[.]io` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe` | 是 | 动态 |
| `service_name` | `FleetDeck Agent Service` | 是 | 动态 |
| `service_account` | `LocalSystem` | 是 | 动态 |
| `service_start` | `auto` | 是 | 动态 |
| `deployment_id` | `02a79d6c-cc73-41fe-bdde-146960e8e41e` | 否 | 动态 |
| `ipc_endpoint` | `127.0.0[.]1:5315` | 是 | 静态 |
| `update_url` | `hxxps://agentupdate[.]fleetdeck[.]io` | 否 | 静态 |
| `dot_resolvers` | `1.1.1[.]1:853, 8.8.8[.]8:853, 9.9.9[.]9:853` | 否 | 动态 |
| `msi_temp_path` | `%TEMP%\<random>.msi` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://agentupdate[.]fleetdeck[.]io`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\FleetDeck Agent\fleetdeck_agent_svc.exe`、`%TEMP%\<random>.msi` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\System\CurrentControlSet\Services\FleetDeck Agent Service`、`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{F50AF01E-F174-4B1F-8AFA-1059A924993A}`；服务 `FleetDeck Agent Service`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其判定为窃密木马：本次分析未观察到浏览器凭据、剪贴板、键盘记录或文件收集行为。
- 不要声称存在已连通的 C2 会话：沙箱内仅观察到对 agentupdate[.]fleetdeck[.]io 的连接尝试与超时，没有完整请求/响应。
- 不要将其称为勒索软件：未发现文件加密、勒索信或卷影删除行为。
- 不要断言签名伪造：安装包与内嵌代理均由 FLEETDECK INC. 的 EV 代码签名证书签名，证书链完整。
- 不要把 IPC、SAS、服务保活等正常 RMM 功能单独解释为 APT 后门，需结合部署与管理端上下文。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `f7d793f458450f8da205887757af84967848fd42c8be78dfcd00524e6cf2ab65`） |

**局限与待验证**

1. 沙箱未提供有效的 FleetDeck 部署/管理服务器，代理只进行了更新域名与 DoT 解析尝试，未建立完整的 RMM 管理会话，因此无法观测远程命令执行的实际效果。
2. 动态窗口内未捕获到 deployment.json/credentials.json 的落盘内容，部署配置字段仅来自命令行参数、内存字符串与二进制符号。
3. 分析基于本次沙箱运行与静态提取的内嵌代理；未对外部 FleetDeck 实例做真实外联验证。
4. 内嵌代理与安装包均为 Go 1.20.x 编译，函数名来自 Go 符号表，未逐一反编译所有执行路径。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c50f76eee2` | PE 结构解析 | 安装包 PE 结构：7 节、1 个导入 DLL、安全目录 12264 字节、入口 RVA 393984 |
| `ref:554faf6463` | 字符串提取 | 安装包字符串：FleetDeck Agent/MSI/ProductCode、fleetdeck[.]io 模块路径 |
| `ref:1930a50347` | 导入表解析 | 安装包仅导入 kernel32.dll 的 39 个函数，符合 Go 运行时特征 |
| `ref:a5f5eb3b36` | PE 结构解析 | 内嵌代理 PE 结构：x86 GUI、7 节、安全目录 11752 字节 |
| `ref:12b1b89127` | 导入表解析 | 代理导入 kernel32.dll 的 39 个函数，imphash 与安装包一致 |
| `ref:1304458fda` | 字符串提取 | 代理字符串：FleetDeck Agent Service、agentupdate[.]fleetdeck[.]io、127.0.0[.]1:5315 |
| `ref:e9c954a76c` | cabinet-extract | 从 MSI OLE 流提取 agent_svc.cab 并解压得到 6,260,200 字节代理 |
| `ref:acaf319355` | hash | 提取代理 SHA-256=f7d793f458450f8da205887757af84967848fd42c8be78dfcd00524e6cf2ab65 |
| `ref:d7fcde2fec` | authenticode-parse | 安装包与代理证书主体均为 FLEETDECK INC.，由 Sectigo Public Code Signing CA EV R36 签发 |
| `ref:e24c187e75` | 动态分析平台 | 动态引爆：候选进程 1 个，产生 6 个时间点转储，回滚完成 |
| `ref:96183d7deb` | sandbox.telemetry | 系统/进程/注册表事件：msiexec 安装、FleetDeck Agent Service 注册、LocalSystem 代理启动、PowerShell 防火墙规则 |
| `ref:8722b62c1a` | sandbox[.]network | 网络日志：代理查询 agentupdate[.]fleetdeck[.]io 并连接 443/853，均无成功会话 |
| `ref:58b970865f` | memory-strings | 安装包内存转储中出现 DEPLOYMENTID=02a79d6c-cc73-41fe-bdde-146960e8e41e 与 %TEMP%\1901135331.msi |
| `ref:eaacd38d82` | static-strings | 代理内 New-NetFirewallRule 模板、127.0.0[.]1:5315、SafeBoot 注册表路径 |
| `ref:302e8a7762` | go-symbols | Go 符号表：startIpcServer/ipcMsgHandler/killProcess/sendSAS/addSafeBootSvcException/updater 等 |
| `dynamic_plan:f9f50f5d` | PE 结构解析 | 纯字节预检类型 pe_exe，建议档位 windows_sandbox，反调试分级 crt_runtime_boilerplate |
| `telemetry:f9f50f5d` | 动态遥测 | 动态遥测记录到：新增服务 1 个（FleetDeck Agent Service）；证书库新增 2 张；监控组件 注册表事件 6 条；监控组件 进程/文件事件 141 条；ETW 短命进程事件 1 条；系统服务事件 1 条；已过滤工具/系统噪声 28 条 |
| `etw:f9f50f5d:7224` | 进程事件监控 | 短命进程事件：f9f50f5d8e3f4d004e524eec344d325f244bea7c1b1bea176194a346d03d3839.exe（pid 7224；MD5=E59D1AC78AF8B3FACA02F004F3A97089,SHA256=F9F50F5D8E3F4D004E524EEC344D325F244BEA7C1B1BEA176194A346D03D3839,IMPHASH=9CBEFE68F395E67356E2A5D8D1B285C0） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
