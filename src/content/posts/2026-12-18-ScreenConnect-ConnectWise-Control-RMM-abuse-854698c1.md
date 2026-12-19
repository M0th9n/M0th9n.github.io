---
title: "恶意样本分析：ScreenConnect （ConnectWise Control） RMM abuse（other · msi · 854698c1）"
listTitle: "ScreenConnect (ConnectWise Control) RMM abuse · 854698c1"
published: 2026-12-18
draft: false
description: "恶意（置信度高）：ScreenConnect (ConnectWise Control) RMM abuse · rat/backdoor/implant · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["ScreenConnect (ConnectWise Control) RMM abuse", "rat", "backdoor", "implant", "MSI"]
family: "ScreenConnect (ConnectWise Control) RMM abuse"
behaviors: ["rat", "backdoor", "implant"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "安装包动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ScreenConnect (ConnectWise Control) RMM abuse** · 置信度 **高**
> 
> 别名：ScreenConnect RAT、ConnectWise Control、ConnectWise ScreenConnect
> 
> 该 MSI 是 ScreenConnect/ConnectWise Control 远程控制客户端安装包（25.3.8.9294，实例 ID ca378e6250540993），配置固定指向境外中继 18.163.97[.]136:8041 且以 Access/Guest 模式接入。动态沙箱中安装成功并以 LocalSystem 注册自启动服务、拉起远程控制组件、写入 LSA 认证包与凭据提供程序，且服务进程反复外联该中继（测试网络无响应端，未建立完整会话）。合法 RMM 软件被配置为未授权远程访问通道，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ScreenConnect (ConnectWise Control) RMM abuse** · 别名 ScreenConnect RAT、ConnectWise Control、ConnectWise ScreenConnect |
| 置信度 | **高** |
| 行为类 | rat · backdoor · implant |
| 难度 | medium |
| 首次出现 | 2026-12-18 04:51:15 |
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">静默安装并注册自启动服务</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">启动远程控制客户端进程</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">外联中继服务器 8041 端口</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">注册 LSA 认证包 DLL</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">注册凭据提供程序 COM 组件</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3` |
| MD5 | _未记录_ |
| 大小 | 13,488,128 字节（12.9 MB） |
| 类型 | other · `msi` |
| TLSH | `T1D5D623226AFD8598F8F39F34F93AA9A5853AFC248D62C01F1755780E1972B418673373` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **1** 条静态可得、**7** 条经动态分析取得。

### 1. 静默安装并注册自启动服务

`T1543.003` · 置信度 **高** · 动态

以 msiexec /i ... /qn /norestart 静默安装成功（MainEngineThread 返回 0），将 20 个文件释放到 %ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)，并以 LocalSystem 注册、启动自动启动服务「ScreenConnect Client (ca378e6250540993)」（LoadOrderGroup=Remote Control）。

> **证据**：msi_install.log: 'Installation completed successfully'、ServiceInstall/StartServices；Windows 系统事件 7045；监控组件 进程创建 PID 3364；遥测 services 差分新增该服务
> 
> **来源**：`ev-000030` · `ev-000029` · `ref:8118030832`

### 2. 启动远程控制客户端进程

`T1219` · 置信度 **高** · 动态

安装后服务进程 ScreenConnect.ClientService.exe (PID 3364) 启动，随后拉起 ScreenConnect.WindowsClient.exe (PID 7240)；组件包含屏幕会话/流媒体、文件管理、Backstage 后台命令等远程控制能力。

> **证据**：监控组件 进程创建事件 PID 3364/7240 路径 C:\Program Files (x86)\ScreenConnect Client (ca378e6250540993)\；监控组件 转储 ScreenConnect.ClientService.exe.dmp；Client.dll/ClientService.dll 字符串含 CreateInitiateSessionMessage、ScreenStream、ProcessMessage、MaintainClientProcesses
> 
> **来源**：`ev-000030` · `ev-000027` · `ev-000028`

### 3. 外联中继服务器 8041 端口

`T1071` · 置信度 **高** · 动态

服务进程 ScreenConnect.ClientService.exe 按命令行参数 ?e=Access&y=Guest&h=18.163.97[.]136&p=8041 周期性地向 18.163.97[.]136:8041 发起 TCP 连接；测试网络无响应端，未建立完整会话。

> **证据**：网络监控 日志: 'ScreenConnect.ClientService.exe (3364) requested TCP 18.163.97[.]136:8041' 于 04:22:13/04:22:28/04:23:28/04:24:28/04:25:28/04:26:28；仅有连接尝试，无 8041 监听或响应记录
> 
> **来源**：`ev-000030` · `ev-000029`

### 4. 注册 LSA 认证包 DLL

`T1556` · 置信度 **高** · 动态

安装程序向 HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll，使该 DLL 被 LSA 加载进入登录认证流程。

> **证据**：MSI Registry 表行 regB33BA5DF8D6A3B0A5B5032B6CB3E561B；监控组件 注册表事件 04:22:07.457 Image=msiexec.exe TargetObject=HKLM\System\CurrentControlSet\Control\Lsa\Authentication Packages
> 
> **来源**：`ev-000029` · `ev-000030`

### 5. 注册凭据提供程序 COM 组件

`T1556` · 置信度 **高** · 动态

安装程序将 CLSID {6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3} 的 InprocServer32 指向 ScreenConnect.WindowsCredentialProvider.dll，并写入 Credential Providers 列表，使其在 Windows 登录界面被加载。

> **证据**：MSI Registry 表 reg86A6324C/regA0D3A6DD/regBE7B0E97/regCC376884；监控组件 注册表事件 04:22:07.427 与 04:22:07.487 Image=msiexec.exe 写入 CLSID 与 Authentication\Credential Providers
> 
> **来源**：`ev-000029` · `ev-000030`

### 6. 写入安全模式服务项

`T1112` · 置信度 **高** · 动态

安装程序在 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network 下创建以服务名命名的键（值 Service），使远程控制服务在安全模式带网络环境下仍可启动。

> **证据**：MSI Registry 表 reg3831C0C36D9CE44BC3E6FAE6F161BEA8；监控组件 注册表事件 04:22:07.400 Image=msiexec.exe 写入 HKLM\System\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (ca378e6250540993)
> 
> **来源**：`ev-000029` · `ev-000030`

### 7. 注册自定义 URL 协议

`T1112` · 置信度 **中** · 动态

安装程序注册 URL 协议 sc-ca378e6250540993，其 shell\open\command 指向 ScreenConnect.WindowsClient.exe，可通过该协议链接拉起客户端并连接远程会话。

> **证据**：MSI Registry 表 reg239C9CCDE4AB59853602A60F6F05D51B / regC511015E3F744DB5C5D9473BF2B6E27B / regED314AE69CE5D835D523FB365C82C36B；监控组件 注册表事件 04:22:07.385 写入 HKCR\sc-ca378e6250540993\shell\open\command
> 
> **来源**：`ev-000029` · `ev-000030`

### 8. 关闭界面提示降低可见性

`T1564.003` · 置信度 **中** · 静态

释放的 app.config 将 ShowSystemTrayIcon、*ShowBalloonOnConnect、*ShowBalloonOnHide、*HideWallpaperOnConnect、ShowFeedbackSurveyForm、ShowCloseDialogOnExit 等 15 项提示全部设为 false，被控端接入时不显示气球提示/托盘图标等可见迹象。

> **证据**：Default.cab 解出的 app.config: ScreenConnect.ApplicationSettings 中 15 个可见性/提示相关 setting 的 value 为 false；system.config 固化 ClientLaunchParametersConstraint=?h=18.163.97[.]136&p=8041&k=<公钥>
> 
> **来源**：`ev-000032` · `ev-000029`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::note
**已动态观测到连接**：样本实际向该目标发起 TCP 连接（短时间内多次重试）。
:::

:::caution
**真实服务器侧仍未验证**：上述连接/握手是与本地受控仿真服务完成的，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `18[.]163[.]97[.]136` | 8041 | c2 | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.ClientService.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsClient.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsBackstageShell.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsFileManager.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsAuthenticationPackage.dll`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsCredentialProvider.dll`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages (追加 ScreenConnect.WindowsAuthenticationPackage.dll)`（高置信）
- `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}\InprocServer32`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (ca378e6250540993)`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (ca378e6250540993)`（高置信）
- `HKCR\sc-ca378e6250540993\shell\open\command`（高置信）

**服务**

- `ScreenConnect Client (ca378e6250540993) (DisplayName 同名, LocalSystem, Start=Auto, LoadOrderGroup=Remote Control)`（高置信）
- `ScreenConnect Client (ca378e6250540993)`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `18[.]163[.]97[.]136` | 是 | 静态 |
| `c2_port` | `8041` | 是 | 静态 |
| `instance_id` | `ca378e6250540993` | 是 | 静态 |
| `service_name` | `ScreenConnect Client (ca378e6250540993)` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)` | 是 | 静态 |
| `launch_params_template` | `e=Access&y=Guest&h=18.163.97[.]136&p=8041&k=<276-byte RSA PUBLICKEYBLOB, truncated>` | 是 | 静态 |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}` | 是 | 静态 |
| `url_scheme` | `sc-ca378e6250540993` | 否 | 静态 |
| `service_config` | `LocalSystem, Start=Auto, ErrorControl=Normal, LoadOrderGroup=Remote Control` | 是 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `18[.]163[.]97[.]136`（端口 8041）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\`、`%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.ClientService.exe`、`%ProgramFiles(x86)%\ScreenConnect Client (ca378e6250540993)\ScreenConnect.WindowsClient.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages (追加 ScreenConnect.WindowsAuthenticationPackage.dll)`、`HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-FAFC-761C5E2B11A3}\InprocServer32`；服务 `ScreenConnect Client (ca378e6250540993) (DisplayName 同名, LocalSystem, Start=Auto, LoadOrderGroup=Remote Control)`、`ScreenConnect Client (ca378e6250540993)`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得因内嵌 ScreenConnect 组件具有 ConnectWise 合法数字签名就判定样本无害：决定风险的是其被配置为连接外部中继 18.163.97[.]136:8041 并静默安装为 LocalSystem 远程控制服务。
- 不得仅因样本为 MSI 安装包就判定为 dropper：内嵌 20 个文件是完整可运行的 ScreenConnect 客户端组件，本次未观测到下载额外 payload 的行为。
- 不得声称已在沙箱中建立完整 C2 会话或收到远程指令：网络监控 仅记录到对 18.163.97[.]136:8041 的 TCP 连接尝试，无 8041 监听/响应，C2 仍标记为静态待动态验证。
- 不得将安装器自带的 TerminateProcesses 自定义操作描述为破坏性行为：其用于升级时关闭旧版 BackstageShell/FileManager 进程。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. C2 服务器 18.163.97[.]136:8041 在测试网络中无响应端，网络监控 仅观测到重复 TCP 连接尝试而无完整请求/响应会话，故 c2 及 config 中 c2_hosts/c2_port 均标记为 static 且 pending_dynamic_verify=true。
2. watch 时间线的候选进程计数为 0（轮询未把已存在的长驻服务识别为新候选），但安装日志、监控组件 事件、遥测服务差分、监控组件 对 PID 3364 的转储与 网络监控 日志共同证明服务已安装并运行。
3. 样本组件为 ConnectWise 合法签名的 ScreenConnect 客户端，静态与动态证据不能单独证明操作者归属与最终意图；'被滥用'结论基于外部中继配置、Guest 接入参数与静默自启动服务。
4. 未对 MSI 内所有 .NET 程序集做逐函数反编译；能力与行为判定依据 MSI 表、system.config/app.config、签名、导入表、字符串与动态事件。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000029` | msilib + 7z (script) | 解析原始 MSI 表并解出 Default.cab 的 20 个文件：Product=ScreenConnect Client (ca378e6250540993) 25.3.8.9294，中继 18.163.97[.]136:8041，LocalSystem 服务、LSA 认证包、凭据提供程序与注册表项。 |
| `ev-000032` | 脚本化取证 | 解析 system.config 与 app.config：固化中继参数与 RSA 公钥 blob；15 项连接提示/托盘图标设置关闭。 |
| `ev-000031` | Authenticode + hash (script) | ScreenConnect 组件签名主体为 CN=ConnectWise, LLC；记录内嵌主程序与服务的 SHA-256。 |
| `ev-000030` | sandbox_watch + telemetry | 动态沙箱内 MSI 静默安装成功，创建并启动 LocalSystem 服务，ScreenConnect.ClientService.exe (PID 3364) 与 ScreenConnect.WindowsClient.exe (PID 7240) 运行，服务反复尝试 TCP 18.163.97[.]136:8041，监控组件 记录 LSA/凭据提供程序/服务注册表写入。 |
| `ref:8118030832` | 动态分析平台 | 隔离环境 沙箱引爆 MSI（msiexec /i /qn /norestart），返回压缩产物与时间线；安装与网络尝试来自该次引爆产物。 |
| `ev-000027` | 字符串提取 | ScreenConnect.ClientService.dll 字符串含 ProcessMessage、MaintainClientProcesses、ProcessCredentialProviderMessage、TrySendSas、CreateProcessAsUser 等客户端服务/凭据处理功能标识。 |
| `ev-000028` | 字符串提取 | ScreenConnect.Client.dll 字符串含 CreateInitiateSessionMessage、ScreenStream、GetMonitorVirtualBounds、CommandMessage 等屏幕流/远程命令功能标识。 |
| `ev-000021` | 字符串提取 | 原始 MSI 字符串包含 ScreenConnect 组件文件名、客户端服务/文件管理器/凭据提供程序组件与安装表项。 |
| `ref:a04dcaf174` | 哈希与指纹 | 内嵌 ScreenConnect.WindowsClient.exe SHA-256=8a28daa181ad58a77867259978fa1dbcd9e9cb6ea1b7ba4f65274673023fa7ea，大小 609872。 |
| `ref:59bfef4bd9` | 哈希与指纹 | 内嵌 ServiceExeWithService SHA-256=241d57ae42b980c20adb5cbf8556acd7d03491b7b4e695830cc12ecf46851dd4，大小 95312。 |
| `ref:a624b78e58` | 导入表解析 | ServiceExeWithService 导入 ADVAPI32 服务管理 API (CreateServiceW/OpenSCManagerW/StartServiceW 等) 与 mscoree CorBindToRuntimeEx。 |
| `ref:b56f42ec92` | PE 结构解析 | ScreenConnect.WindowsClient.exe 为 .NET PE (I386, 3 sections, 无异常)。 |
| `ref:41c25ad1e6` | PE 结构解析 | ServiceExeWithService 为 32 位 PE (5 sections, 无异常)，安全目录 10320 字节。 |
| `c2_evidence:854698c1` | 连接证据提取 | 动态网络监控记录到 6 次到 18.163.97[.]136:8041 的连接尝试；未捕获完整会话 |
| `telemetry:854698c1` | 动态遥测 | 动态遥测记录到：新增服务 1 个（ScreenConnect Client (ca378e6250540993)）；监控组件 注册表事件 11 条；监控组件 进程/文件事件 127 条；系统服务事件 1 条；已过滤工具/系统噪声 41 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
