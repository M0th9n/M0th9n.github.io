---
title: "恶意样本分析：ScreenConnect（PE · exe · 0c9b1668）"
listTitle: "ScreenConnect · 0c9b1668"
published: 2026-12-02
draft: false
description: "恶意（置信度高）：ScreenConnect · rat · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["ScreenConnect", "rat", "PE"]
family: "ScreenConnect"
behaviors: ["rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ScreenConnect**（存疑） · 置信度 **高**
> 
> 别名：ConnectWise Control、ScreenConnect Client、ScreenConnect RAT
> 
> 样本是 ConnectWise 官方签名的 ScreenConnect Client Setup 26.7.9.9792，但内嵌的客户端启动参数把安装后的客户端固定到私有中转实例 instance-vld7pl-relay[.]screenconnect[.]com:443，并携带该实例的 276 字节 RSA 访问公钥；安装包还包含客户端服务、Windows 客户端、文件管理器与登录凭据提供程序组件。该组合是典型的被武器化远程控制工具：攻击者使用厂商签名的安装器换取免杀与免交互远控能力。签名为真只说明文件未被篡改，不代表实例归合法运维使用。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ScreenConnect** · 别名 ConnectWise Control、ScreenConnect Client、ScreenConnect RAT · _存疑_ |
| 置信度 | **高** |
| 行为类 | rat |
| 难度 | medium |
| 首次出现 | 2026-12-02 10:44:03 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内置私有中转配置</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注册系统服务</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">投放远程控制组件</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">注册凭据提供程序</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">运行时载入CLR</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014` |
| MD5 | _未记录_ |
| 大小 | 12,846,648 字节（12.3 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | _未采集_ |
| 编译时间 | 2022-11-18 20:10:20 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 7.81（`.rsrc`） · **高熵** |
| PDB 路径 | `C:\Users\jmorgan\Source\cwcontrol\Custom\DotNetRunner\Release\DotNetRunner.pdb` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 内置私有中转配置

`T1219` · 置信度 **高** · 静态

资源中的 SERVICE_CLIENT_LAUNCH_PARAMETERS 指定 e=Access&y=Guest&h=instance-vld7pl-relay[.]screenconnect[.]com&p=443 以及 k= 访问公钥，把安装后的客户端无条件绑定到该私有实例；同一参数在明文配置 XML 的 ClientLaunchParametersConstraint 中再次出现。

> **证据**：偏移 0x5e3483 处的启动参数串与 0xc3ab28 处的配置 XML；relay 域名、443 端口与 276 字节公钥(fd e8 3d d7...，sha256 8bdf3dbd...)
> 
> **来源**：`ref:9d5582ae58` · `ref:0704037f96` · `ref:6c68f8f730` · `ref:10a7393abc`

### 2. 注册系统服务

`T1543.003` · 置信度 **高** · 静态

安装包内含 ServiceInstall/ServiceConfig 逻辑，把 ScreenConnect.ClientService.exe 注册为服务 “ScreenConnect Client (437b7d4536b1deec)”，并在 SYSTEM\CurrentControlSet\Control\SafeBoot\Network 下登记，使远控服务随网络栈启动。

> **证据**：偏移 0x5e2e7a 的 SafeBoot\Network\[SERVICE_NAME] 串、0x5e3397 的服务名与 0x5e14e8 的 ProgramFilesFolder/TARGETDIR/ServiceConfig 串表
> 
> **来源**：`ref:917e4802e6` · `ref:0976821b5f`

### 3. 投放远程控制组件

`T1219` · 置信度 **高** · 静态

10 MB 资源载荷中可切出四个 CAB，内含 ScreenConnect.ClientService.dll、ScreenConnect.WindowsClient.exe、ScreenConnect.WindowsFileManager.exe、ScreenConnect.WindowsBackstageShell.exe 等 26.7.9.9792 远程控制组件，安装后落到 ProgramFilesFolder 下。

> **证据**：资源 /10/SC_PAYLOAD 起始 RVA 0x278878；CAB 偏移 0x232f1c、0x36f11c、0x58c11c、0x7a911c；解包后模块版本 26.7.9.9792
> 
> **来源**：`ref:7dd1c45416` · `ref:6219d1a7ad` · `ref:e5e4322199`

### 4. 注册凭据提供程序

`T1556` · 置信度 **中** · 静态

安装包携带 ScreenConnect.WindowsAuthenticationPackage.dll 与 WindowsCredentialProvider 的 x64/ARM64 版本，并含向 Lsa “Authentication Packages” 注册的安装动作，可将远控登录凭据提供程序接入系统认证流程。

> **证据**：偏移 0x5e2ee4 的 “SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages[~][#ScreenConnect.WindowsAuthenticationPackage.dll]”；CAB 内同名 DLL 与 arm64 DLL
> 
> **来源**：`ref:917e4802e6` · `ref:6219d1a7ad`

### 5. 滥用官方代码签名

`T1553.002` · 置信度 **高** · 静态

主程序带与文件摘要匹配的 Authenticode 签名，签名主体 CN=ConnectWise, LLC，证书有效期 2026-02-20 至 2027-02-19；安装器因此可借厂商信誉绕过仅依赖签名的拦截策略。

> **证据**：安全目录 RVA 0xc3f000、长度 5688；重算 SHA-256 Authenticode 摘要 568923761e48... 与签名内 DigestInfo 完全一致；证书链 DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1
> 
> **来源**：`ref:dd80be33a1` · `ref:95b03232f2`

### 6. 运行时载入CLR

`T1204.002` · 置信度 **高** · 动态

沙箱内样本以独立进程(pid 6316)启动并加载 v4.0.30319 CLR，内存扫描将其判定为 managed 进程；观察窗内该进程未派生子进程。

> **证据**：动态时间线 pid 6316 于 01:53:17 出现；ETW 进程事件含命令行与父进程 powershell；内存扫描 is_managed=1 且 dump 出 clr.dll 模块
> 
> **来源**：`ref:b84bcfda8f` · `ref:3da1100bf6` · `ref:2b1d19aa17` · `ref:679db6677d`

### 7. 未完成部署与外联

`T1219` · 置信度 **高** · 动态

150 秒观察窗内网络监听未记录 instance-vld7pl-relay 的域名解析或 443 连接，系统遥测也未出现 ScreenConnect 服务安装或 Run 键变更；样本以 GUI 安装器形态驻留等待交互，未自动完成安装。

> **证据**：网络日志仅见系统更新/Edge/证书校验域名，无 relay 域名；服务与自启动差分无 ScreenConnect 项；watch 时间线仅一个候选进程、无子进程
> 
> **来源**：`ref:a24ebdd3d8` · `ref:c126da75c4` · `ref:ebb276f913` · `ref:b84bcfda8f`

### 8. 装完拉起远控客户端

`T1219` · 置信度 **高** · 静态

安装配置包含 LaunchApplication: ScreenConnect.WindowsClient.exe 与 Rerun 参数 [END_OF_INSTALL_CLIENT_LAUNCH_PARAMETERS]，安装完成后立即启动 Windows 远程控制客户端。

> **证据**：偏移 0x5e1400 附近的 MSI 串表：LaunchApplication、ScreenConnect.WindowsClient.exe、Rerun、END_OF_INSTALL_CLIENT_LAUNCH_PARAMETERS
> 
> **来源**：`ref:917e4802e6`

### 9. 安装路径按实例绑定

`T1219` · 置信度 **高** · 静态

安装器用 ProgramFilesFolder + 产品名 “ScreenConnect Client (437b7d4536b1deec)” 作为安装目录，并注册同实例 ID 的 URL 协议 sc-437b7d4536b1deec，使不同实例可在同一主机并存。

> **证据**：偏移 0x5e14e8 的 ProgramFilesFolder/TARGETDIR；0x5e33ad 的产品名与 0x5e33ee 的 sc-437b7d4536b1deec
> 
> **来源**：`ref:0976821b5f` · `ref:917e4802e6`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `instance-vld7pl-relay[.]screenconnect[.]com` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.ClientService.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.WindowsClient.exe`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (437b7d4536b1deec)`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (437b7d4536b1deec)`（高置信）

**服务**

- `ScreenConnect Client (437b7d4536b1deec)`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-vld7pl-relay[.]screenconnect[.]com` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `instance_id` | `437b7d4536b1deec` | 是 | 静态 |
| `service_name` | `ScreenConnect Client (437b7d4536b1deec)` | 是 | 静态 |
| `url_scheme` | `sc-437b7d4536b1deec` | 否 | 静态 |
| `access_key_sha256` | `8bdf3dbd76a361ce6166e3dc894cc48d626234f92ef21921a33205f88ba5d46f` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\` | 是 | 静态 |
| `product_version` | `26.7.9.9792` | 否 | 静态 |
| `campaign_id` | `instance-vld7pl` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `instance-vld7pl-relay[.]screenconnect[.]com`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\`、`%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.ClientService.exe`、`%ProgramFiles(x86)%\ScreenConnect Client (437b7d4536b1deec)\ScreenConnect.WindowsClient.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (437b7d4536b1deec)`、`HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (437b7d4536b1deec)`；服务 `ScreenConnect Client (437b7d4536b1deec)`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能把 ConnectWise 的有效签名当作安全证据：签名只证明文件由厂商构建且未被篡改，不能证明 relay 实例属于合法运维方。
- 不能仅凭 relay 域名属于 screenconnect[.]com 就判定所有 ScreenConnect 安装器均为恶意；本例的判据是随机命名实例 + 内嵌访问公钥 + 定制安装参数。
- 本次动态窗口未观察到服务实际注册、文件落盘或中转会话，不能声称样本已在目标机完成安装或已与 C2 建链。
- 没有证据支持勒索、窃密或横向移动功能；不应把它归类为 ransomware/stealer，核心能力是远程控制。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态分析中安装器需要 GUI 交互，150 秒观察窗内未完成安装，未取得服务创建、文件落盘或中转会话；C2 与安装行为仍为静态证据，标记 pending_dynamic_verify。
2. 无法离线核验 instance-vld7pl 实例的归属、注册时间与运营者，需外部情报或授权查询确认。
3. 未取得 mutex、活动 ID 或投放链上游载荷；stage2 未完整解包，仅切出安装包内的 CAB 组件。
4. 签名证书有效，说明样本来自厂商构建链的定制安装器；该事实本身不降低恶意用途判定，但会削弱基于签名的检测。
5. 遥测中新增的服务仅为分析设施自身的网络/监控组件，未见样本创建的系统服务或自启动项。

## 证据索引

<details>
<summary>展开 19 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:bbbc4eab41` | 样本分诊 | 哈希、熵、导入面与异常分诊；.rsrc 熵 7.808，无加壳信号 |
| `ref:ae4c1e939f` | PE 结构解析 | PE 结构：I386 GUI，5 节，含 SECURITY 目录，资源 12.7 MB |
| `ref:d5b92a2a69` | 导入表解析 | 导入 mscoree!CorBindToRuntimeEx、KERNEL32 资源/CLR 加载相关 API、OLEAUT32 |
| `ref:a0e4817995` | 字符串提取 | 抽取 17213 条 ASCII / 2832 条 UTF-16 字符串；含 ScreenConnect 组件与安装串 |
| `ref:64d8eb201c` | scan.strings/资源解析 | 版本信息 ProductName=ScreenConnect、OriginalFilename=ScreenConnect.ClientSetup.exe、版本 26.7.9.9792 |
| `ref:9d5582ae58` | 自写脚本 | 从内嵌启动参数提取 relay 主机、443 端口、276 字节 RSA 公钥及其 sha256 |
| `ref:0704037f96` | 自写脚本 | 读取 ClientLaunchParametersConstraint 配置 XML，确认同一 relay/端口/公钥 |
| `ref:95b03232f2` | 自写脚本 | 重算 Authenticode 摘要并与签名 DigestInfo 比对，结果一致 |
| `ref:dd80be33a1` | 自写脚本 | 解析签名证书链：CN=ConnectWise, LLC，DigiCert 代码签名 CA，有效期 2026-02-20 至 2027-02-19 |
| `ref:7dd1c45416` | 自写脚本 | 按资源 RVA 切出 ScreenConnect.Core/Windows/WindowsInstaller 与引导器程序集 |
| `ref:6219d1a7ad` | 自写脚本 | 切出并展开载荷中的 CAB，得到 ClientService/WindowsClient/FileManager/凭据提供程序等组件 |
| `ref:917e4802e6` | 自写脚本 | 安装串表：SafeBoot\Network 服务登记、Authentication Packages、LaunchApplication、ProgramFilesFolder |
| `ref:b84bcfda8f` | 动态分析平台 | 真实动态：样本以 pid 6316 启动，时间线、内存转储与网络/遥测产物已取回 |
| `ref:3da1100bf6` | sandbox.watch/ETW | 进程事件：pid 6316，命令行指向样本，父进程 powershell，哈希与样本一致 |
| `ref:2b1d19aa17` | sandbox.watch/内存扫描 | pid 6316 is_managed=1，加载 clr.dll；无注入或替换镜像迹象 |
| `ref:a24ebdd3d8` | sandbox.watch/网络日志 | 观察窗内无 relay 域名解析或 443 连接，仅有系统更新与证书校验流量 |
| `ref:c126da75c4` | sandbox.watch/遥测差分 | 服务与 Run 键差分无 ScreenConnect 项，新增项均为分析设施组件 |
| `telemetry:0c9b1668` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 121 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 20 条 |
| `etw:0c9b1668:6316` | 进程事件监控 | 短命进程事件：0c9b16684ad6a2498fbad199a9969d8fd40de966de42b0fa48cef90cc0d34014.exe（pid 6316；MD5=DCEF917EA8D0125826EA54775573A11E,SHA256=0C9B16684AD6A2498FBAD199A9969D8FD40DE966DE42B0FA48CEF90CC0D34014,IMPHASH=9771EE6344923FA220489AB01239BDFD） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
