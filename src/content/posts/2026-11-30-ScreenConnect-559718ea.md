---
title: "恶意样本分析：ScreenConnect（other · msi · 559718ea）"
published: 2026-11-30
draft: false
description: "恶意（置信度高）：ScreenConnect · rat/backdoor · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["ScreenConnect","rat","backdoor","MSI"]
listTitle: "ScreenConnect · 559718ea"
family: "ScreenConnect"
behaviors: ["rat","backdoor"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "安装包动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ScreenConnect** · 置信度 **高**
> 
> 别名：ConnectWise Control、ConnectWise ScreenConnect、ScreenConnect Client
> 
> 该 MSI 静默安装 ScreenConnect 远程控制客户端，并将其固定配置为接入外部中继 212[.]189[.]40[.]6:8041；安装过程中创建 LocalSystem 服务、注册 LSA 认证包与凭据提供程序、写入安全模式自启项，服务随后实际运行并反复向该中继发起 TCP 连接。内层组件由 ConnectWise 正常签名，但外层安装包未签名且部署配置高度定制，符合合法 RMM 工具被滥用为远控后门的情形。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ScreenConnect** · 别名 ConnectWise Control、ConnectWise ScreenConnect、ScreenConnect Client |
| 置信度 | **高** |
| 行为类 | rat · backdoor |
| 难度 | easy |
| 首次出现 | 2026-11-27 20:48:39 |
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/559718ea89976c82b0992bee567d17a26d0584ba629b0c007cc300ed4a45a2dd/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">静默安装远控客户端</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注册LocalSystem服务</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">注册LSA认证包</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">植入凭据提供程序</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">配置安全模式自启</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `559718ea89976c82b0992bee567d17a26d0584ba629b0c007cc300ed4a45a2dd` |
| MD5 | _未记录_ |
| 大小 | 13,508,608 字节（12.9 MB） |
| 类型 | other · `msi` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **2** 条静态可得、**7** 条经动态分析取得。

### 1. 静默安装远控客户端

`T1219` · 置信度 **高** · 动态

MSI 以静默方式安装 ScreenConnect 客户端至 C:\Program Files (x86)\ScreenConnect Client (9ce560316d2f3b0e)\，安装日志记录 Installation completed successfully。

> **证据**：动态安装日志：Installation completed successfully；INSTALLLOCATION=C:\Program Files (x86)\ScreenConnect Client (9ce560316d2f3b0e)\
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 2. 注册LocalSystem服务

`T1543.003` · 置信度 **高** · 动态

创建并启动名为 ScreenConnect Client (9ce560316d2f3b0e) 的 LocalSystem 服务，ImagePath 指向 ScreenConnect.ClientService.exe 并携带中继地址与会话参数。

> **证据**：动态服务表：display_name=ScreenConnect Client (9ce560316d2f3b0e)，object_name=LocalSystem，ImagePath 含 h=212.189.40[.]6&p=8041；安装日志 ServiceInstall/StartServices，服务进程 PID 8032 实际运行。
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 3. 注册LSA认证包

`T1556` · 置信度 **高** · 动态

向 HKLM\SYSTEM\CurrentControlSet\Control\Lsa 的 Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll，注册自定义 LSA 认证包。

> **证据**：安装日志 RegAddValue Name=Authentication Packages；遥测 SetValue 事件进程 msiexec.exe 目标 HKLM\System\CurrentControlSet\Control\Lsa\Authentication Packages。
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 4. 植入凭据提供程序

`T1556` · 置信度 **高** · 动态

注册 CLSID {6FF59A85-BC37-4CD4-CF8B-658A0598D466} 及 Credential Providers 项，安装 ScreenConnect.WindowsCredentialProvider.dll。

> **证据**：安装日志 RegAddValue HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-...}\((Default)=ScreenConnect Client (...) Credential Provider；Registry 表 CLSID\...\InprocServer32 指向该 DLL。
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 5. 配置安全模式自启

`T1112` · 置信度 **高** · 动态

写入 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e)，使服务可在带网络的安全模式下启动。

> **证据**：安装日志 RegAddValue SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e)\((Default)=Service；遥测 SetValue 事件确认写入。
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 6. 外联固定中继地址

`T1071.001` · 置信度 **高** · 动态

ScreenConnect.ClientService.exe 运行后反复向 212[.]189[.]40[.]6:8041 发起 TCP 连接，动态窗口内多次重试，但未完成应用层会话。

> **证据**：网络监控记录：ScreenConnect.ClientService.exe (8032) requested TCP 212.189.40[.]6:8041，在 05:48:41、05:48:57、05:49:57、05:50:57、05:51:57 等时间点重复出现；无后续请求/响应会话。
> 
> **来源**：`ref:8d1156d7ca`

### 7. 内置远程会话参数

`T1219` · 置信度 **高** · 静态

安装包在 system.config 与 MSI 属性中内置 ?e=Access&y=Guest&h=212[.]189[.]40[.]6&p=8041&k=<RSA 公钥>，使客户端固定接入该中继的 Access 会话。

> **证据**：system.config 的 ClientLaunchParametersConstraint 值；MSI Property SERVICE_CLIENT_LAUNCH_PARAMETERS；k 为 CAPI PUBLICKEYBLOB（bType=6、aiKeyAlg=0xA400、magic RSA1）。
> 
> **来源**：`ref:c294de4e89` · `ref:5ac80ac230`

### 8. 注册URL协议处理器

`T1546` · 置信度 **高** · 动态

写入 HKCR\sc-9ce560316d2f3b0e\shell\open\command，使自定义 URL scheme 启动 ScreenConnect.WindowsClient.exe。

> **证据**：安装日志 RegAddValue HKCR\sc-9ce560316d2f3b0e\shell\open\command = "...\ScreenConnect.WindowsClient.exe" "%1"；遥测 SetValue 事件确认。
> 
> **来源**：`ref:8d1156d7ca` · `ref:5ac80ac230`

### 9. 部署全套远控组件

`T1219` · 置信度 **高** · 静态

随包安装 WindowsClient、BackstageShell、FileManager、认证包与凭据提供程序等 20 个组件，具备桌面控制、文件管理与登录界面集成能力。

> **证据**：MSI File 表 20 条记录（ScreenConnect.WindowsClient.exe、WindowsBackstageShell.exe、WindowsFileManager.exe 等）；PE 解析 ServiceExeWithService 导入 CreateServiceW/StartServiceW/RegSetValueExW 等服务与注册表操作 API。
> 
> **来源**：`ref:5ac80ac230` · `ref:a1f9833af5` · `ref:a01928bc56` · `ref:05bf56480c`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `212[.]189[.]40[.]6:8041` | 8041 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.ClientService.exe`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsClient.exe`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsAuthenticationPackage.dll`
- `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\ScreenConnect.WindowsCredentialProvider.dll`

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (9ce560316d2f3b0e)`
- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa (Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll)`
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (9ce560316d2f3b0e)`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-CF8B-658A0598D466}`
- `HKCR\sc-9ce560316d2f3b0e\shell\open\command`

**服务**

- `ScreenConnect Client (9ce560316d2f3b0e)`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `212[.]189[.]40[.]6` | 是 | 静态 |
| `c2_port` | `8041` | 是 | 静态 |
| `relay_endpoint` | `212[.]189[.]40[.]6:8041` | 是 | 静态 |
| `instance_id` | `9ce560316d2f3b0e` | 是 | 静态 |
| `product_name` | `ScreenConnect Client (9ce560316d2f3b0e)` | 是 | 静态 |
| `service_name` | `ScreenConnect Client (9ce560316d2f3b0e)` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (9ce560316d2f3b0e)\` | 是 | 静态 |
| `url_scheme` | `sc-9ce560316d2f3b0e` | 否 | 静态 |
| `client_launch_parameters` | `?e=Access&y=Guest&h=212[.]189[.]40[.]6&p=8041&k=<RSA public key>` | 是 | 静态 |
| `encryption_algo` | `RSA (CAPI PUBLICKEYBLOB, CALG_RSA_KEYX, magic RSA1)` | 否 | 静态 |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-CF8B-658A0598D466}` | 否 | 静态 |
| `session_id` | `b5942770-3a2c-4789-9361-78e7ce4326ec` | 否 | 动态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要声称已与 212[.]189[.]40[.]6:8041 建立完整 C2 会话或收到远程指令；动态窗口内仅观测到 TCP 连接尝试，未见应用层请求/响应。
- 不要将其归类为勒索软件、窃密木马、挖矿程序或通用下载器；样本本体是 ScreenConnect 远程控制客户端。
- 不要声称 LSA 认证包或凭据提供程序已在本次分析中实际窃取到凭据；只能确认组件与注册行为。
- 不要声称存在蠕虫传播、漏洞利用或二次下载执行链；MSI 仅安装内置的 ScreenConnect 组件。
- 不要因为内层二进制由 ConnectWise 签名就判定为正常授权部署；外层 MSI 未签名且中继为外部固定 IP。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态窗口内只看到对 212[.]189[.]40[.]6:8041 的 TCP 连接尝试，未捕获完整 TLS/应用层请求-响应，C2 会话能力未获动态证实，因此 c2 标为 static 且 pending_dynamic_verify=true。
2. 未做外部威胁情报或 IP 归属查询，无法确认 212[.]189[.]40[.]6 的归属、历史信誉及是否为受害组织的中继。
3. 外层 MSI 未签名；内层 exe/dll 的 ConnectWise 证书链在本机显示为部分信任，未能完成完整证书链与吊销状态验证。
4. 未观察到实际凭据窃取、横向移动、文件外传或命令执行；LSA 认证包与凭据提供程序仅确认注册，相关滥用能力属于产品功能推断。
5. 会话 ID s=b5942770-3a2c-4789-9361-78e7ce4326ec 仅在安装后服务 ImagePath 中出现，静态 MSI 属性中无该值。

## 证据索引

<details>
<summary>展开 8 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:5ac80ac230` | evidence.record | MSI 表与 CAB 解析：产品/服务/中继/注册表/安装路径/内层组件签名与哈希 |
| `ref:fc8c02def2` | 字符串提取 | MSI 内 ScreenConnect 组件名与产品标识字符串 |
| `ref:c294de4e89` | 字符串提取 | system.config 中 ClientLaunchParametersConstraint 含 212.189.40[.]6:8041 与 RSA 公钥 |
| `ref:a1f9833af5` | PE 结构解析 | ScreenConnect.ClientService.exe PE 结构与签名数据目录 |
| `ref:a01928bc56` | 导入表解析 | 服务程序导入 CreateServiceW/StartServiceW/RegSetValueExW 等 API |
| `ref:0f5b768806` | PE 结构解析 | ScreenConnect.WindowsClient.exe PE 结构（.NET，签名目录存在） |
| `ref:05bf56480c` | 字符串提取 | 服务程序 ASCII/UTF-16 字符串与 .NET 运行时标记 |
| `ref:8d1156d7ca` | 动态分析平台 | 动态引爆：安装成功、服务运行、注册表写入、向 212.189.40[.]6:8041 的 TCP 连接尝试 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
