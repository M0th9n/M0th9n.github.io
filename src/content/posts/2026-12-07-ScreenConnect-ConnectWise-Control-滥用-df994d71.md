---
title: "恶意样本分析：ScreenConnect / ConnectWise Control 滥用（other · msi · df994d71）"
listTitle: "ScreenConnect / ConnectWise Control 滥用 · df994d71"
published: 2026-12-07
draft: false
description: "恶意（置信度高）：ScreenConnect / ConnectWise Control 滥用 · backdoor/rat · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["ScreenConnect / ConnectWise Control 滥用", "backdoor", "rat", "MSI"]
family: "ScreenConnect / ConnectWise Control 滥用"
behaviors: ["backdoor", "rat"]
formats: ["MSI"]
verdict: "恶意"
confidence: "高"
analysisMethod: "安装包动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ScreenConnect / ConnectWise Control 滥用**（存疑） · 置信度 **高**
> 
> 别名：ConnectWise Control、ScreenConnect RMM、ScreenConnect Client
> 
> 该 MSI 是经 ConnectWise, LLC 正规签名的 ScreenConnect（ConnectWise Control）客户端安装包，但被预置为连接攻击者控制的中继实例 instance-q33q4b-relay[.]screenconnect[.]com:443，并在安装时创建常驻服务、注册 LSA 认证包与登录凭据提供程序。动态沙箱内静默安装成功，服务进程启动后持续向该中继域名发起 DNS 查询和 TCP 443 连接。属于滥用合法 RMM/远控软件并固定接入攻击者实例的后门式部署。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ScreenConnect / ConnectWise Control 滥用** · 别名 ConnectWise Control、ScreenConnect RMM、ScreenConnect Client · _存疑_ |
| 置信度 | **高** |
| 行为类 | backdoor · rat |
| 难度 | easy |
| 首次出现 | 2026-12-07 02:40:55 |
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/df994d71f2aee51da642cb0ca0edb92b3836b98f924abab73049dcc7854f261e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">安装常驻远控服务</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">回连攻击者中继</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">内置攻击者实例与密钥</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1219</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">注册登录凭据提供程序</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">注入LSA认证包</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `df994d71f2aee51da642cb0ca0edb92b3836b98f924abab73049dcc7854f261e` |
| MD5 | _未记录_ |
| 大小 | 10,244,096 字节（9.8 MB） |
| 类型 | other · `msi` |
| TLSH | `T184A6232123FAC168F1B61B35D93965B56936BD12DA22C04F1364BE6E3C31F949A72333` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 安装常驻远控服务

`T1543.003` · 置信度 **高** · 动态

MSI 以静默方式安装成功，在 %ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ 写入服务程序，并注册、启动名为 ScreenConnect Client (59a99a2aeb90ac80) 的本地服务。

> **证据**：MSI 安装日志：Executing op: ServiceInstall(Name=ScreenConnect Client (59a99a2aeb90ac80)...)，随后 StartServices Return value 1；内存扫描记录 PID 7172 映像路径为 C:\Program Files (x86)\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe
> 
> **来源**：`call:call_9c8541cdcc7c4a17852c5e1a` · `call:call_7dd58192a70e4ad88d4e17ea` · `ev-000027`

### 2. 回连攻击者中继

`T1071.001` · 置信度 **高** · 动态

安装后的服务进程 ScreenConnect.ClientService.exe（PID 7172）反复解析 instance-q33q4b-relay[.]screenconnect[.]com 并对 192.0.2[.]123:443 发起 TCP 连接，间隔数秒至数十秒持续重试。

> **证据**：网络监控日志：06:20:26 起多次 'Received A request for domain instance-q33q4b-relay[.]screenconnect[.]com'，并伴随 'ScreenConnect.ClientService.exe (7172) requested TCP 192.0.2[.]123:443'；未记录到完整 TLS 会话响应。
> 
> **来源**：`call:call_9c8541cdcc7c4a17852c5e1a` · `ev-000026`

### 3. 内置攻击者实例与密钥

`T1219` · 置信度 **高** · 静态

安装包 system.config 硬编码 ClientLaunchParametersConstraint，固定以 Guest/Access 模式连接指定中继主机、443 端口并携带实例 RSA 公钥，安装后无需用户配置即接入该实例。

> **证据**：system.config 中 <value>?h=instance-q33q4b-relay[.]screenconnect[.]com&amp;p=443&amp;k=BgIAAACkAABSU0Ex...</value>；MSI Property 表 SERVICE_CLIENT_LAUNCH_PARAMETERS 同值。
> 
> **来源**：`ev-000026` · `ev-000027`

### 4. 注册登录凭据提供程序

`T1556` · 置信度 **高** · 静态

安装过程写入 CLSID {6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14} 的 InprocServer32 指向 ScreenConnect.WindowsCredentialProvider.dll，并注册到系统 Credential Providers，使远控组件可在 Windows 登录界面加载。

> **证据**：MSI Registry 表：CLSID\[CREDENTIAL_PROVIDER_CLASS_ID]\InprocServer32 = [#ScreenConnect.WindowsCredentialProvider.dll]；Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\[CREDENTIAL_PROVIDER_CLASS_ID]。
> 
> **来源**：`ev-000027` · `call:call_7f39964a9772412085a4c5e7`

### 5. 注入LSA认证包

`T1556` · 置信度 **高** · 静态

安装过程向 HKLM\SYSTEM\CurrentControlSet\Control\Lsa 的 Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll，使该 DLL 进入 LSA 认证流程。

> **证据**：MSI Registry 表：Root 2, Key=SYSTEM\CurrentControlSet\Control\Lsa, Name=Authentication Packages, Value=[~][#ScreenConnect.WindowsAuthenticationPackage.dll]。
> 
> **来源**：`ev-000027`

### 6. 注册安全模式服务

`T1112` · 置信度 **高** · 静态

安装过程在 HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network 下写入同名服务键，使该远控服务在带网络的安全模式下仍会被加载。

> **证据**：MSI Registry 表：Root 2, Key=System\CurrentControlSet\Control\SafeBoot\Network\[SERVICE_NAME], Name=(默认), Value=Service。
> 
> **来源**：`ev-000027`

### 7. 装载远程Shell组件

`T1219` · 置信度 **高** · 静态

安装包携带 ScreenConnect.WindowsBackstageShell.exe 与 ScreenConnect.WindowsFileManager.exe，对应远程交互式命令执行与文件管理能力，可由中继实例下发使用。

> **证据**：MSI File 表：BackstageShellFiles/ScreenConnect.WindowsBackstageShell.exe (73272 字节)、FileManagerFiles/ScreenConnect.WindowsFileManager.exe (93752 字节)，均解包落盘。
> 
> **来源**：`ev-000027` · `call:call_7f39964a9772412085a4c5e7`

### 8. 注册URL协议处理器

`T1547.001` · 置信度 **中** · 静态

安装过程注册 sc-59a99a2aeb90ac80 URL 协议，open 命令指向 ScreenConnect.WindowsClient.exe，使外部 sc- 链接可直接拉起该客户端。

> **证据**：MSI Registry 表：Root 0, Key=[URL_SCHEME]\shell\open\command = "[INSTALLLOCATION]ScreenConnect.WindowsClient.exe" "%1"；Property URL_SCHEME=sc-59a99a2aeb90ac80。
> 
> **来源**：`ev-000027`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `instance-q33q4b-relay[.]screenconnect[.]com` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.dll`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsClient.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsBackstageShell.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.WindowsFileManager.exe`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (59a99a2aeb90ac80)`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`（高置信）
- `HKLM\SOFTWARE\Classes\CLSID\{6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14}\InprocServer32`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-C6A5-ED66F5F61D14}`（高置信）
- `HKCR\sc-59a99a2aeb90ac80\shell\open\command`（高置信）

**服务**

- `ScreenConnect Client (59a99a2aeb90ac80)`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-q33q4b-relay[.]screenconnect[.]com` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_uri` | `?e=Access&y=Guest&h=instance-q33q4b-relay[.]screenconnect[.]com&p=443` | 是 | 静态 |
| `relay_public_key` | `BgIAAACkAABSU0ExAAgAAAEAAQA10A/Nz5R8brw+vXd5gLg26bBtz6X0QDX5JJSEZy2rB5XCzaLd2uQOUqNlW+DgfReIvWmcBrD88TMUX0zmkUnCzOzCGyZXZTzC0Si+b3pMtRXhhoisjTxMvhWiBCEF7doUWe4q+b64rt0xN3nYuG84xHKWXP7jZBT4/JuO+S48U16bQk1GtbtpqT3C9SyR0s+TzMmD7lsVpnnmGA5k/cQ/XL85l/ohSvjQc0nMmL/Wd6pQBtZsWKIlfyXWwRMRzCy+adCbwhh4nvOj0r2Dja38zb0JMXw55VRGMsmfCTcHvK8Ze5WlWV2sajdUDCkvd9xb1bNxdaidde6uWQE884O7` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\` | 是 | 静态 |
| `service_name` | `ScreenConnect Client (59a99a2aeb90ac80)` | 是 | 静态 |
| `instance_id` | `59a99a2aeb90ac80` | 是 | 静态 |
| `session_guid` | `04074e5f-82aa-4bca-bafb-6e2baf8eee20` | 否 | 动态 |
| `product_code` | `{83E4C100-5293-E4D1-DCE1-5B7984D55DCE}` | 是 | 静态 |
| `url_scheme` | `sc-59a99a2aeb90ac80` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `instance-q33q4b-relay[.]screenconnect[.]com`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\`、`%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.exe`、`%ProgramFiles(x86)%\ScreenConnect Client (59a99a2aeb90ac80)\ScreenConnect.ClientService.dll` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (59a99a2aeb90ac80)`、`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`；服务 `ScreenConnect Client (59a99a2aeb90ac80)`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得将其判定为勒索软件或数据破坏程序：本次分析未观察到文件加密、删除或勒索提示行为。
- 不得声称已确认完整 C2 会话或已实施远程控制：动态仅观测到 DNS 解析与 TCP 443 连接尝试，未取得 TLS 会话或中继下发的指令。
- 不得称其为自行开发的新型恶意家族：样本本体是 ConnectWise, LLC 签名的合法 ScreenConnect 客户端，恶意性来自攻击者实例配置与部署方式。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱仅观测到 DNS 查询与 TCP 443 连接尝试，未捕获完整的 TLS 握手/应用层响应，因此 C2 会话未被证实，c2 条的 recoverability 记为 static 并保留 pending_dynamic_verify。
2. 未取得中继下发的后续模块、命令或远程控制画面；远程 Shell/文件管理能力依据安装组件、服务启动与产品功能判定。
3. MSI 内嵌 CAB 使用 LZX 压缩，静态解包通过外部解压工具完成；未在分析主机上执行样本本体。
4. 凭据提供程序与 LSA 认证包已由安装表与安装日志证实写入注册表，但其运行时对登录流程的实际影响未逐项验证。

## 证据索引

<details>
<summary>展开 6 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000025` | 字符串提取 | 对 MSI 做字符串抽取，命中 ConnectWise 代码签名证书链与安装表相关字符串。 |
| `ev-000026` | 字符串提取 | 对解包出的 system.config 做字符串抽取，命中固定中继实例、443 端口与 RSA 公钥配置。 |
| `ev-000027` | evidence.record | 脚本解析 MSI 表、签名与 CAB 组件，确认产品/服务/注册表/安装路径及签名主体。 |
| `call:call_9c8541cdcc7c4a17852c5e1a` | 动态分析平台 | 动态引爆与观测：安装日志、服务启动、内存扫描与网络监控记录。 |
| `call:call_7f39964a9772412085a4c5e7` | PE 结构解析 | 解析解包出的服务启动器 PE，确认 32 位 Windows GUI 程序及签名目录存在。 |
| `telemetry:df994d71` | 动态遥测 | 动态遥测记录到：新增服务 1 个（ScreenConnect Client (59a99a2aeb90ac80)）；证书库新增 2 张；监控组件 注册表事件 11 条；监控组件 进程/文件事件 131 条；系统服务事件 1 条；已过滤工具/系统噪声 40 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
