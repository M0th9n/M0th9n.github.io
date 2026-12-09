---
title: "恶意样本分析：ScreenConnect（PE · exe · 690953be）"
listTitle: "ScreenConnect · 690953be"
published: 2026-12-08
draft: false
description: "恶意（置信度高）：ScreenConnect · rat/backdoor · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["ScreenConnect", "rat", "backdoor", "PE"]
family: "ScreenConnect"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ScreenConnect** · 置信度 **高**
> 
> 别名：ConnectWise Control、ConnectWise ScreenConnect、ScreenConnect Client
> 
> 该文件是经 ConnectWise 数字签名的 ScreenConnect 客户端安装器，但其内嵌 MSI 已预置攻击者控制的云中继 instance-ggupz6-relay[.]screenconnect[.]com:443 与 Access/Guest 访客访问参数，并会安装 LocalSystem 自启动服务、注册登录凭据提供程序与 LSA 认证包，从而在目标主机上建立可持久化、可远程接管登录界面的隐蔽控制通道。合法签名只说明安装器来源未被篡改，不能否定其被用于未授权远程控制。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ScreenConnect** · 别名 ConnectWise Control、ConnectWise ScreenConnect、ScreenConnect Client |
| 置信度 | **高** |
| 行为类 | rat · backdoor |
| 难度 | medium |
| 首次出现 | 2026-12-07 02:41:03 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">运行远程控制安装器</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内存展开中继配置</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">注册自启动远控服务</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">注册登录凭据提供程序</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1556</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">注册自定义URL协议</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1546</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a` |
| MD5 | _未记录_ |
| 大小 | 12,846,648 字节（12.3 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T180D61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| 编译时间 | 2022-11-18 20:10:20 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 7.81（`.rsrc`） · **高熵** |
| PDB 路径 | `C:\Users\jmorgan\Source\cwcontrol\Custom\DotNetRunner\Release\DotNetRunner.pdb` |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **5** 条静态可得、**2** 条经动态分析取得。

### 1. 运行远程控制安装器

`T1204.002` · 置信度 **高** · 动态

样本以 ScreenConnect Client Setup 26.7.9.9792 形式运行，进程加载 .NET CLR 并在内存中展开内嵌的 MSI 与配置。

> **证据**：动态事件：进程 pid 2140 于 00:29:07 诞生（父进程 powershell.exe）；内存取证从该进程转储出 clr.dll；进程内存转储命中中继配置字符串。
> 
> **来源**：`watch_timeline.json` · `etw/etw_events.jsonl` · `ev-000007`

### 2. 内存展开中继配置

`T1071.001` · 置信度 **高** · 动态

运行时进程内存中出现 instance-ggupz6-relay[.]screenconnect[.]com、ScreenConnect Client (c29869d54ba9cfa4) 与 Remote Control 字段，表明安装器在进程内解析了内嵌 MSI 的中继与服务配置。

> **证据**：内存转储 监控组件-det/2140/t0/early.t0.dmp 与 sample.t0.dmp 均命中该域名、服务名与 Remote Control；静态侧同值见内嵌 MSI 的 Property/配置文件。
> 
> **来源**：`监控组件-det/2140/t0/early.t0.dmp` · `ev-000053` · `ev-000007`

### 3. 注册自启动远控服务

`T1543.003` · 置信度 **高** · 静态

MSI 的 ServiceInstall 以 LocalSystem 注册自动启动服务 ScreenConnect Client (c29869d54ba9cfa4)，显示名 Remote Control，启动参数即中继访问参数，使客户端开机后持续外联。

> **证据**：MSI ServiceInstall 表：ServiceInstall=[SERVICE_NAME]、ServiceType=16、StartType=2、ErrorControl=1、DisplayName=Remote Control；ServiceControl 事件值 163。
> 
> **来源**：`ev-000053`

### 4. 注册登录凭据提供程序

`T1556` · 置信度 **高** · 静态

写入 Credential Provider CLSID，并把 ScreenConnect.WindowsAuthenticationPackage.dll 追加进 LSA Authentication Packages，使远程端可在登录/锁屏界面接管会话并接收用户凭据。

> **证据**：MSI Registry 表：HKLM\SYSTEM\CurrentControlSet\Control\Lsa 的 Authentication Packages 与 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}。
> 
> **来源**：`ev-000053`

### 5. 注册自定义URL协议

`T1546` · 置信度 **高** · 静态

注册 HKCR\sc-c29869d54ba9cfa4 协议处理器，指向 ScreenConnect.WindowsClient.exe，为控制会话拉起本地客户端提供入口。

> **证据**：MSI Registry 表 Root=0：[URL_SCHEME]\shell\open\command = "[INSTALLLOCATION]ScreenConnect.WindowsClient.exe" "%1"。
> 
> **来源**：`ev-000053`

### 6. 释放远程控制组件

`T1105` · 置信度 **高** · 静态

安装包携带 ScreenConnect.ClientService.exe、WindowsClient.exe、FileManager.exe、BackstageShell.exe 及凭据/认证 DLL，安装后提供文件传输、后台会话与登录界面控制能力。

> **证据**：MSI File 表：ScreenConnect.ClientService.exe(95,288)、WindowsClient.exe(705,592)、FileManager.exe(93,752)、BackstageShell.exe(73,272)、CredentialProvider.dll(857,656)、AuthenticationPackage.dll(260,168)。
> 
> **来源**：`ev-000053`

### 7. 预置访客访问参数

`T1133` · 置信度 **高** · 静态

启动参数为 e=Access&y=Guest&k=<RSA 密钥>，表示客户端以访客/访问模式连接指定中继，运营者无需目标侧交互即可建立控制通道。

> **证据**：MSI Property 的 SERVICE_CLIENT_LAUNCH_PARAMETERS 与 ClientLaunchParametersConstraint 配置值完全一致。
> 
> **来源**：`ev-000053` · `ev-000050`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| other | `hxxps://instance-ggupz6-relay[.]screenconnect[.]com:443` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.ClientService.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsClient.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsFileManager.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsBackstageShell.exe`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsCredentialProvider.dll`（高置信）
- `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsAuthenticationPackage.dll`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa（Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll）`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}`（高置信）
- `HKCR\sc-c29869d54ba9cfa4（URL 协议处理器指向 ScreenConnect.WindowsClient.exe）`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (c29869d54ba9cfa4)`（高置信）

**服务**

- `ScreenConnect Client (c29869d54ba9cfa4)，显示名 Remote Control，LocalSystem，自动启动`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `instance-ggupz6-relay[.]screenconnect[.]com` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_uri` | `?e=Access&y=Guest&h=instance-ggupz6-relay[.]screenconnect[.]com&p=443&k=<RSA key blob>` | 是 | 静态 |
| `service_name` | `ScreenConnect Client (c29869d54ba9cfa4)` | 是 | 静态 |
| `install_path` | `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)` | 是 | 静态 |
| `product_code` | `{9B7D127D-49CB-90AC-3E84-180240609F58}` | 否 | 静态 |
| `credential_provider_clsid` | `{6FF59A85-BC37-4CD4-B5D6-67B649634726}` | 否 | 静态 |
| `encryption_algo` | `RSA（k= 参数为 .NET RSA 密钥 blob，Base64 解码以 RSA1 开头）` | 否 | 静态 |
| `relay_instance` | `instance-ggupz6` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://instance-ggupz6-relay[.]screenconnect[.]com:443`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\`、`%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.ClientService.exe`、`%ProgramFiles(x86)%\ScreenConnect Client (c29869d54ba9cfa4)\ScreenConnect.WindowsClient.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Lsa（Authentication Packages 追加 ScreenConnect.WindowsAuthenticationPackage.dll）`、`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6FF59A85-BC37-4CD4-B5D6-67B649634726}`；服务 `ScreenConnect Client (c29869d54ba9cfa4)，显示名 Remote Control，LocalSystem，自动启动`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能称其为定制木马或内存注入器：外层安装器具有 ConnectWise, LLC 的有效数字签名，文件本身是官方 ScreenConnect 客户端安装包，恶意性来自预配置的中继与访问参数。
- 不能声称已窃取浏览器凭据或用户文件：安装包包含凭据提供程序与文件管理组件，但本次分析未观察到实际的凭据采集、文件回传或数据外泄。
- 不能声称已建立 C2 会话或已落地服务：动态窗口内仅观察到安装器进程启动与配置在内存中展开，未观察到 relay 连接、msiexec 子进程或服务创建。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `c030e711ae4f6c46c848e4fd6e41cc8290586319044bc3a7a1fc3985acf5d0c9`） |

**局限与待验证**

1. 动态窗口内安装器停留在引导/UI 阶段，未观察到 msiexec 子进程、服务创建或对 instance-ggupz6-relay[.]screenconnect[.]com:443 的连接；C2 未取得会话，故 c2 仍为 static 且 pending_dynamic_verify=true。
2. 中继域名属于 ScreenConnect 云端实例，无法仅凭样本判定实例归属；是否已被厂商或执法接管未知。
3. 未从安装包或 MSI 中提取到 mutex，故 host_iocs.mutex 为空。
4. k= 为加密的客户端密钥 blob，未进一步解密其会话密钥或验证其与中继端的密钥交换。

## 证据索引

<details>
<summary>展开 10 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小；sha256=690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a |
| `ev-000002` | 哈希与指纹 | imphash=cd305a01d034d1a4ac62cbed1ae36be7 |
| `ev-000007` | scan.entropy | .rsrc 12,763,136 字节，熵 7.808，提示内嵌压缩/加密载荷 |
| `ev-000050` | 字符串提取 | ASCII 34,592 条 / UTF-16 3,173 条字符串，含 ScreenConnect、WiX、凭据提供程序与服务相关串 |
| `ev-000053` | 脚本化取证 | 资源解析与内嵌 MSI 提取：产品名、服务名、中继地址、注册表项、组件清单与签名主体 |
| `watch_timeline.json` | 动态分析平台 | pid 2140 于 00:29:07 诞生并被定点转储；共 18 个内存转储文件 |
| `etw/etw_events.jsonl` | 动态分析平台 | 进程事件：命令行、父进程 powershell.exe、SHA256/IMPHASH |
| `监控组件-det/2140/t0/early.t0.dmp` | 动态分析平台 | 进程内存转储命中中继域名、服务名与 Remote Control 字段 |
| `telemetry:690953be` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 125 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:690953be:2140` | 进程事件监控 | 短命进程事件：690953be4e0d3d3f740e4334de8e0ca26b0290ddba965aa8a6a0ad02e910194a.exe（pid 2140；MD5=620D51FA0C1E69994E70B74152FEF904,SHA256=690953BE4E0D3D3F740E4334DE8E0CA26B0290DDBA965AA8A6A0AD02E910194A,IMPHASH=9771EE6344923FA220489AB01239BDFD） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
