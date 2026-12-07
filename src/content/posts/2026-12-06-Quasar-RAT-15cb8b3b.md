---
title: "恶意样本分析：Quasar RAT（other · bat · 15cb8b3b）"
listTitle: "Quasar RAT · 15cb8b3b"
published: 2026-12-06
draft: false
description: "恶意（置信度高）：Quasar RAT · rat/backdoor/stealer · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Quasar RAT", "rat", "backdoor", "stealer", "Script"]
family: "Quasar RAT"
behaviors: ["rat", "backdoor", "stealer"]
formats: ["Script"]
verdict: "恶意"
confidence: "高"
analysisMethod: "脚本宿主动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Quasar RAT** · 置信度 **高**
> 
> 别名：QuasarRAT、xRAT、xClient
> 
> 批处理脚本先做多层解码与解密，再以隐藏窗口 PowerShell 释放临时命令脚本，编译并执行进程镂空注入逻辑，把内嵌的 .NET 载荷注入系统自带 MSBuild.exe；动态沙箱中实际观察到完整父子进程链、MSBuild.exe 被替换为与静态解密结果完全一致的 356352 字节载荷、计划任务文件创建，以及 C2 域名的 DNS 解析和 4782 端口连接尝试。静态解密、运行期内存与动态遥测三方可相互印证。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Quasar RAT** · 别名 QuasarRAT、xRAT、xClient |
| 置信度 | **高** |
| 行为类 | rat · backdoor · stealer |
| 难度 | medium |
| 首次出现 | 2026-12-05 21:04:08 |
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/15cb8b3b7ea79e8c08cff144b8aca6a3be387e267c177de439e85c8b67af2f8b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">校验自身文件大小</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">多层解码内嵌载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">隐藏窗口运行脚本</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">释放并执行临时cmd</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">镂空注入MSBuild</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `15cb8b3b7ea79e8c08cff144b8aca6a3be387e267c177de439e85c8b67af2f8b` |
| MD5 | _未记录_ |
| 大小 | 521,663 字节（509.4 KB） |
| 类型 | other · `bat` |
| TLSH | `T1E3B4CF234381DA78F0480DE78C96524356F5E8827A2C564CABF7EDD37D3BBDA4230A65` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **4** 条静态可得、**6** 条经动态分析取得。

### 1. 校验自身文件大小

`T1480` · 置信度 **中** · 静态

脚本开头比较 %~z0 与固定值 521663，不一致立即 exit /b；随后用大量 ver、certutil、set /a 等无副作用语句和随机变量名制造噪声，增加人工阅读成本。

> **证据**：BAT 第 3 行 if not "%~z0"=="521663" exit /b；第 6-306 行为噪声赋值
> 
> **来源**：`ev-000110`

### 2. 多层解码内嵌载荷

`T1140` · 置信度 **高** · 静态

利用批处理延迟展开拼接变量，先还原 iex 表达式并解出 UTF-16LE Base64 的 PowerShell，再用参数 5ecc73edc0 读取自身并按 19 字符标记截取第二段脚本；第二段以 SHA256 派生密钥做 AES-256-CBC 解密并做 XOR/循环右移，得到临时 .cmd；最后用自定义 Base85 解码并做 XOR/位旋转，还原 356352 字节的 .NET PE。

> **证据**：Stage1 sha256=65ee6540...；Stage3 使用 Aes.Create/CBC/PKCS7；Stage4 使用 Read-PackedStream + Expand-SecureBuffer；final sha256=51b811b1...
> 
> **来源**：`ev-000110`

### 3. 隐藏窗口运行脚本

`T1059.001` · 置信度 **高** · 动态

以 powershell -win 1 -noni -c "iex $env:_0x419" 形式启动隐藏窗口，随后再以 -c "iex $env:I1I1I11" 执行读取自身后的第二阶段脚本，避免弹出控制台窗口。

> **证据**：动态遥测进程创建 PID 7368/5068：powershell.exe -win 1 -noni -c iex $env:_...；命令行与脚本第 310/334 行一致
> 
> **来源**：`ref:e395b423a1` · `ev-000111`

### 4. 释放并执行临时cmd

`T1059.003` · 置信度 **高** · 动态

解密后的 .cmd 被写入 %TEMP% 下随机命名的隐藏目录（并设置 Hidden+System 属性），再由 cmd.exe /c 执行，参数为 f0TxsJN4；执行完成后脚本尝试删除该目录。

> **证据**：动态遥测：cmd.exe PID 7468 执行 "%TEMP%\1x3hyjnq.ejn\gaqahlxzyxo.cmd" f0TxsJN4；Stage3 明文含 CreateDirectory/SetAttributes/Remove-Item
> 
> **来源**：`ref:e395b423a1` · `ev-000110`

### 5. 镂空注入MSBuild

`T1055.012` · 置信度 **高** · 动态

临时 .cmd 中的 PowerShell 通过 Add-Type 编译 C# 代码，调用 CreateProcessA 以挂起方式启动 MSBuild.exe，随后 NtUnmapViewOfSection、VirtualAllocEx、WriteProcessMemory、Get/SetThreadContext 和 ResumeThread，将内嵌 PE 映射进目标进程并改写入口点。

> **证据**：内存取证：MSBuild.exe PID 3808 replaced=1、implanted_pe=1；转储 400000.MSBuild.exe 的 sha256 与静态解密的 51b811b1... 完全一致
> 
> **来源**：`ref:e395b423a1` · `ev-000111`

### 6. 伪装合法构建进程

`T1036.005` · 置信度 **高** · 动态

注入目标选择系统自带的 .NET Framework MSBuild.exe，载荷在该合法构建进程上下文中运行，进程名与命令行均为正常 MSBuild 调用，降低基于异常进程名的告警命中率。

> **证据**：动态遥测：MSBuild.exe PID 3808，命令行仅为 "C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe"；同一进程随后发起 C2 DNS 查询
> 
> **来源**：`ref:e395b423a1` · `ev-000111`

### 7. 解析并连接C2域名

`T1071.004; T1095` · 置信度 **高** · 动态

被注入的 MSBuild.exe 解析 zequasa[.]kozow[.]com 并向其 4782 端口发起 TCP 连接；网络监控记录了 DNS 查询与连接尝试，但未记录到完整的 RAT 协议请求/响应。

> **证据**：动态网络日志：MSBuild.exe PID 3808 查询 zequasa[.]kozow[.]com，返回 192.0.2[.]123，并请求 TCP 4782；后续多次重连 4782
> 
> **来源**：`ref:e395b423a1` · `ev-000111`

### 8. 创建计划任务持久化

`T1053.005` · 置信度 **高** · 动态

PowerShell 将原样本复制为 %LOCALAPPDATA%\System Core\ServiceHostManager.bat，并通过 Schedule.Service COM 注册 \KernelDataServices 计划任务（管理员权限、登录触发、每15分钟重复、隐藏、无执行时限），动作是 cmd.exe /c 该 BAT；非管理员场景备用任务名为 \UserRuntimeBroker。

> **证据**：动态遥测：powershell.exe PID 4556 创建 %LOCALAPPDATA%\System Core\ServiceHostManager.bat；Task Scheduler 创建 C:\Windows\System32\Tasks\KernelDataServices
> 
> **来源**：`ref:e395b423a1` · `ev-000111`

### 9. 窃取浏览器凭据

`T1555.003` · 置信度 **中** · 静态

载荷包含 Chrome、Firefox、Internet Explorer、Opera、Yandex、FileZilla、WinSCP 的登录数据、Cookie 与站点配置读取逻辑，并使用 DPAPI/NSS 相关接口解密保存的口令。

> **证据**：.NET 字符串：Google\Chrome\User Data\Default\Login Data、logins.json、cookies.sqlite、password_value、PK11SDR_Decrypt、FileZilla、WinSCP 等
> 
> **来源**：`ev-000110` · `ref:ab9a121d65`

### 10. 键盘记录与远程控制

`T1056.001; T1113` · 置信度 **中** · 静态

载荷内置 MouseKeyHook 键盘/鼠标钩子、屏幕与摄像头捕获、远程 Shell、文件管理、注册表编辑、进程管理、关机/重启等 RAT 指令处理类，可由服务端下发命令远程操控主机。

> **证据**：.NET 类型：xClient.Core.MouseKeyHook、GetDesktop、GetWebcam、DoShellExecute、GetPasswords、DoShutdownAction、RegistryEditor 等
> 
> **来源**：`ev-000110` · `ref:ab9a121d65`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `zequasa[.]kozow[.]com` | 4782 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `QSR_MUTEX_g11UMHT7rS09C9enzN`（高置信）

**落地路径**

- `%LOCALAPPDATA%\System Core\ServiceHostManager.bat`（上下文）
- `%TEMP%\<随机目录>\<随机名>.cmd`（高置信）

**计划任务**

- `\KernelDataServices`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `zequasa[.]kozow[.]com` | 是 | 静态 |
| `c2_port` | `4782` | 是 | 静态 |
| `mutex` | `QSR_MUTEX_g11UMHT7rS09C9enzN` | 是 | 动态 |
| `startup_name` | `Quasar Client Startup` | 否 | 动态 |
| `subdirectory` | `SubDir` | 否 | 动态 |
| `install_path` | `%APPDATA%\SubDir\Client.exe` | 否 | 静态 |
| `log_directory` | `Logs` | 否 | 动态 |
| `version` | `1.3.0[.]0` | 否 | 动态 |
| `loader_encryption` | `自定义 Base85 + AES-256-CBC + XOR/循环右移；第二段 PowerShell 以 SHA256(拼接口令) 派生 key/IV` | 是 | 静态 |
| `persistence_path` | `%LOCALAPPDATA%\System Core\ServiceHostManager.bat` | 是 | 动态 |
| `scheduled_task` | `\KernelDataServices（管理员权限，登录触发并每15分钟重复）/ \UserRuntimeBroker（普通权限，代码内备用）` | 是 | 动态 |
| `geoip_services` | `hxxp://ip-api[.]com/json/ ; hxxp://freegeoip[.]net/xml/ ; hxxp://api[.]ipify[.]org/` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `zequasa[.]kozow[.]com`（端口 4782）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\<随机目录>\<随机名>.cmd` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 计划任务 `\KernelDataServices`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `QSR_MUTEX_g11UMHT7rS09C9enzN` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其定性为勒索软件或挖矿程序：样本中未见文件加密、赎金提示或挖矿相关字符串与行为。
- 不要声称已建立真实公网 C2 会话：仅观测到 DNS 解析与 4782 端口连接尝试，网络监控未记录完整 RAT 协议交互。
- 不要将 Windows 更新、Edge 更新、DigiCert OCSP 等系统背景流量误报为样本 C2。
- 不要声称 Quasar 客户端已完成自安装到 %APPDATA%\SubDir\Client.exe：该路径由配置项推导，文件系统未观测到该文件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 脱壳 | 是（stage2 `51b811b17ade2c7e78e185666a3efeceb4491fddacd7033509145590cff9aca2`） |

**局限与待验证**

1. C2 仅观测到 DNS 解析与 TCP 4782 连接尝试，网络监控未记录完整的 RAT 协议会话，因此 C2 按静态恢复记录并保留待动态复核标记。
2. Quasar 客户端的内存配置包含 SubDir 与 Client.exe，但文件系统未观测到 %APPDATA%\SubDir\Client.exe 的自安装结果，该路径为配置推导。
3. 未观察到 HKCU Run 启动项写入；启动项名 Quasar Client Startup 来自运行期内存配置，实际持久化落点是计划任务 \KernelDataServices。
4. 最终载荷为 32 位 .NET 程序集，动态环境中成功注入 32 位 MSBuild.exe 并建立 C2 连接尝试，但未验证其全部远程控制与窃密功能。
5. 样本自带文件大小自校验（521663 字节），若文件被截断或修改会直接退出；本次分析使用原始未修改样本，未触发该分支。

## 证据索引

<details>
<summary>展开 8 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000110` | evidence.record | 自写脚本仿真 BAT 延迟展开并逐层解码，得到 Stage1-4 与最终 356352 字节 .NET PE；记录各阶段 sha256、注入目标和 C2 配置。 |
| `ev-000111` | evidence.record | 从动态沙箱的 MSBuild.exe 内存转储与系统遥测中提取 Quasar 配置（C2、互斥体、启动项名、子目录、版本）及文件/计划任务/DNS/TCP 事件。 |
| `ref:e395b423a1` | 动态分析平台 | 动态沙箱回滚、启动、投放并观测样本；记录进程链、MSBuild.exe 镂空注入转储、计划任务文件创建、DNS 与 4782 连接尝试。 |
| `ref:54808527c0` | PE 结构解析 | 最终载荷 PE32 结构：I386、3 个节、入口 RVA 0x5818E、仅 mscoree 导入。 |
| `ref:918d1418d9` | 导入表解析 | 最终载荷仅导入 mscoree.dll!_CorExeMain，imphash f34d5f2d4577ed6d9ceec516c1f5a744。 |
| `ref:274ad538e6` | 样本分诊 | 最终载荷哈希、节熵与加壳提示：.text 熵 6.445，导入符号极少。 |
| `ref:ab9a121d65` | 字符串提取 | 最终载荷字符串面：xClient 命名空间、Client.exe、Quasar 相关资源、浏览器凭据与远程控制类名。 |
| `telemetry:15cb8b3b` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 163 条；已过滤工具/系统噪声 23 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
