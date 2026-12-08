---
title: "恶意样本分析：未定名加载器/RAT（伪装 RuntimeBroker） · （PE · exe · 6e125cb2）"
listTitle: "loader/rat/injector · 6e125cb2"
published: 2026-12-07
draft: false
description: "恶意（置信度低）：未定名加载器/RAT（伪装 RuntimeBroker） · loader/rat/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader", "rat", "injector", "PE"]
behaviors: ["loader", "rat", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **未定名加载器/RAT（伪装 RuntimeBroker）**（存疑） · 置信度 **低**
> 
> 反编译确认样本是带字符串加密的投放/远控组件：内置反虚拟机清单，使用 CMSTPLUA 提升 COM 接口绕过 UAC，通过原始套接字按 "GET /task/%s" 协议拉取指令，按 "%s_%s_chunk_%d" 分块把载荷写入 C:\ProgramData\Windows\Microsoft\dwm.exe，并经 PowerShell 添加 Defender 排除目录、枚举杀软、准备向 explorer.exe/winlogon 注入并注册伪装计划任务。动态沙箱中进程被成功引爆并完成早期内存转储。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **未定名加载器/RAT（伪装 RuntimeBroker）** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · rat · injector |
| 难度 | hard |
| 首次出现 | 2026-12-06 19:48:30 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">探测虚拟机环境</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">沙箱内静默收尾</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">解密内置字符串</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">HTTP拉取任务</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">分块写盘投放</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf` |
| MD5 | _未记录_ |
| 大小 | 18,745,522 字节（17.9 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `694a10f92efdb5ba9c32ad08fff67a41` |
| TLSH | `T1A41712556F82E581DC73743CBA8E4B875C6A2742408DB7A2315BFA1B712037BCC5FA86` |
| 编译时间 | 2026-12-04 14:30:50 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.29（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **9** 条静态可得、**2** 条经动态分析取得。

### 1. 探测虚拟机环境

`T1497.001` · 置信度 **高** · 动态

内置针对 VirtualBox/VMware/QEMU/KVM/Xen/Parallels/Hyper-V/Citrix 的检测清单：驱动文件名（VBoxMouse.sys、vmmouse.sys、vmci.sys、qemupci.sys、prl_boot.sys、xen.sys 等）、设备名（\\.\VBoxMiniRdrDN、\\.\HGFS、\\.\prl_usb_mouse）、CPUID 厂商串（KVMKVMKVM、VMwareVMware、VBoxVBoxVBox、XenVMMXenVMM）、显卡型号（VMware SVGA II、VirtualBox Graphics Adapter、QXL、Virtio GPU、anyrun GPU）与 CPU 型号（Broadwell、EPYC）。

> **证据**：解密串 rva 0xA7143-0xA744D；动态观测 KERNEL32.LoadLibraryA("user32.dll") + GetProcAddress("EnumDisplaySettingsW") + Sleep(0x1f4) @ pc 0x140001544/0x1400046e7
> 
> **来源**：`ref:ab50c269ac` · `ref:7c5acff60e` · `ev-000127`

### 2. 沙箱内静默收尾

`T1497.001` · 置信度 **中** · 动态

在 隔离沙箱中进程 pid 1532 于 01:18:13 启动并被早期内存转储（25 MB），随后未见任何子进程、文件写出或网络请求，进程在观测窗口内消失；与未能通过上述虚拟化检测后退出相符。

> **证据**：watch 时间线 pid=1532 born 01:18:13，内存转储 early.t0.dmp 25,494,844 字节；网络监控 记录中无该进程到 mooooooooooooops[.]cv:408 的请求；43 个内存区转储未见解密后的配置串
> 
> **来源**：`ref:5c27b3cc15`

### 3. 解密内置字符串

`T1140` · 置信度 **高** · 静态

启动时把 .rdata 0xA7000 区的密文字符串表逐字符解密到线程局部存储：out = ROR8(cipher, i%7+1) XOR ((i*13-13)&0xFF)；解密结果包括 C2 域名、端口、命令、注册表/计划任务名等。

> **证据**：解密例程 rva 0xA4530（宽字符，41 字符）、0xA4640（19 字符）、0xA46A0 等；密钥例程 rva 0xA4620 = i*13-13；密文源 rva 0xA7064 / 0xA70B6
> 
> **来源**：`ref:7c5acff60e` · `ref:c88a7a88d2` · `ref:43acddc3f3`

### 4. HTTP拉取任务

`T1071.001` · 置信度 **高** · 静态

FUN_14001fb30 以 getaddrinfo(AF_INET/SOCK_STREAM/TCP) 解析配置主机，socket/connect 后发送 "GET /task/<id> HTTP/1.1 Host: ... User-Agent: ... Connection: close"，通过 recv 循环读取响应并解析 Content-Length 以取回任务/载荷体（上限 3 MB），随后自解码。

> **证据**：FUN_14001fb30 @0x14001FB30 中 getaddrinfo/socket/connect/send/recv/shutdown/WSACleanup 调用链；请求模板 rva 0xA7856；响应头解析依据 "\r\n\r\n" 与 "Content-Length"
> 
> **来源**：`ref:238e25c0e0` · `ref:7c5acff60e`

### 5. 分块写盘投放

`T1105` · 置信度 **高** · 静态

把下载内容按 "%s_%s_tempchunk_%d" 与 "%s_%s_chunk_%d" 命名的临时分块写入，最终形成投放文件 C:\ProgramData\Windows\Microsoft\dwm.exe，并以 CreateFileW/ReadFile/WriteFile 完成落盘。

> **证据**：格式串 rva 0xA8C48 / 0xA8C5B / 0xA8C6E；FUN_14001fb30 中 CreateFileW 句柄、堆分配、读写分块与写入调用（0x140020582 分支）
> 
> **来源**：`ref:238e25c0e0` · `ref:7c5acff60e`

### 6. CMSTPLUA提权绕过

`T1548.002` · 置信度 **高** · 静态

以 CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7} 构造 "Elevation:Administrator!new:" 提升 COM 对象，调用 ICMLuaUtil 接口在未弹 UAC 的情况下以管理员权限执行操作。

> **证据**：CLSID 串 rva 0xA8C82（引用点 0x3E835）；提权前缀 rva 0xA8CF2（引用点 0x3E154，函数 FUN_14003E150）
> 
> **来源**：`ref:ba4f42b744` · `ref:7c5acff60e`

### 7. 写入计划任务持久化

`T1053.005` · 置信度 **中** · 静态

内置一批伪装成微软组件的计划任务/目录名（SoftwareProtectionPlatform、RegisterDeviceAccountChange、EDP、Microsoft\Location、Updates compatibility database、SvcRestartTaskWindowsLogins、ProgramDataUpdate、MicrosoftUpdaterMachineCore），结合 BootTrigger/TimeRepetition 字符串用于注册开机、登录与定时触发。

> **证据**：解密串 rva 0xA7AE2/0xA7B20/0xA7B8C/0xA7BAA/0xA7C3E/0xA7C9C/0xA7CC0/0xA7D30
> 
> **来源**：`ref:7c5acff60e`

### 8. 添加Defender排除

`T1562.001` · 置信度 **中** · 静态

调用 PowerShell 执行 "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft',..."，把投放目录从 Microsoft Defender 扫描中排除。

> **证据**：powershell 命令串 rva 0xA75EF
> 
> **来源**：`ref:7c5acff60e`

### 9. 规避AMSI并注入

`T1055` · 置信度 **中** · 静态

动态解析 advapi32/amsi.dll 与 AmsiOpenSession，启用 SeDebugPrivilege、SeAssignPrimaryTokenPrivilege、SeIncreaseQuotaPrivilege，准备以 explorer.exe/winlogon 为目标进程，配合写内存与改页保护完成注入。

> **证据**：amsi.dll rva 0xA7ABA；AmsiOpenSession rva 0xA7ACC；SeDebugPrivilege rva 0xA7926；WriteProcessMemory 调用点 0x5620B；VirtualProtect 调用点 0x55725/0x57492；target 串 rva 0xA79B6(winlogon)/0xA7A9E(\explorer.exe)
> 
> **来源**：`ref:7c5acff60e` · `ref:f3d8842145`

### 10. 枚举杀软与系统

`T1518.001` · 置信度 **中** · 静态

通过 WMI 查询 ROOT\SecurityCenter2 / ROOT\SecurityCenter 的 AntiVirusProduct、AntiSpywareProduct，并读取 HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion 的 ProductName 等值，生成系统/杀软画像决定后续动作。

> **证据**：WQL 串 rva 0xA76B3/0xA76DC；WMI 命名空间 rva 0xA7686/0xA769B；版本键 rva 0xA7728；advapi32 注册表 API 名 rva 0xA7523-0xA75D0
> 
> **来源**：`ref:7c5acff60e`

### 11. 伪装微软程序信息

`T1036.005` · 置信度 **高** · 静态

资源版本信息伪造成 Microsoft Corporation / Operating System Service Module / RuntimeBroker.exe / Microsoft Runtime Service / 1.3.20837.294，并在入口以 CreateMutexA 创建 Global\RuntimeBrokerAds 作为单实例标记，增强隐蔽性。

> **证据**：entry 0x8A0F0 中 CreateMutexA @0x8A53D（互斥名由 0xA7E30 解密）；.rsrc 版本资源 off 704614-705322；函数签名 RuntimeBroker
> 
> **来源**：`ref:30933e28fb` · `ref:7c5acff60e`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `moooooooooooops[.]cv` | 408 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxp://moooooooooooops[.]cv/task/%s` | 408 | c2 | 静态 | ⏳ 未观测 |
| other | `hxxp://moooooooooooops[.]cv/ (WebSocket Upgrade)` | 408 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `Global\RuntimeBrokerAds`（高置信）

**落地路径**

- `C:\ProgramData\Windows\Microsoft\dwm.exe`（高置信）
- `C:\ProgramData\Windows\Microsoft`（高置信）
- `C:\Windows\System32\cmd.exe`（高置信）

**注册表**

- `HKCU\Software\WinRAR\Libs`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`（高置信）
- `HKCU\Software\Microsoft\EventSystem`（高置信）

**计划任务**

- `Updates compatibility database`（高置信）
- `SvcRestartTaskWindowsLogins`（高置信）
- `ProgramDataUpdate`（高置信）
- `MicrosoftUpdaterMachineCore`（高置信）
- `\Microsoft\Windows\SoftwareProtectionPlatform`（高置信）
- `\Microsoft\Windows\RegisterDeviceAccountChange`（高置信）
- `\Microsoft\Windows\EDP`（高置信）
- `\Microsoft\Location`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `moooooooooooops[.]cv` | 是 | 静态 |
| `c2_port` | `408` | 是 | 静态 |
| `http_task_uri` | `/task/%s` | 是 | 静态 |
| `http_request_format` | `GET /task/%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n` | 是 | 静态 |
| `websocket_handshake` | `GET / HTTP/1.1\r\nHost: <host>\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13` | 否 | 静态 |
| `mutex` | `Global\RuntimeBrokerAds` | 否 | 静态 |
| `install_path` | `C:\ProgramData\Windows\Microsoft\dwm.exe` | 是 | 静态 |
| `campaign_id` | `8684738013` | 否 | 静态 |
| `protocol_version` | `1.0.0` | 否 | 静态 |
| `commands` | `ping; pong; getinfo; info;; task; ready;; checkserver;` | 否 | 静态 |
| `string_encryption_algo` | `逐索引 ROR8(cipher, i%7+1) XOR ((i*13-13)&0xFF)，解密结果写入 TLS 块` | 是 | 静态 |
| `defender_exclusion_path` | `C:\ProgramData\Windows\Microsoft;C:\ProgramData\Microsoft\Window...（PowerShell Add-MpPreference -ExclusionPath）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `moooooooooooops[.]cv`、`hxxp://moooooooooooops[.]cv/task/%s`、`hxxp://moooooooooooops[.]cv/ (WebSocket Upgrade)`（端口 408）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\ProgramData\Windows\Microsoft\dwm.exe`、`C:\ProgramData\Windows\Microsoft`、`C:\Windows\System32\cmd.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\WinRAR\Libs`、`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`；计划任务 `Updates compatibility database`、`SvcRestartTaskWindowsLogins`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `Global\RuntimeBrokerAds` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将本样本判定为勒索软件：未发现文件加密、扩展名改写或勒索便签相关行为/字符串。
- 不要把文件尾部约 18 MB 的附加数据描述为加密的第二阶段载荷：该区域字节分布近似均匀随机，且未发现代码引用或解密路径，更像体积膨胀/干扰数据。
- 不要声称已成功与 C2 建链或取得任务：动态窗口中 网络监控 未记录到 mooooooooooooops[.]cv 的 DNS/HTTP/TCP 会话，C2 相关字段均为静态恢复。
- 不要断言具体家族归属：缺少多引擎、数字签名或公开报告等交叉证据，family 仅为候选。
- 不要把样本内置的虚拟机检测字符串误当作宿主环境描述：这些是样本自身的反分析逻辑。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱中进程启动后被早期转储，网络监控 未记录到样本对 mooooooooooooops[.]cv:408 的 DNS/HTTP/TCP 请求，C2 会话未经运行时确认，全部 C2 字段标记为 static + pending_dynamic_verify。
2. 沙箱运行于 VMware，样本内置 VMware/VirtualBox/QEMU 等反虚拟化检测；未观测到子进程、文件写出与持久化改动，不能排除环境校验导致提前终止。
3. 早期内存转储（43 个内存区）与磁盘映像比对未发现解密后的配置串，说明转储时字符串解密/配置加载可能尚未发生或位于未捕获页面。
4. WriteProcessMemory/VirtualProtect 等注入链仅由导入表、解密 API 名和调用点静态关联，未在动态中观察到实际注入行为。
5. 计划任务名与注册表路径来自解密字符串，未见沙箱遥测中的任务/注册表实际创建记录。
6. 18 MB 尾部附加数据为近似均匀随机字节，未定位到引用它的代码路径，不排除存在本报告未覆盖的读取/解密逻辑。
7. 样本使用了大量控制流平坦化与逐索引字符串加密，部分函数（如 FUN_140052940）反编译可读性差，个别 API 解析顺序未能完全还原。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:477e9d8c16` | 样本分诊 | sha256=6e125c...caf，imphash=694a10f92efdb5ba9c32ad08fff67a41，10 个节、仅 KERNEL32 导入、packing.score=0 |
| `ref:e1f0a707cc` | PE 结构解析 | PE32+ AMD64 GUI，入口 RVA 0x8A0F0，.strenc 节存在，TLS 目录 RVA 0xA8C20，无签名 |
| `ref:f3d8842145` | 导入表解析 | 仅 KERNEL32 的 64 个导入，含 VirtualAlloc/VirtualProtect/WriteProcessMemory/CreateProcessA/W/OpenProcess 等 |
| `ref:7de9849148` | unpack.detect | 未识别到已知壳，strategy=none |
| `ref:033f30518c` | 字符串提取 | 明文串包含 %s_%s_tempchunk_%d、CMSTPLUA CLSID、Elevation:Administrator!new:、KERNEL32 导入名 |
| `ref:238e25c0e0` | decompile.function | FUN_14001FB30：getaddrinfo/socket/connect/send/recv + Content-Length 解析 + 分块写盘 |
| `ref:ba4f42b744` | decompile.function | FUN_14003E150：拷贝 L"Elevation:Administrator!new:" |
| `ref:30933e28fb` | decompile.function | entry：CreateMutexA 创建互斥体、大量混淆常量与初始化 |
| `ref:c88a7a88d2` | decompile.function | FUN_1400A4530：逐索引 ROR/XOR 字符串解密（41 字符宽串） |
| `ref:43acddc3f3` | decompile.function | FUN_1400A4620：密钥函数 i*13-13 |
| `ev-000127` | evidence.record | 按解密算法还原 .rdata 字符串表：C2 主机/端口、分块命名、计划任务、反虚拟机清单、Defender 排除命令、互斥量等 |
| `ref:ab50c269ac` | dyn.run | Speakeasy 仿真观测：Sleep(0x1f4)、LoadLibraryA(user32.dll)、GetProcAddress(EnumDisplaySettingsW) |
| `ref:5c27b3cc15` | 动态分析平台 | 隔离沙箱引爆：pid 1532 启动，早期 25 MB 内存转储，无子进程，watch 时间线与 网络监控 日志已打包 |
| `telemetry:6e125cb2` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 105 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:6e125cb2:1532` | 进程事件监控 | 短命进程事件：6e125cb2ae5fa58f71d341a057309c027630000d5a7e98911e9e2ebaf7031caf.exe（pid 1532；MD5=003EEAAB67490AD364D3D93FAB3BE4AB,SHA256=6E125CB2AE5FA58F71D341A057309C027630000D5A7E98911E9E2EBAF7031CAF,IMPHASH=694A10F92EFDB5BA9C32AD08FFF67A41） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
