---
title: "恶意样本分析：Unattributed loader/stealer（PE · exe · b024ddd7）"
published: 2026-11-29
draft: false
description: "恶意（置信度低）：Unclassified loader/stealer · loader/stealer · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader","stealer","PE"]
behaviors: ["loader","stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unclassified loader/stealer**（存疑） · 置信度 **低**
> 
> 别名：API-hashing GUI loader
> 
> 样本为一个 64 位 Windows GUI 程序，静态反编译确认其实现了按名字哈希遍历 PE 导出表来动态解析 API 的加载器框架（解析函数位于 0x3452C，哈希算法 h=0xF77D4A1B; h=h*0x8C4907+c; h^=0xF5692C01），并通过该框架隐藏了对文件读写/删除、进程枚举与终止、注册表读取、HTTP 请求、创建子进程等敏感 API 的引用；字符串以运行时原地解密的对象表形式存放（内存取证证实 ".dll" 与 "kernel32.dll" 被解密）；另含 rdtsc 计时与 cpuid 探测的反分析代码。综合能力与隐蔽手段判定为恶意加载器/窃密类程序。动态窗口内未观察到外联、落地或注入，故未升级为更高置信度。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unclassified loader/stealer** · 别名 API-hashing GUI loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · stealer |
| 难度 | hard |
| 首次出现 | 2026-11-29 08:13:29 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">运行期解密字符串表</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">哈希解析隐藏 API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">rdtsc与cpuid反分析</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内置HTTP请求能力</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">文件读写与删除</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3` |
| MD5 | _未记录_ |
| 大小 | 440,320 字节（430.0 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **8** 条静态可得、**3** 条经动态分析取得。

### 1. 运行期解密字符串表

`T1027` · 置信度 **高** · 动态

进程运行约 22 秒后，.data 中 RVA 0x5D00C 的 5 字节密文被原地解密为 ".dll"，RVA 0x5D050 的 13 字节密文被解密为 "kernel32.dll"，表明字符串对象按需解密。

> **证据**：内存转储与磁盘镜像逐字节比较：0x5D00C ae4c31f60a -> 2e646c6c00；0x5D050 -> 6b65726e656c33322e646c6c00
> 
> **来源**：`ev-000018` · `ref:95ac64fe86`

### 2. 哈希解析隐藏 API

`T1027` · 置信度 **高** · 静态

每个敏感调用点先用 32 位名字哈希经 0x3452C 在模块导出表中查找函数指针并缓存，命中后间接调用；静态导入表因此只保留少量 GUI/CRT 函数。

> **证据**：0x3452C 遍历 IMAGE_EXPORT_DIRECTORY；0x35281 mov edx,0xA5EF9064(=CloseHandle) call 0x344F0；0x19DCC mov edx,0xA034A4E1(=SHGetKnownFolderPath)
> 
> **来源**：`ev-000017` · `ev-000013`

### 3. rdtsc与cpuid反分析

`T1497.001` · 置信度 **中** · 静态

代码中存在 rdtsc 时间差测量与 cpuid 虚拟机/调试探测。

> **证据**：unpack.antidebug: rdtsc @RVA 0x2F4ED；cpuid @RVA 0x5E8C
> 
> **来源**：`ref:d46261e2a1`

### 4. 内置HTTP请求能力

`T1071.001` · 置信度 **中** · 静态

代码中存在 InternetOpenA/InternetOpenUrlA/HttpSendRequestA/InternetReadFile/InternetCloseHandle 的哈希解析包装器，具备 HTTP 下载或回传的代码路径。

> **证据**：InternetOpenA=0x?（哈希命中，位于 0x372F0、0x37381、0x37111、0x3741D 的解析包装器）
> 
> **来源**：`ev-000017`

### 5. 文件读写与删除

`T1105` · 置信度 **中** · 静态

存在 CreateFileW/WriteFile/ReadFile/DeleteFileW/FindFirstFileW/FindNextFileW/CreateDirectoryW 的哈希解析包装器，具备文件落地、遍历与清理能力。

> **证据**：哈希命中点 0x35495(CreateFileW)、0x388FD(WriteFile)、0x3797D(ReadFile)、0x35B35(DeleteFileW)
> 
> **来源**：`ev-000017`

### 6. 进程枚举与终止

`T1057` · 置信度 **中** · 静态

存在 CreateToolhelp32Snapshot/Process32FirstW/Process32NextW/OpenProcess/TerminateProcess 的哈希解析包装器，可用于发现并结束目标进程。

> **证据**：哈希命中点 0x35768、0x37851、0x378B5、0x28024(OpenProcess)、0x38480(TerminateProcess)
> 
> **来源**：`ev-000017`

### 7. 读取注册表

`T1012` · 置信度 **中** · 静态

存在 RegOpenKeyExW/RegQueryValueExW/RegCloseKey 的哈希解析包装器，可读取注册表配置或凭据相关键值。

> **证据**：哈希命中点 0x37C32、0x37CBA、0x379F3
> 
> **来源**：`ev-000017`

### 8. 创建子进程

`T1106` · 置信度 **中** · 静态

存在 CreateProcessW 的哈希解析包装器，具备拉起外部程序的能力。

> **证据**：哈希命中点 0x355A9 (CreateProcessW)
> 
> **来源**：`ev-000017`

### 9. 提供GUI窗口与文本控件

`T1036` · 置信度 **高** · 静态

静态导入 USER32/GDI32/SHELL32 的窗口、对话框、菜单、插入符、字体与图标接口，程序为窗口子系统（GUI），可展示界面作为载体。

> **证据**：pe_imports: DialogBoxParamW/CreateWindowExW/CreateCaret/ScrollWindow/CreateFontW/ExtractIconExW；subsystem=WINDOWS_GUI
> 
> **来源**：`ref:105d0ddf21` · `ref:f470fee146`

### 10. 运行期未加载网络栈

`T1071.001` · 置信度 **高** · 动态

进程运行期间只加载了 ntdll/kernel32/KERNELBASE/apphelp/user32/win32u/gdi32/gdi32full/msvcp_win/ucrtbase/shell32/imm32，未加载 ws2_32/wininet/winhttp，网络监控也未记录该进程的任何连接。

> **证据**：内存转储模块列表 13 项；进程生命周期内无网络事件
> 
> **来源**：`ref:95ac64fe86`

### 11. 无注入与无落地迹象

`T1055` · 置信度 **高** · 动态

对该进程的内存扫描未发现被替换/注入的模块（可疑项 0），系统进程与文件事件中也无该进程创建的子进程或落盘文件。

> **证据**：内存扫描 Total suspicious=0；时间线中无子进程；遥测无该 PID 的文件/注册表写入
> 
> **来源**：`ref:95ac64fe86`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `string_storage` | `in-place encrypted string objects in .data, decrypted on demand` | 是 | 动态 |
| `api_resolution` | `PE export resolution by name hash (0x3452C); h=0xF77D4A1B; h=h*0x8C4907+c; h^=0xF5692C01` | 是 | 静态 |
| `anti_analysis` | `rdtsc timing check (RVA 0x2F4ED) + cpuid probe (RVA 0x5E8C)` | 否 | 静态 |
| `c2_hosts` | `-` | 是 | 静态 |
| `encryption_algo` | `-` | 否 | 静态 |
| `install_path` | `-` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能认定为勒索软件：未发现文件加密循环、勒索信文本或相关扩展名字符串。
- 不能断言存在真实 C2 地址或已经外联：动态窗口内未加载网络库、无任何 HTTP/DNS 会话，网络监控无该进程记录。
- 不能断言已完成浏览器凭据窃取：未取得浏览器数据库路径/SQLite 查询等明文证据，相关能力仅为 API 引用。
- 不能断言已实施进程注入：内存扫描未发现注入模块，且未命中 WriteProcessMemory/CreateRemoteThread 等哈希。
- 不能断言具有持久化：未见 Run 键、服务或计划任务写入。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态窗口内未观察到 C2、文件落地、注册表写入或子进程；无法给出 c2/host_ioc 的具体值。
2. 字符串表仅在被使用时才解密，本次仅取得 ".dll" 与 "kernel32.dll" 两条明文，其余条目仍为密文，配置与家族特征无法还原。
3. API 能力来自哈希解析包装器的静态匹配（自写脚本计算哈希并核对调用模式），未在动态中逐项触发。
4. 样本无版本资源、无资源节，编译时间戳可能被构造；缺少厂商命名/公开报告佐证，家族判定不确定。
5. 运行期未联网，无法确认其 HTTP 实现的目标、协议格式与加密方式。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1/imphash |
| `ev-000002` | 哈希与指纹 | imphash=1e7f8626739842a1678589d4bb2c2fef |
| `ev-000003` | scan.entropy | .text 熵 6.379 |
| `ev-000004` | scan.entropy | .rdata 熵 7.515(含哈希表/加密字符串) |
| `ev-000005` | scan.entropy | .data 熵 6.577 |
| `ev-000006` | scan.entropy | .reloc 熵 5.42 |
| `ev-000007` | 字符串提取 | ascii 947/utf16le 11，flag 命中 0 |
| `ev-000012` | decompile.function | 0x32C90 计算 32 字节摘要(未确认算法) |
| `ev-000013` | decompile.function | 0x3452C 按名字哈希解析 PE 导出 |
| `ev-000017` | evidence.record | 哈希匹配 42 个敏感 API 的惰性解析包装器 |
| `ev-000018` | evidence.record | 内存镜像对比证实 .data 字符串运行期解密 |
| `telemetry:b024ddd7` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:b024ddd7:3656` | 进程事件监控 | 短命进程事件：b024ddd7d55bc3fb510b60c260bdf65f50dc1ad3fad4c2a6d3d5c98fd0446bb3.exe（pid 3656；MD5=151B3E325C610504909C3EBCE477E4A8,SHA256=B024DDD7D55BC3FB510B60C260BDF65F50DC1AD3FAD4C2A6D3D5C98FD0446BB3,IMPHASH=1E7F8626739842A1678589D4BB2C2FEF） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
