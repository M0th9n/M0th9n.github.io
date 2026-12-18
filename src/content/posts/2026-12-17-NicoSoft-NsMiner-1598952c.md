---
title: "恶意样本分析：NicoSoft/NsMiner（PE · exe · 1598952c）"
listTitle: "NicoSoft/NsMiner · 1598952c"
published: 2026-12-17
draft: false
description: "恶意（置信度高）：NicoSoft/NsMiner · miner/loader · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["NicoSoft/NsMiner", "miner", "loader", "PE"]
family: "NicoSoft/NsMiner"
behaviors: ["miner", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **NicoSoft/NsMiner** · 置信度 **高**
> 
> 别名：NicoSoft.Sql、NsMiner、XMRig 6.26.0 (modified)
> 
> 样本为托管 DLL 加载器（程序集 NicoSoft.Sql），内嵌资源 java.dll 是一个修改版 XMRig 6.26.0 原生 x64 DLL，导出 NsMinerStart/NsMinerIsRunning。反编译显示其硬编码矿池 pool[.]nicosoft[.]xyz:9716、Monero 钱包地址与挖矿线程参数，创建互斥量 nicosoft-rx-v2、绑定本地端口 19716，并周期性终止其他 xmrig 进程；属于典型的隐蔽加密货币挖矿（miner/loader）恶意程序。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **NicoSoft/NsMiner** · 别名 NicoSoft.Sql、NsMiner、XMRig 6.26.0 (modified) |
| 置信度 | **高** |
| 行为类 | miner · loader |
| 难度 | medium |
| 首次出现 | 2026-12-15 14:55:03 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">反射加载内嵌矿工</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内嵌 XMRig 矿工</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">硬编码矿池钱包</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">创建互斥锁本地监听</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">启动矿工工作线程</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370` |
| MD5 | _未记录_ |
| 大小 | 1,475,072 字节（1.4 MB） |
| 类型 | PE · `exe` |
| IMPHASH | _未计算_ |
| TLSH | `T19265AE66B7A401B8D6BBC17CCA975A07D7B2744103219AEF27E04B653F27BE0163E760` |
| 编译时间 | 2026-12-13 19:03:12 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.53（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **7** 条行为，每条都挂了证据，且全部静态可得。

### 1. 反射加载内嵌矿工

`T1027` · 置信度 **高** · 静态

托管 DLL 从自身清单资源 "java.dll" 读取内嵌 x64 原生 DLL，经 MemoryModule 手动映射（重定位、解析导入、TLS 回调）加载后解析导出 NsMinerStart 并调用；该程序集无导出、无托管入口。

> **证据**：NicoSoft.Sql.SqlTools.LoadImage/StartMiner 读取 ManifestResource "java.dll"，call MemoryModule.Load，随后 GetProcAddress("NsMinerStart") 并调用委托
> 
> **来源**：`ref:ac7049b282` · `ref:adcf5bab73` · `ref:3ae9841c0a`

### 2. 内嵌 XMRig 矿工

`T1496` · 置信度 **高** · 静态

内嵌原生 DLL 为基于 XMRig 6.26.0 的修改版，保留 RandomX/Monero 挖矿模块与 stratum 网络实现，并新增 NsMinerStart/NsMinerIsRunning 导出作为宿主调用入口。

> **证据**：导出 NsMinerStart @0x71420 / NsMinerIsRunning @0x715c0；字符串 XMRig 6.26.0、randomx、stratum+tcp://、Monero
> 
> **来源**：`ref:25f1d4e8bf` · `ref:1a51162e3f` · `ref:3ae9841c0a` · `ref:baec1dee90`

### 3. 硬编码矿池钱包

`T1496` · 置信度 **高** · 静态

矿工初始化函数硬编码矿池地址 pool[.]nicosoft[.]xyz:9716、Monero 钱包地址 44sdmBKr…ZfR，并组装 -o/-u/-p/-k 与 --cpu-max-threads-hint=50 参数；矿工口令字段取计算机名，失败时回退为 nicosoft。

> **证据**：FUN_180070f60 @0x180070f60 写入 -o pool[.]nicosoft[.]xyz:9716、-u 钱包、-p 主机名/nicosoft、-k、--cpu-max-threads-hint=50
> 
> **来源**：`ref:d012610c12` · `ref:704b89e51d`

### 4. 创建互斥锁本地监听

`T1496` · 置信度 **高** · 静态

NsMinerStart 先创建互斥量 "nicosoft-rx-v2" 防止重复运行（已存在则直接返回），随后以 AF_INET 在 127.0.0[.]1:19716 建立 TCP 套接字并 bind/listen，再创建两个工作线程。

> **证据**：NsMinerStart @0x180071420: CreateMutexA("nicosoft-rx-v2"); socket/bind/listen 127.0.0[.]1:19716; CreateThread x2
> 
> **来源**：`ref:3ae9841c0a`

### 5. 启动矿工工作线程

`T1496` · 置信度 **高** · 静态

NsMinerStart 创建的线程 FUN_180071400 进入引擎初始化函数 FUN_180070f60，构造 XMRig Process/App 并执行 app.exec 启动 RandomX 挖矿；另一线程负责清理竞争进程。

> **证据**：CreateThread(FUN_180071400) -> FUN_180070f60 -> "run_engine enter" / App.exec；CreateThread(FUN_180070ce0)
> 
> **来源**：`ref:3ae9841c0a` · `ref:3c07eb09a2` · `ref:d012610c12`

### 6. 终止其他矿工进程

`T1489` · 置信度 **高** · 静态

线程 FUN_180070ce0 每 10 秒通过进程快照枚举系统进程，匹配 xmrig.exe、xmrig-6.exe 以及 xmrig-*.exe（长度大于 4），排除自身 PID 后调用 OpenProcess+TerminateProcess 强制结束，以独占挖矿资源。

> **证据**：FUN_180070ce0 @0x180070ce0: Process32FirstW/NextW、比较 "xmrig.exe"/"xmrig-"、OpenProcess(1)+TerminateProcess、Sleep(10000)
> 
> **来源**：`ref:3b21cb69b3`

### 7. 静态含反调试检测

`T1622` · 置信度 **中** · 静态

样本包含 NtQueryInformationProcess、CPUID、IsDebuggerPresent、RDTSC 等反调试/环境检测静态特征；本次动态加载未启用反调试绕过，hook_audit_count=0，未观测到运行时绕过行为。

> **证据**：动态预检 anti_debug.level=high_confidence_evasion; signals=[CPUID, IsDebuggerPresent, NtQueryInformationProcess, RDTSC]; bypass_applied=false
> 
> **来源**：`ref:22f34eddb8` · `ref:f6b99a89d5`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `pool[.]nicosoft[.]xyz:9716` | 9716 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `nicosoft-rx-v2`（高置信）

**落地路径**

- `nicosoft_crash.txt`（高置信）
- `nicosoft_trace.txt`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `pool[.]nicosoft[.]xyz:9716` | 是 | 静态 |
| `c2_port` | `9716` | 是 | 静态 |
| `wallet` | `44sdmBKrPYo6t1Ep2EbkpVKmrgE8mvcbfd3UoXjpCdbRTVAy5RQUwM4WsxYL3NbuPM9BqZ4C7TTsqKzDf9Dw5QCk9Tx2ZfR` | 是 | 静态 |
| `mining_algorithm` | `RandomX / Monero (XMRig 6.26.0)` | 是 | 静态 |
| `worker_id` | `计算机名（失败时回退 nicosoft）` | 是 | 静态 |
| `cpu_max_threads_hint` | `50` | 否 | 静态 |
| `mutex` | `nicosoft-rx-v2` | 是 | 静态 |
| `local_listen` | `127.0.0[.]1:19716` | 否 | 静态 |
| `miner_version` | `XMRig 6.26.0 (build 2026-12-14)` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `pool[.]nicosoft[.]xyz:9716`（端口 9716）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `nicosoft_crash.txt`、`nicosoft_trace.txt` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **检测线索**：以互斥体 `nicosoft-rx-v2` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得因静态命中 NtQueryInformationProcess 等反调试信号就声称样本已在运行时成功实施反调试绕过；本次分析未启用反调试绕过，动态审计计数为 0。
- 不得声称本次动态沙箱已观察到挖矿或矿池通信：沙箱仅成功加载托管程序集而未调用托管入口，未观测到样本进程、内存或网络行为。
- 不得将样本归类为勒索软件或信息窃取程序；其核心功能是加密货币挖矿与竞争矿工进程清理。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 是（stage2 `d8e27b2dc789248d0b499fb8522fd048fde24338447cf247737dcbe57687a34d`） |

**未复现原因**：导出入口不可用。

**局限与待验证**

1. 动态沙箱以 PowerShell 宿主成功加载程序集（load_ok=true、call_ok=true、dotnet_entry_invoked=false），但未调用托管入口，未观察到矿工线程、矿池连接或文件行为，因此 reproduced=false。
2. 动态沙箱产物回收阶段超时，未取得完整内存转储回传；因此无法提供运行时内存取证证据。
3. 矿池 pool[.]nicosoft[.]xyz:9716 仅来自静态硬编码配置，未取得任何网络监控中的完整请求/响应会话，故 c2 标记为 static 且 pending_dynamic_verify=true。
4. 反调试/环境检测信号来自静态预检，未在本次动态窗口中验证其运行时效果。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:07e3914c92` | 样本分诊 | 样本 sha256=1598952c2adb5a88922fb641deb4b751ee547156f77b7e5a4653bacefb666370，md5=d9476687db555c6453690cf1ffe07fdf，大小 1475072；仅 .text/.rsrc 两节，无导入/导出 |
| `ref:4669ed72fc` | 字符串提取 | 字符串抽取: ASCII 4840 条 / UTF-16LE 259 条 |
| `ref:ac7049b282` | dnfile 解析 | 托管元数据: 程序集 NicoSoft.Sql，清单资源 java.dll，CLI ResourcesRva=0x2B80；内嵌 PE 位于偏移 0xD84 |
| `ref:25f1d4e8bf` | PE 解析 | 提取 java.dll 资源 (sha256 d8e27b2d…7a34d)，x64 DLL，导出 NsMinerStart/NsMinerIsRunning，导入 WS2_32/ADVAPI32/KERNEL32 等 |
| `ref:adcf5bab73` | IL 反汇编 | SqlTools.StartMiner 通过 LoadImage 读取资源 "java.dll"、MemoryModule.Load 映射、GetProcAddress("NsMinerStart") 并调用 |
| `ref:1a51162e3f` | 字符串抽取 | 内嵌矿工字符串: XMRig 6.26.0、stratum+tcp://、randomx、Monero、pool[.]nicosoft[.]xyz:9716 等 |
| `ref:3ae9841c0a` | decompile.function | 反编译 NsMinerStart @0x180071420: 创建互斥量 nicosoft-rx-v2、绑定 127.0.0[.]1:19716、创建两个工作线程 |
| `ref:baec1dee90` | decompile.function | 反编译 NsMinerIsRunning @0x1800715c0: 返回运行状态标志 |
| `ref:3c07eb09a2` | decompile.function | 反编译 FUN_180071400: 调用 FUN_180070f60 启动挖矿引擎 |
| `ref:3b21cb69b3` | decompile.function | 反编译 FUN_180070ce0: 每 10 秒枚举并终止 xmrig.exe / xmrig-*.exe 进程 |
| `ref:d012610c12` | decompile.function | 反编译 FUN_180070f60: 硬编码矿池 pool[.]nicosoft[.]xyz:9716、钱包地址、-o/-u/-p/-k/--cpu-max-threads-hint=50 并执行 App.exec |
| `ref:704b89e51d` | bash | 内嵌矿工字符串与钱包地址定位: pool[.]nicosoft[.]xyz:9716、44sdmBKr…ZfR、nicosoft-rx-v2、nicosoft_crash.txt / nicosoft_trace.txt |
| `ref:22f34eddb8` | bash | 动态计划与静态预检: kind=pe_dotnet_dll，anti_debug.level=high_confidence_evasion，signals 含 NtQueryInformationProcess/CPUID/IsDebuggerPresent/RDTSC |
| `ref:f6b99a89d5` | 动态沙箱产物读取 | 加载记录与监控时间线: load_ok=true、call_ok=true、dotnet_entry_invoked=false、hook_audit_count=0；无样本矿池连接记录 |
| `dynamic_plan:1598952c` | PE 结构解析 | 纯字节预检类型 pe_dotnet_dll，建议档位 windows_sandbox，反调试分级 high_confidence_evasion |
| `dll_loader:1598952c` | 内存转储 | 客体加载器记录：load_ok=True，call_attempted=True，call_ok=True，mode=dotnet |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
