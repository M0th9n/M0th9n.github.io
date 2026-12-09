---
title: "恶意样本分析：CoinMiner（PE · exe · ed9c4f6c）"
listTitle: "CoinMiner · ed9c4f6c"
published: 2026-12-08
draft: false
description: "恶意（置信度中）：CoinMiner · miner · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["CoinMiner", "miner", "PE"]
family: "CoinMiner"
behaviors: ["miner"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **CoinMiner**（存疑） · 置信度 **中**
> 
> 别名：PyInstaller CoinMiner、Python coin miner
> 
> 公开恶意样本库将该 SHA-256 标记为 CoinMiner（标签含 CoinMiner），文件本身是典型的 PyInstaller 单文件封装引导器（含 _MEIPASS、PyMarshal_ReadObjectFromString、pyi-runtime-tmpdir 等完整引导器字符串），符合以 Python 打包方式投递挖矿载荷的形态。但该文件在 .rdata 中途截断，导入表与 PyInstaller 归档均不在文件内，本地无法复现挖矿或外联行为，因此恶意判定基于外部签名与封装形态，置信度中等。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **CoinMiner** · 别名 PyInstaller CoinMiner、Python coin miner · _存疑_ |
| 置信度 | **中** |
| 行为类 | miner |
| 难度 | easy |
| 首次出现 | 2026-12-07 01:35:36 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/ed9c4f6cc35cae6db5849f86cc5a317bce359cbd66f2290492c49972f16f9ed4/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">PyInstaller 单文件封装</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解包到临时目录</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">反序列化 Python 字节码</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">CRC32 校验归档</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">投放后未创建进程</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `ed9c4f6cc35cae6db5849f86cc5a317bce359cbd66f2290492c49972f16f9ed4` |
| MD5 | _未记录_ |
| 大小 | 139,264 字节（136.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | _未计算_ |
| TLSH | `T1CFD38D76A480C071C5B724784579CBF6AE7CAA711728E2CBC3B86C709F305E1667A1DE` |
| 编译时间 | 2018-09-04 14:43:33 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.65（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. PyInstaller 单文件封装

`T1027.002` · 置信度 **高** · 静态

该 PE 是 PyInstaller 单文件引导器，负责从自身尾部归档加载 Python 运行时与打包脚本。

> **证据**：.rdata 字符串含 _MEIPASS @0x20494、pyi-runtime-tmpdir @0x20568、PyInstaller 标识 @0x2065c/0x20680；入口 RVA 0x79D3 为 CRT/引导器启动桩。
> 
> **来源**：`ref:744c60d39b` · `ref:823c1741f4` · `ref:2779f8606c`

### 2. 解包到临时目录

`T1027.002` · 置信度 **高** · 静态

运行时在 %TEMP% 下创建 _MEI<随机> 目录，并把内嵌 Python 运行时解压到该目录后加载。

> **证据**：字符串 _MEIPASS @0x20494、P_MEI%d @0x20568、base_library.zip @0x20394、pyi-runtime-tmpdir @0x20568。
> 
> **来源**：`ref:744c60d39b`

### 3. 反序列化 Python 字节码

`T1059.006` · 置信度 **高** · 静态

通过 PyMarshal_ReadObjectFromString 与 PyImport_ExecCodeModule 等接口反序列化并执行打包的 Python 字节码。

> **证据**：字符串 PyMarshal_ReadObjectFromString @0x20028、PyImport_ExecCodeModule @0x1FF30、PyEval_EvalCode @0x1FFAC。
> 
> **来源**：`ref:744c60d39b`

### 4. CRC32 校验归档

`T1140` · 置信度 **中** · 静态

使用 CRC32 对归档成员做完整性校验，属于 zlib/PyInstaller 归档处理的常规逻辑。

> **证据**：CRC32 反射多项式 0xEDB88320 @0x21518；CRC32 查表首项 0x77073096 @0x2131C。
> 
> **来源**：`ref:833e1effa2`

### 5. GUI 无窗口启动

`T1564.003` · 置信度 **高** · 静态

以 Windows GUI 子系统构建，正常启动时不显示控制台窗口，便于静默驻留。

> **证据**：PE Optional Header subsystem=2 (WINDOWS_GUI)，入口 RVA 0x79D3。
> 
> **来源**：`ref:823c1741f4`

### 6. 导入表位于文件外

`T1027.002` · 置信度 **高** · 静态

PE 导入目录 RVA 0x2A85C 对应文件偏移 0x2985C，已超过文件末尾 0x22000，加载器无法解析导入；仿真在 RVA 0x2ACC8 处因访问缺失内存而停止。

> **证据**：pe_parse: IMPORT rva=0x2A85C/off=0x2985C；emu_run: invalid_mem@0x2ACC8（18 条指令后），该 RVA 对应文件偏移 0x29C68 亦越界。
> 
> **来源**：`ref:823c1741f4` · `ref:a5eaad81b0` · `ref:a740c2171e` · `ref:5cba0c8d7f`

### 7. 投放后未创建进程

`T1059.006` · 置信度 **高** · 动态

在动态沙箱中投放样本后，474 秒、824 次轮询的观测窗口内候选进程数为 0，系统事件日志未记录到该样本映像的进程创建，说明可执行文件未能启动。

> **证据**：动态沙箱 watch 记录：candidate_count=0、dumped_pids=[]、timeline events=[]；系统进程事件中仅有分析工具与系统进程。
> 
> **来源**：`ref:a7484335b9` · `ref:5cba0c8d7f`

### 8. 观测窗口无外联

`T1071` · 置信度 **高** · 动态

网络监控在观测窗口内未记录到样本进程发起的 DNS、HTTP 或 TCP 请求，仅有系统服务访问 Windows Update 与证书更新端点，未建立矿池或 C2 通道。

> **证据**：动态沙箱网络日志仅含 svchost 对 ctldl[.]windowsupdate[.]com / g[.]live[.]com 的系统更新与证书请求；无样本映像相关连接。
> 
> **来源**：`ref:a7484335b9`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\_MEI<random>`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `packer` | `PyInstaller onefile (MSVC 2017 bootloader, 32-bit GUI)` | 是 | 静态 |
| `payload_archive` | `absent: PE truncated at 0x22000, PyInstaller CArchive cookie missing` | 是 | 静态 |
| `runtime_extract_path` | `%TEMP%\_MEI<random>` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\_MEI<random>` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称已在动态环境中观察到挖矿或矿池通信：样本未能创建进程，网络监控中没有样本侧流量。
- 不得声称该文件可独立运行：导入表与 PyInstaller 归档均位于文件末尾之外，Windows 加载器无法完成导入解析。
- 不得将 CRC32 常量、cpuid 指令或 PEB 访问判定为勒索加密或反虚拟机技术：前者用于 zlib/PyInstaller 归档校验，后两者是 MSVC CRT 与引导器的常规代码模式。
- 不得给出具体矿池地址、钱包或 campaign 标识：Python 归档缺失，文件中没有可提取的配置。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 文件在 0x22000 处结束，位于 .rdata 中途；缺失 .rdata 后半、.data、.gfids、.rsrc、.reloc、导入表与 PyInstaller CArchive，无法提取 Python 载荷、配置、矿池或钱包。
2. 动态沙箱投放后未创建样本进程（候选进程 0），无法取得运行时行为、内存转储或网络会话，因而无法进行回代验证。
3. 家族归因依赖公开样本库签名 CoinMiner 与 PyInstaller 封装形态，未能在本地载荷中独立确认挖矿逻辑，故 uncertain=true。
4. 无法排除该文件是原始样本的不完整副本或被截断的诱饵/蜜罐投放物。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:7323a62746` | 样本分诊 | 哈希、节表、熵与加壳评分；导入符号 0，异常 8 项。 |
| `ref:823c1741f4` | PE 结构解析 | PE 头：32 位 GUI、入口 RVA 0x79D3、IMPORT RVA 0x2A85C；多个节 raw 区越过 EOF。 |
| `ref:744c60d39b` | 字符串提取 | PyInstaller 引导器字符串：_MEIPASS、PyMarshal_ReadObjectFromString、pyi-runtime-tmpdir、P_MEI%d 等。 |
| `ref:2779f8606c` | disasm.function | 入口 0x79D3: call 0x7F0E（__security_init_cookie）后 jmp 0x786B。 |
| `ref:f73ef9e1fb` | disasm.function | 0x786B 为 CRT/启动初始化流程，包含对 IAT 的间接调用。 |
| `ref:833e1effa2` | 密码学常量识别 | 仅命中 CRC32 常量（0xEDB88320 / 0x77073096），无 AES/TEA 等加密常量。 |
| `ref:83b75374cb` | 导入表解析 | 导入表为空（dll_count=0, symbol_count=0），因导入目录落在 EOF 之外。 |
| `ref:858f90c411` | addr.translate | IMPORT RVA 0x2A85C 对应文件偏移 0x2985C（section .rdata）。 |
| `ref:a5eaad81b0` | emu.run | 仿真 18 条指令后在 RVA 0x2ACC8 因非法内存停止。 |
| `ref:a7484335b9` | 动态分析平台 | 真实动态投放：474 秒、824 次轮询，候选进程 0，无转储；网络日志无样本流量。 |
| `ev-000022` | evidence.record | 自写脚本复核 PE 截断：文件 0x22000，多个节 raw 终点越界，CArchive cookie 不存在。 |
| `ev-000021` | evidence.record | 外部公开样本库元数据：签名为 CoinMiner，标签 CoinMiner/exe/honeypot。 |
| `telemetry:ed9c4f6c` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 105 条；已过滤工具/系统噪声 23 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
