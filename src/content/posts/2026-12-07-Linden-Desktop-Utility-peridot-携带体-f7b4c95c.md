---
title: "恶意样本分析：Linden Desktop Utility （peridot） 携带体（PE · exe · f7b4c95c）"
listTitle: "Linden Desktop Utility (peridot) 携带体 · f7b4c95c"
published: 2026-12-07
draft: false
description: "恶意（置信度低）：Linden Desktop Utility (peridot) 携带体 · dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Linden Desktop Utility (peridot) 携带体", "dropper", "PE"]
family: "Linden Desktop Utility (peridot) 携带体"
behaviors: ["dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Linden Desktop Utility (peridot) 携带体**（存疑） · 置信度 **低**
> 
> 别名：peridot、Linden.DesktopUtility、peridot.dll
> 
> 宿主可执行体本身是一个使用 NativeAOT 编译的 .NET GUI 程序，导入面仅含运行时/COM/事件日志接口，运行期未出现文件、网络、进程或注册表操作；但文件在 PE 映像之外附加了 6,396,618 个十六进制字符（解码后 3,198,309 字节、熵约 8.0、尾部带长度字段与常量 0x9E3779B97F4A7C15），而宿主在运行期既不读取自身文件、也无任何文件 I/O 导入，内存中也未出现该数据块，符合“在正常宿主程序后附加加密载荷、由外部加载器读取”的携带式投递形态。载荷本身未被解密、未被执行，因此恶意性来自附加容器的异常结构而非运行行为，置信度中等。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Linden Desktop Utility (peridot) 携带体** · 别名 peridot、Linden.DesktopUtility、peridot.dll · _存疑_ |
| 置信度 | **低** |
| 行为类 | dropper |
| 难度 | medium |
| 首次出现 | 2026-12-07 12:55:47 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">启动并初始化运行时</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">加载图形与输入组件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">启动后崩溃触发WER</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">附加加密数据块</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">宿主无文件网络操作面</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60` |
| MD5 | _未记录_ |
| 大小 | 7,539,414 字节（7.2 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `80767d33baf178d4de5df02c11c61fdc` |
| TLSH | `T1C376CFC9D16E44D2DC067FF598242BE39B2446324B7400593A6FFD494F778FA812EEA2` |
| 编译时间 | 2026-12-01 06:36:21 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.58（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 启动并初始化运行时

`T1059` · 置信度 **高** · 动态

样本以 GUI 子系统启动，作为动态窗口内唯一候选进程（pid 7820）运行，加载 .NET NativeAOT 运行时并读取 DOTNET_gc* 等运行时环境配置。

> **证据**：动态时间线首个进程 pid=7820；仿真调用 _initterm/_initterm_e、GetEnvironmentVariableW(DOTNET_gcServer) 等
> 
> **来源**：`ref:bacdd4a44f` · `ref:e7198ebfbb`

### 2. 加载图形与输入组件

`T1106` · 置信度 **高** · 动态

进程建立 GUI 环境，加载 user32.dll、gdi32.dll、gdi32full.dll、imm32.dll 以及 ole32.dll/combase.dll 等组件，具备窗口与输入法交互能力。

> **证据**：运行期内存转储模块表含 user32.dll/gdi32.dll/imm32.dll/ole32.dll/combase.dll
> 
> **来源**：`ref:bacdd4a44f` · `ref:1a953be1b9`

### 3. 启动后崩溃触发WER

`T1106` · 置信度 **高** · 动态

进程启动约 0.5 秒后触发未处理异常，Windows 错误报告进程以 pid 7820 为目标生成报告；后续业务逻辑未完成，进程主线程停在样本 .text 内（rva 0x8ef79）。

> **证据**：遥测进程事件：WerFault.exe -u -p 7820；随后 WerFault.exe -pss -s 500 -p 7820；t0/t3 内存转储显示主线程挂起等待
> 
> **来源**：`ref:bacdd4a44f` · `ref:afaec0d34a`

### 4. 附加加密数据块

`T1027` · 置信度 **高** · 静态

在 PE 最后一个节（.rsrc，文件偏移 0x117000 之后）附加明文十六进制数据，解码得到 3,198,309 字节高熵数据（Shannon 熵约 8.0），尾部为 4 字节长度 0x00619ACA 与 8 字节常量 0x9E3779B97F4A7C15，构成自定义载荷容器。

> **证据**：overlay 起点 0x117000；hex 长度 6,396,618；解码长度 0x30CD65；尾部 ca9a6100 9e3779b97f4a7c15
> 
> **来源**：`ref:43d3e4ee1e`

### 5. 宿主无文件网络操作面

`T1106` · 置信度 **高** · 静态

导入表仅 11 个系统 DLL、150 个符号；全镜像检索不到 CreateFileW/ReadFile/InternetOpen/socket/RegSetValue/CreateProcess/WriteProcessMemory 等文件、网络、进程与持久化 API 名称，运行期也未出现相应行为，说明宿主本身不读取附加数据块。

> **证据**：imphash 80767d33baf178d4de5df02c11c61fdc；导入仅 KERNEL32/ADVAPI32/bcrypt/ole32/UCRT 等；API 名称检索仅命中运行时相关项
> 
> **来源**：`ref:7d1135f5a7` · `ref:e3963b900e`

### 6. GUI子系统与Linden清单

`T1106` · 置信度 **高** · 静态

PE 可选头声明 WINDOWS_GUI 子系统；资源节仅含版本信息与清单，清单声明 assemblyIdentity 为 Linden.DesktopUtility 9.2.5[.]4、requestedExecutionLevel=asInvoker，且无图标资源。

> **证据**：subsystem=2；rsrc 0x120000；VS_VERSION_INFO 位于 0x1160a6；manifest 自 0x1163fd 起
> 
> **来源**：`ref:a2693670e6` · `ev-000013`

### 7. 位域反序列化例程

`T1106` · 置信度 **中** · 静态

0x140001be0 从 64 位字中按模式表拆分 6 个位域，使用黄金比常量（0x9e3779b9/0x61c88647）与 0x6a1de31/0x85ebca6b 做索引混淆后写入哈希表，属于自定义二进制/存档格式解析逻辑，而非注入或解密壳。

> **证据**：反编译 FUN_140001be0 可见 imul 0x9e3779b9、0x85ebca6b 与按位取字段；scan.crypto 命中的 TEA delta 实际用于索引混淆
> 
> **来源**：`ev-000015` · `ev-000014`

### 8. 运行时自带调试相关导入

`T1106` · 置信度 **中** · 静态

导入表出现 IsDebuggerPresent、GetThreadContext/SetThreadContext 及 rdtsc/PEB/cpuid 指令，但均位于 .NET 运行时线程挂起与异常展开实现中，未发现应用层调用链或环境探测字符串。

> **证据**：静态反调试识别 6 项全部来自运行时导入/代码；入口及 TLS 路径反汇编为 CRT/NativeAOT 初始化
> 
> **来源**：`ref:a256b5a142` · `ev-000016`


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
| `product_name` | `Linden Desktop Utility` | 否 | 静态 |
| `assembly_name` | `peridot / Linden.DesktopUtility` | 否 | 静态 |
| `embedded_blob` | `0x117000 起 6,396,618 个十六进制字符，解码后 3,198,309 字节，熵约 8.0，尾部为 uint32 长度 0x00619ACA + 常量 0x9E3779B97F4A7C15` | 否 | 静态 |
| `encryption_algo` | `unknown（未解密）` | 否 | 静态 |
| `c2_hosts` | `未观测到（动态窗口内无外联）` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言附加的 3,198,309 字节数据块已被读取、解密或执行：宿主没有文件读取导入，运行期内存转储中既未出现其十六进制文本也未出现解码后的首字节。
- 不能把该文件归入某个具体恶意家族（如窃密/勒索/后门）；版本信息更可能来自被复用的正常宿主程序，且没有 YARA、多引擎或配置提取证据。
- 不能把 IsDebuggerPresent、GetThreadContext/SetThreadContext、rdtsc、PEB/cpuid 等命中当作恶意反调试；这些属于 .NET 运行时线程与异常实现，未看到应用层调用。
- 不能把 WerFault.exe 与 comsvcs.dll 小型转储进程视为样本子进程或注入行为；它们是动态环境为取证与错误报告而触发的系统进程。
- 不能因宿主在隔离环境中崩溃就判定其具有反虚拟机能力；崩溃发生在 GUI 初始化之后，未观测到环境探测或主动退出逻辑。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 附加数据块的加密算法与密钥未知，未能解出明文或第二阶段代码。
2. 宿主进程早期崩溃，后续行为（配置读取、载荷释放、外联）未取得动态证据。
3. 宿主导入面不含文件/网络/进程/注册表 API，且运行期无相应事件；但无法完全排除通过 COM 或运行时反射实现的间接操作。
4. 缺少多引擎、YARA 与公开沙箱报告佐证，家族命名仅为基于版本信息的候选。
5. 样本自身可读字符串极少（NativeAOT 裁剪），无法从字符串层面确认具体功能。
6. 动态环境为隔离虚拟机且 GPU/GUI 能力受限，宿主崩溃可能与环境相关而非样本自身设计。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=f7b4c95c...d2a60, md5=47918b9dc002ecbb8d5fcf06dc3e0337 |
| `ev-000002` | scan.imphash | imphash=80767d33baf178d4de5df02c11c61fdc |
| `ev-000004` | scan.entropy | .text 熵 6.58，各节均未达到加壳阈值 |
| `ev-000013` | 字符串提取 | ascii 2875 / utf16 516 条；仅见 peridot.exe、Linden Desktop Utility 等资源字符串 |
| `ev-000014` | 密码学常量识别 | TEA/XTEA delta 0x9E3779B9 命中 @0x21ba，经反编译确认为索引混淆常量 |
| `ev-000015` | decompile | FUN_140001be0 位域反序列化逻辑 |
| `ev-000016` | decompile | 同一位域解析例程的完整伪代码 |
| `ref:a2693670e6` | PE 结构解析 | AMD64 GUI PE，5 节，入口 rva 0xc70c0，映像 0x121000 |
| `ref:7d1135f5a7` | 导入表解析 | 11 个 DLL / 150 符号，仅运行时、COM 与事件日志接口 |
| `ref:43d3e4ee1e` | script | 附加十六进制数据解码：6,396,618 字符 -> 3,198,309 字节，熵 8.0，尾部长度+常量 |
| `ref:e3963b900e` | script | 全镜像 API 名称检索：仅命中 WriteFile/GetProcAddress 等运行时导入，无文件/网络/进程/持久化 API |
| `ref:bacdd4a44f` | dynamic-sandbox | 动态时间线：pid 7820 启动，无 dumped pid/hollows 命中，产物含内存转储、网络日志与遥测 |
| `ref:e7198ebfbb` | emulation | 仿真执行到达 .NET 运行时初始化，观测 DOTNET_gc* 配置读取，无文件/网络事件 |
| `ref:1a953be1b9` | memory-forensics | 进程转储模块表：user32/gdi32/imm32/ole32/combase 已加载 |
| `telemetry:f7b4c95c` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 114 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 26 条 |
| `etw:f7b4c95c:7820` | 进程事件监控 | 短命进程事件：f7b4c95c94c6e24254add42600b973ded1974ac999c6bd8f089cab64e40d2a60.exe（pid 7820；MD5=47918B9DC002ECBB8D5FCF06DC3E0337,SHA256=F7B4C95C94C6E24254ADD42600B973DED1974AC999C6BD8F089CAB64E40D2A60,IMPHASH=80767D33BAF178D4DE5DF02C11C61FDC） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
