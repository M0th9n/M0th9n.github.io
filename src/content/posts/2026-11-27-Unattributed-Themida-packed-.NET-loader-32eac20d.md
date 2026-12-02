---
title: "恶意样本分析：Unattributed Themida-packed .NET loader（PE · exe · 32eac20d）"
published: 2026-11-27
draft: false
description: "恶意（置信度低）：Unattributed Themida-packed .NET loader · loader/implant · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader","implant","PE"]
behaviors: ["loader","implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed Themida-packed .NET loader**（存疑） · 置信度 **低**
> 
> 样本以 Themida/WinLicense 强壳封装（.themida/.boot 段、W^X、仅 1 个导入符号），隐藏内层 .NET 载荷并在启动时动态加载 mscoree 与 ws2_32；受控执行中观察到其对系统模块执行运行时补丁后转入消息等待，未进入载荷阶段。结合伪造的版本信息（随机文件名、虚构公司）、requireAdministrator 清单与内置反调试/虚拟机检测，符合多阶段恶意加载器的特征。因载荷阶段未触发，未取得 C2 或具体家族标识。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed Themida-packed .NET loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · implant |
| 难度 | hard |
| 首次出现 | 2026-11-27 03:19:11 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">运行时补丁系统API</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">加载Winsock与.NET宿主</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">监控环境下转入等待</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Themida强壳封装</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">伪造版本信息伪装</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982` |
| MD5 | _未记录_ |
| 大小 | 15,621,632 字节（14.9 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **4** 条静态可得、**4** 条经动态分析取得。

### 1. 运行时补丁系统API

`T1027` · 置信度 **高** · 动态

进程内存扫描显示 6 个系统模块被改写：kernel32 62 处、KERNELBASE 46 处、ntdll 3 处、user32 2 处、advapi32 1 处，属于保护壳在用户态对系统 API 的运行时挂钩/修补。

> **证据**：内存扫描报告 code_scan：7ffe931d0000(kernel32) patches=62；7ffe91710000(KERNELBASE) patches=46；7ffe93d50000(ntdll) patches=3
> 
> **来源**：`ref:06ecad371f` · `ref:98de246623`

### 2. 加载Winsock与.NET宿主

`T1129` · 置信度 **高** · 动态

运行中的进程模块列表包含 ws2_32.dll 与 mscoree.dll，且内存镜像中存在指向 mscoree._CorExeMain 的引用，说明样本具备 Winsock 联网能力并以 .NET 宿主方式装载内层载荷。

> **证据**：进程模块表：0x7ffe93a60000 ws2_32.dll、0x7ffe78e70000 mscoree.dll；重建导入中 mscoree._CorExeMain @0xa96653
> 
> **来源**：`ref:e74ab14ede` · `ref:79f78b4163` · `ref:99a2ac5a50`

### 3. 监控环境下转入等待

`T1497.001` · 置信度 **高** · 动态

样本在受控环境中存活约 2.5 分钟：主线程停留在 win32u 的消息等待，另 3 个线程停留在 ntdll 等待；期间无子进程、无文件落盘、无网络请求，未进入载荷执行阶段。

> **证据**：线程上下文 rip=0x7ffe916e11c4(win32u)/0x7ffe93df0a74(ntdll)；观察窗口 candidate_count=0，网络监控无该 PID 的请求
> 
> **来源**：`ref:d4a54b67d2` · `ref:23d0deca80` · `ref:b02f05f066`

### 4. Themida强壳封装

`T1027.002` · 置信度 **高** · 静态

存在 .themida 可写可执行段与高熵 .boot 段，首个代码段熵 8.0，导入表仅保留 kernel32.GetModuleHandleA 一个符号，属已知壳段名与典型加壳布局。

> **证据**：scan.triage packing.score=0.85；sections: .themida W^X、.boot entropy=7.961；imports=1
> 
> **来源**：`ref:2d6ad37025` · `ref:857b383e4e` · `ref:9f63b7083d` · `ref:ee07ca2027` · `ev-000010` · `ev-000009`

### 5. 伪造版本信息伪装

`T1036` · 置信度 **高** · 静态

版本资源使用随机 12 位文件名 B02ES6VT7QH9JT.exe、虚构公司 Expto Tools Interactive NNC、产品名 F056EDC000x158 与超前版权年份，用于规避基于名称/元数据的识别。

> **证据**：版本资源 rva=0xa4cabc：CompanyName=Expto Tools Interactive NNC，OriginalFilename=B02ES6VT7QH9JT.exe，LegalCopyright=Copyright ©2026
> 
> **来源**：`ref:2c236a1188` · `ref:0c4005dd0a` · `ref:6b8744dcb9`

### 6. 强制管理员权限

`T1548` · 置信度 **高** · 静态

内嵌清单声明 requestedExecutionLevel=requireAdministrator，启动即请求管理员权限，为后续需要高权限的操作（服务/驱动/全局内存）做准备。

> **证据**：清单 rva=0xa4ce4c：<requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
> 
> **来源**：`ref:0c4005dd0a`

### 7. 内嵌反调试检测

`T1622` · 置信度 **高** · 静态

代码中静态存在 rdtsc 时间差、int 2Dh、cpuid 虚拟机/调试探测等反分析指令，分布在首个代码段与 .boot 段。

> **证据**：unpack.antidebug：rdtsc @rva 124402/18798263；int 2Dh @147767/18929889；cpuid @330156/18805532
> 
> **来源**：`ref:c8273abfe5`

### 8. 隐藏内层托管载荷

`T1027` · 置信度 **中** · 动态

加密段在磁盘上无原始数据或为高熵数据，内存转储中未出现解密后的 .NET 元数据（BSJB 仅命中系统组件），说明托管载荷仍受保护壳加密/虚拟化，未落地执行。

> **证据**：内存镜像 400000.*.exe：.themida 由 raw=0 变为 7,987,200 字节虚拟数据；全镜像仅 4,527 条 ASCII 字符串，无 mscorlib/BSJB 载荷元数据
> 
> **来源**：`ref:79f78b4163` · `ref:ec1f1dad28` · `ref:7634ccfbd8`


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
| `packer` | `Themida/WinLicense` | 是 | 静态 |
| `payload_runtime` | `.NET (mscoree/_CorExeMain)` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 Themida 壳与 .NET/Winsock 引用就断定为窃密器、勒索软件或挖矿程序：本次未取得任何 C2、配置、文件窃取或加密行为。
- 不能因为观察窗口内没有外联就认为样本无联网能力：ws2_32.dll 已被加载，且内层载荷未执行，网络行为可能尚未触发。
- 不能把内存中出现的 System.* / mscoree 等 .NET 元数据当作载荷内容：这些来自系统组件（mscoree、CoreUI 等），并非样本自身托管的程序集。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 沙箱产物打包阶段超时，系统事件遥测（注册表/服务/文件/证书）缺失，仅取得进程内存转储、模块表与网络监控日志。
2. 动态观察窗口内样本未产生外联、子进程或文件写入，无法确认 C2、配置与最终载荷类型。
3. 内存转储中未找到解密后的 .NET 程序集（BSJB 仅出现在系统模块），无法反编译载荷。
4. 仿真（emulate-to-OEP）在指令预算内未到达 OEP，Themida 虚拟化代码无法静态脱壳。
5. C2 与主机 IOC 均为空，不代表样本无相关能力，仅表示本次未观测到。

## 证据索引

<details>
<summary>展开 5 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=32eac20dee404ec6bfd5ec0353108810c2c316800952595ab27eb8c878faf982，大小 15,621,632 字节 |
| `ev-000003` | scan.entropy | 首个代码段熵 8.0（高），位于 off=1024/rva=8192 |
| `ev-000009` | PE 结构解析 | section .themida 同时可写可执行（W^X） |
| `ev-000010` | 样本分诊 | 加壳可能性 85%：导入符号极少、W^X、已知壳段名 .themida |
| `ev-000014` | 字符串提取 | ASCII 字符串 25,251 条，未出现有效配置或 C2 明文 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
