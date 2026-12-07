---
title: "恶意样本分析：Unattributed masquerading DLL loader（PE · exe · a7c92987）"
listTitle: "loader/dropper · a7c92987"
published: 2026-12-06
draft: false
description: "恶意（置信度低）：Unattributed masquerading DLL loader · loader/dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["loader", "dropper", "PE"]
behaviors: ["loader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed masquerading DLL loader**（存疑） · 置信度 **低**
> 
> 该 DLL 导入表为空，却在 .rdata 尾部内嵌 ntdll.dll、kernel32.dll 与 23 个 API 名称，并在加载初始化阶段通过原生接口逐项解析（含 VirtualAlloc、VirtualProtect、CreateProcessW、CreateProcessA、WriteFile、GetTempPathW）。导出表冒用 libcurl.dll 的 54 个 curl_* 名称，而版本资源自述为 imecore.dll / Clipboard History Host / Litware Devices，三方命名互相矛盾。.rdata 约 10MB 与 tfevavxr 段以循环假词文本夹随机字节填充膨胀。上述组合符合伪装加载器/投放器的规避与装载手法，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed masquerading DLL loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · dropper |
| 难度 | medium |
| 首次出现 | 2026-12-06 13:50:48 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/a7c92987558f477c83636364c86f6022ab6b3f7eea84c34948e447c5197480c4/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">加载期解析23个API</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解析进程创建与写文件API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪造 libcurl 导出表</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">版本资源冒用输入法组件</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">内嵌 API 名称解析表</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `a7c92987558f477c83636364c86f6022ab6b3f7eea84c34948e447c5197480c4` |
| MD5 | _未记录_ |
| 大小 | 10,295,160 字节（9.8 MB） |
| 类型 | PE · `exe` |
| IMPHASH | _未计算_ |
| TLSH | _未采集_ |
| 编译时间 | 2026-12-06 12:01:34 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.51（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 加载期解析23个API

`T1106` · 置信度 **高** · 动态

模块初始化阶段通过 ntdll!LdrGetProcedureAddress 按名称逐项解析 23 个 Win32 API，调用点 pc=0x18001cd51，属于不依赖导入表的动态 API 解析。

> **证据**：dyn.run 记录 23 次 ntdll.LdrGetProcedureAddress；API 名称表位于 .rdata off 0x9A6DF8 起
> 
> **来源**：`ref:a45a105fd8` · `ref:5a4af1451b`

### 2. 解析进程创建与写文件API

`T1105` · 置信度 **中** · 动态

解析列表中包含 GetTempPathW、CreateFileW、WriteFile、CloseHandle、CreateProcessW、CreateProcessA、WaitForSingleObject，具备把数据写入磁盘并拉起子进程的能力；本次仅观测到解析动作，未观测到实际调用。

> **证据**：dyn.run 返回的 23 个名称含 CreateProcessW/CreateProcessA/WriteFile/GetTempPathW；对应名称表位于 .rdata 尾部
> 
> **来源**：`ref:a45a105fd8` · `ref:8c2ca2d8fd`

### 3. 伪造 libcurl 导出表

`T1036.005` · 置信度 **高** · 静态

导出表 DLL 名为 libcurl.dll，导出 54 个 curl_easy_*、curl_multi_*、curl_share_* 等 curl 函数，用于把文件伪装成合法网络库。

> **证据**：pe.exports: dll_name=libcurl.dll, count=54, 首个导出 curl_easy_cleanup RVA 0x15F70
> 
> **来源**：`ref:f82db2daf5` · `ref:721b4b1027`

### 4. 版本资源冒用输入法组件

`T1036.005` · 置信度 **高** · 静态

版本资源声明 CompanyName=Litware Devices、FileDescription=User-mode helper library、InternalName=imecore、OriginalFilename=imecore.dll、ProductName=Clipboard History Host、FileVersion=3.8.15069.646，与导出表命名冲突。

> **证据**：.rsrc 原始数据 offset 10293760 处解析出的 VS_VERSION_INFO 字段
> 
> **来源**：`ref:2c34d946db` · `ref:621a76355a`

### 5. 内嵌 API 名称解析表

`T1027` · 置信度 **高** · 静态

.rdata 尾部连续保存 ntdll.dll、kernel32.dll 宽字符串和 23 个 API 名称（VirtualProtect、LoadLibraryA、GetProcAddress、VirtualAlloc、VirtualFree、HeapAlloc、HeapFree、GetProcessHeap、LocalAlloc、LocalFree、GetTempPathW、GetTickCount、lstrcpyW、lstrcatW、lstrlenW、CreateFileW、WriteFile、CloseHandle、CreateProcessW、CreateProcessA、WaitForSingleObject、Sleep、CreateThread），配合零导入表使用。

> **证据**：.rdata off 0x9A6DF8 起的连续 ASCII 名称表；pe.imports 返回 0 个导入符号
> 
> **来源**：`ref:8c2ca2d8fd` · `ref:5a4af1451b` · `ref:95bcdd2694`

### 6. 控制流混淆与间接跳转

`T1027` · 置信度 **高** · 静态

FUN_18001b380 及其邻接区域使用大量无意义算术、恒真/恒假不透明谓词，并以 jmp rdx 跳入下一指令块，掩盖真实控制流。

> **证据**：0x1B380 段起出现 imul/shr/and/sete 组合与 0x1B3F0 处 jmp rdx；0x1BF40 为 CRT 启动例程
> 
> **来源**：`ref:b6275cd02a` · `ref:92d03f36c6`

### 7. 10MB 文本填充膨胀

`T1027.001` · 置信度 **高** · 静态

.rdata 约 10MB 由 192 字节周期的可读假词文本（如 oemcx ozzoanq ecllxeq chmzq）与随机字节交替填充；tfevavxr 段 167,424 字节同构，并在填充流中夹带 tfevavxr 标记，用于二进制膨胀与干扰分析。

> **证据**：scan.triage: .rdata 10,008,576 字节、tfevavxr 167,424 字节；填充周期 192；off 0x31EC0 附近出现 tfevavxr 标记
> 
> **来源**：`ref:04a3f7786b` · `ref:1d25b4d1ca` · `ref:621a76355a`

### 8. 零导入表交付

`T1027` · 置信度 **高** · 静态

PE 导入目录 RVA/Size 均为 0，文件不声明任何静态导入 DLL，全部依赖运行时解析，规避基于导入表与 imphash 的检测。

> **证据**：pe.parse: IMPORT rva=0 size=0；pe.imports: dll_count=0, symbol_count=0, imphash 为空
> 
> **来源**：`ref:95bcdd2694` · `ref:721b4b1027`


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
| `export_dll_name` | `libcurl.dll` | 否 | 静态 |
| `resource_original_filename` | `imecore.dll` | 否 | 静态 |
| `resource_product_name` | `Clipboard History Host` | 否 | 静态 |
| `api_resolver` | `ntdll!LdrGetProcedureAddress + 23 项 kernel32 API 名称表` | 是 | 静态 |
| `padding_section` | `tfevavxr（167424 字节）+ .rdata 约 10MB、192 字节周期假词文本填充` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 仅凭 CreateProcessW/CreateProcessA/WriteFile 出现在解析表中，不能断言样本已写入文件或拉起子进程；本次动态观测未记录到这些调用。
- 不能因导出 curl_* 就判定为正常 libcurl 库：导出名与版本资源、文件名互相矛盾，且存在零导入表、控制流混淆与动态 API 解析。
- 不能报 ransomware、stealer、banker 等具体家族：未发现文件加密、浏览器/凭据窃取或凭据访问行为。
- 不能断言存在网络外联或 C2：文件中未发现 URL、域名或 IP 字符串。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 真实沙箱直接投放该 DLL 时未创建新进程、无文件与网络事件（时间线 candidates=0、events=[]），未能取得落地行为，reproduced=false。
2. 动态 API 解析仅在用户态仿真中观测到；CreateProcess/WriteFile 等是否被实际调用未能证实，相关能力判断为中置信度。
3. 未发现 C2、URL、域名或 IP；未观测到解密后的第二阶段载荷，tfevavxr 与 .rdata 填充数据未完全逆向。
4. 未进行厂商引擎、YARA 或公开沙箱比对，family 为未归因描述，置信度低。

## 证据索引

<details>
<summary>展开 22 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:04a3f7786b` | 样本分诊 | 哈希/段熵/异常/加壳评分：.rdata 10,008,576 字节，导入符号 0，packing 0.25 |
| `ref:95bcdd2694` | 导入表解析 | dll_count=0, symbol_count=0, imports=[]，imphash 为空 |
| `ref:721b4b1027` | PE 结构解析 | AMD64 DLL、entry RVA 0x16B40、IMPORT/EXPORT 目录与 6 个段布局 |
| `ref:f82db2daf5` | pe.exports | dll_name=libcurl.dll，54 个 curl_* 导出及其 RVA |
| `ref:10e7fa9e49` | 字符串提取 | ASCII/UTF16 字符串与 flag 正则命中；主体为循环假词文本 |
| `ref:1c43ceee3f` | disasm.function | 入口 0x16B40：cmp edx,1 / DLL_PROCESS_ATTACH 分支并调用 CRT 启动 |
| `ref:9cb2227bfb` | disasm.function | 导出 curl_easy_cleanup（0x15F70）实现片段 |
| `ref:7f9fd87250` | decompile.symbols | 114 个函数与字符串视图，确认导出函数实现与填充文本 |
| `ref:d1de9c1602` | script | 定位 libcurl/LoadLibrary/VirtualAlloc 标记、tfevavxr 段头与 zip 内容 |
| `ref:8c2ca2d8fd` | script | 从 .rdata 尾部提取 23 项 API 名称表与 libcurl.dll 字符串 |
| `ref:1d25b4d1ca` | script | 确认 PE 时间戳、MZ 为填充内误报、192 字节填充周期 |
| `ref:5a4af1451b` | script | dump .rdata 尾部：ntdll/kernel32 宽字符串、API 表、二进制 blob 与导出目录 |
| `ref:b6275cd02a` | disasm.function | 0x1B380 区域大量算术/比较与 jmp rdx 间接跳转 |
| `ref:92d03f36c6` | disasm.function | 0x1B3F0 不透明谓词与跳到下一块的间接跳转 |
| `ref:22a91ad572` | disasm.function | 0x1BF40 CRT 启动例程：逐项复制初始化字节并调用启动函数 |
| `ref:a45a105fd8` | dyn.run | 用户态仿真观测到 23 次 ntdll.LdrGetProcedureAddress，pc=0x18001cd51，无文件/网络事件 |
| `ref:e70270c5cd` | 动态分析平台 | 真实沙箱投放：candidates=0、dumped_pids=[]、timeline events=[]，未产生子进程 |
| `ref:2c34d946db` | script | 解析 .rsrc 版本资源：Litware Devices / imecore.dll / Clipboard History Host / 3.8.15069.646 |
| `ref:621a76355a` | script | dump 0x31EC0 附近填充流中的 tfevavxr 标记及 .rsrc 资源字符串 |
| `ref:705269c467` | script | 列出沙箱产物 zip 的 48 个成员及大小 |
| `ref:c4a320717b` | script | 读取 watch 时间线、hollows 摘要与网络监控日志：无样本进程与会话 |
| `telemetry:a7c92987` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 101 条；已过滤工具/系统噪声 22 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
