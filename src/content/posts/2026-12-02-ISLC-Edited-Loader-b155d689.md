---
title: "恶意样本分析：ISLC Edited Loader（PE · dll · b155d689）"
listTitle: "ISLC Edited Loader · b155d689"
published: 2026-12-02
draft: false
description: "恶意（置信度中）：ISLC Edited Loader · loader/injector · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["ISLC Edited Loader", "loader", "injector", "PE"]
family: "ISLC Edited Loader"
behaviors: ["loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ISLC Edited Loader**（存疑） · 置信度 **中**
> 
> 别名：Wagnardsoft ISLC 伪装、自定义 .NET 注入加载器
> 
> 该文件是伪装成 Wagnardsoft「Intelligent Standby List Cleaner (ISLC) Edited」的 .NET 程序集，但元数据与 IL 中存在与内存清理工具无关的加载器行为：把 VirtualAlloc、WriteProcessMemory、VirtualProtect、OpenProcess、CloseHandle、FindResourceA、kernel32.dll 等 API 名称拆成片段，运行时拼接后经 GetProcAddress 与 Marshal.GetDelegateForFunctionPointer 解析；使用 AES/Rijndael 与 CryptoStream 解密内置静态数组；调用 Debugger.get_IsAttached 并在检出调试器时抛出「Debugger Detected」；大量使用反射、DynamicMethod、GetManifestResourceStream。这些是 .NET 注入加载器的典型组合，而非正常 ISLC 功能。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ISLC Edited Loader** · 别名 Wagnardsoft ISLC 伪装、自定义 .NET 注入加载器 · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · injector |
| 难度 | medium |
| 首次出现 | 2026-12-02 06:37:29 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装内存清理工具</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">拆分字符串解析API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">AES解密内置数据</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">检测调试器</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">反射加载执行</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e` |
| MD5 | _未记录_ |
| 大小 | 72,075 字节（70.4 KB） |
| 类型 | PE · `dll` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T1DB631A167BAFDB52D2AE4777C4E240000372E715A523D71F2DCD22A92E93BDA86C1787` |
| 编译时间 | 2026-11-16 01:15:44 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 5.85（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 伪装内存清理工具

`T1036.005` · 置信度 **高** · 静态

程序集元数据自称为 Wagnardsoft 的 Intelligent Standby List Cleaner (ISLC) Edited 1.0.3[.]8，公司名、版权、产品名与文件版本完整伪造，便于被当作正常工具加载。

> **证据**：字符串偏移 4276556-4277440：CompanyName=Wagnardsoft、ProductName=ISLC Edited、FileVersion=1.0.3[.]8、Copyright © Wagnardsoft 2026
> 
> **来源**：`ev-000007` · `ev-000001`

### 2. 拆分字符串解析API

`T1106` · 置信度 **高** · 静态

将 VirtualAlloc、WriteProcessMemory、VirtualProtect、OpenProcess、CloseHandle、FindResourceA、kernel32.dll 拆成「Virtual 」「Alloc」等片段，运行时拼接后经 GetProcAddress 与 Marshal.GetDelegateForFunctionPointer 解析为委托，规避导入表与字符串检测。

> **证据**：字符串偏移 48163-48332：'Virtual '、'Alloc'、'Write '、'Process '、'Memory'、'Protect'、'Open '、'Close '、'Handle'、'kernel '、'32.dll'；IL 包装方法 bnx/Cne/mnE/Bnh/WnO/Qnc 位于 RVA 0x8610-0x87e8
> 
> **来源**：`ev-000007`

### 3. AES解密内置数据

`T1140` · 置信度 **高** · 静态

使用 AesCryptoServiceProvider/RijndaelManaged，以 <PrivateImplementationDetails> 中的静态数组作为 Key/IV，调用 CreateDecryptor 与 CryptoStream 解密内置字节数组，再交由后续反射/委托逻辑处理。

> **证据**：IL 方法 onH（RVA 0x8904）调用 set_Key/set_IV/CreateDecryptor/CryptoStream/FlushFinalBlock；字符串包含 AesCryptoServiceProvider、RijndaelManaged、CryptoStream、FromBase64String
> 
> **来源**：`ev-000007` · `ev-000008`

### 4. 检测调试器

`T1622` · 置信度 **高** · 静态

在初始化路径中调用 System.Diagnostics.Debugger.get_IsAttached，检测到调试器时抛出异常并显示「Debugger Detected」，阻止动态分析。

> **证据**：字符串偏移 48257「Debugger Detected」；IL 方法 ln5（RVA 0x82b4）ldstr 该字符串并 throw；元数据包含 Debugger、get_IsAttached
> 
> **来源**：`ev-000007`

### 5. 反射加载执行

`T1620` · 置信度 **中** · 静态

通过 GetTypes/GetMethods/MethodBase.Invoke、Activator.CreateInstance、GetManifestResourceStream、DynamicMethod/ILGenerator 等在内存中反射定位并调用后续代码，主逻辑不以静态直接调用形式呈现。

> **证据**：字符串包含 GetTypes、GetMethods、Invoke、Activator、CreateInstance、GetManifestResourceStream、DynamicMethod、ILGenerator、GetDelegateForFunctionPointer
> 
> **来源**：`ev-000007`

### 6. 准备跨进程注入

`T1055` · 置信度 **中** · 静态

解析并封装 OpenProcess、WriteProcessMemory、VirtualAlloc、VirtualProtect、CloseHandle 等进程注入所需 API，具备将解密后代码写入目标进程并修改内存权限执行的能力。

> **证据**：IL 包装方法 WnO/Cne/mnE/Bnh/Qnc 位于 RVA 0x866c-0x87e8；字符串包含 'Open '、'Process'、'Write '、'Memory'、'Virtual '、'Protect'
> 
> **来源**：`ev-000007`

### 7. 游戏界面作掩护

`T1036` · 置信度 **高** · 静态

内含完整 Sokoban 推箱子 WinForms 界面（Level/Moves/Pushes、关卡完成与暂停提示），运行时展示正常游戏交互，掩盖后台加载行为。

> **证据**：字符串偏移 39950-42500：Sokoban、Advanced Sokoban、Push every crate onto a target.、Level Complete、MOVES、PUSHES
> 
> **来源**：`ev-000007`

### 8. 混淆元数据与控制流

`T1027` · 置信度 **高** · 静态

类型与方法名被重命名为 SQ、g0、ET2 等短随机串，使用 SuppressIldasmAttribute、<PrivateImplementationDetails> 常量数组以及大规模 switch 控制流平坦化（方法 j664... 含 200 余个分支），增加静态分析成本。

> **证据**：类型表含 SQ/g0/bT4/ET2 等随机名；字符串含 SuppressIldasmAttribute；方法 j664a88490ca445939a5ee4326e338831（RVA 0x8c80）switch 目标 200+
> 
> **来源**：`ev-000007`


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
| `encryption_algo` | `AES/Rijndael（AesCryptoServiceProvider、RijndaelManaged），Key/IV 取自 <PrivateImplementationDetails> 静态数组；同时存在 MD5 实现` | 是 | 静态 |
| `injection_apis` | `VirtualAlloc、WriteProcessMemory、VirtualProtect、OpenProcess、CloseHandle、FindResourceA（均从 kernel32.dll 动态解析）` | 是 | 静态 |
| `payload_location` | `内置加密字节数组/托管资源，在内存中 AES 解密后反射加载；明文与最终注入目标未静态还原` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得判定为勒索或窃密：未发现文件加密、浏览器凭据、钱包或键盘记录相关的路径与 API 证据。
- 不得声称存在实际 C2 外联：字符串与结构分析未发现 URL、IP 或域名，网络配置未恢复。
- 不得声称已在真实环境成功注入执行：本次未取得运行时注入结果或目标进程证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 样本为托管 DLL，需要外部宿主加载；本次分析未直接引爆，未取得运行时进程、内存与网络行为。
2. 内置加密载荷的明文与最终注入目标未能静态还原，AES Key/IV 与密文仍停留在 <PrivateImplementationDetails> 与资源层。
3. 未发现网络 IOC，无法确认 C2；当前结论基于 .NET 元数据、字符串与 IL 结构。
4. 反调试与反射链使部分调用关系只能间接推断，相关行为置信度为中。

## 证据索引

<details>
<summary>展开 8 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=b155d689386235e22ea9f3ade9ea3b6404342147767debe1d8ac6c7d78bdaa8e, md5=a867533bdc98fef57db06347f39e5556 |
| `ev-000002` | scan.imphash | imphash=dae02f32a21e03ce65412f6e56942daa；仅导入 mscoree!_CorDllMain |
| `ev-000003` | scan.entropy | .text 熵 5.851 |
| `ev-000004` | scan.entropy | .rsrc 熵 2.83 |
| `ev-000005` | scan.entropy | .reloc 熵 0.102 |
| `ev-000006` | 样本分诊 | 加壳可能性 25%，信号为导入符号极少（1） |
| `ev-000007` | 字符串提取 | 抽取 739 条 ASCII / 160 条 UTF-16LE 字符串，含 ISLC 伪装信息、拆分 API 名、AES/反射/反调试相关标识与 Sokoban 界面文本 |
| `ev-000008` | 密码学常量识别 | MD5 T-table 常量命中 @0x10d52 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
