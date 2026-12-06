---
title: "恶意样本分析：WPS Office kvpvbsext64.dll （Kingsoft kvprinter component） · （PE · exe · 709fc7b4）"
listTitle: "未归因 · 709fc7b4"
published: 2026-12-05
draft: false
description: "良性（置信度高）：WPS Office kvpvbsext64.dll (Kingsoft kvprinter component) · benign · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["PE"]
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!NOTE]
> **判定：良性** · 家族 **WPS Office kvpvbsext64.dll (Kingsoft kvprinter component)** · 置信度 **高**
> 
> 别名：kvpvbsext、kvprinter、Kingsoft WPS Office
> 
> 文件是 PE32+ DLL（扩展名被改为 .exe），PE Authenticode 签名有效，签署主体为珠海金山办公软件有限公司（DigiCert 代码签名链，时间戳 2025-06-04），版本资源与调试符号路径均指向 WPS Office 12.1.0.26375 的 kvprinter 组件 kvpvbsext64.dll。导入面仅 KERNEL32 及 USER32/SHELL32/ole32/OLEAUT32/SHLWAPI 五个用户态 DLL，无网络、注册表、服务、计划任务、进程注入或密码学相关导入；动态沙箱引爆未产生新进程、网络会话或持久化变化。代码与导出的脚本宿主接口属于 WPS 打印组件的设计功能，未发现恶意实现，因此判为合法签名组件而非恶意样本。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **WPS Office kvpvbsext64.dll (Kingsoft kvprinter component)** · 别名 kvpvbsext、kvprinter、Kingsoft WPS Office |
| 置信度 | **高** |
| 行为类 | benign |
| 难度 | easy |
| 首次出现 | 2026-12-04 23:33:51 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">验证金山数字签名</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">确认 WPS 打印组件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">导出脚本宿主接口</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">无网络通信导入</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">引爆未产生新进程</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">N/A</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa` |
| MD5 | _未记录_ |
| 大小 | 176,632 字节（172.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `3bcb24a52c7aee5df21c5aa013a893b2` |
| TLSH | `T169047B57B2A454BBE537C234C9935A06EB7674111B6097DF0364827E2F633E0AE3EB60` |
| 编译时间 | 2026-04-23 05:11:35 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.46（`.text`） |
| PDB 路径 | `H:\pub_18tol\master_kso_v12\Build\Release_x64\WPSOffice\office6\kvprinter\kvpvbsext64.pdb` |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **8** 条静态可得、**3** 条经动态分析取得。

### 1. 验证金山数字签名

`N/A` · 置信度 **高** · 静态

文件的 PE Authenticode 签名有效，签署主体为珠海金山办公软件有限公司（DigiCert 代码签名链，时间戳 2025-06-04）；证书覆盖全部映像内容，未发现签名后篡改。

> **证据**：签名验证 Status=Valid；Signer=CN=Zhuhai Kingsoft Office Software Co., Ltd.；Issuer=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1；时间戳 2025-06-04
> 
> **来源**：`ev-000021`

### 2. 确认 WPS 打印组件

`N/A` · 置信度 **高** · 静态

版本资源和调试符号路径一致指向 WPS Office 12.1.0.26375 的 kvprinter 模块；导出表包含 ScriptInterpreter::RunScript（0x2400、0x2480）、_X86ScriptHostEntry（0x46f0）与 RunDll32Entry（0x4950）。

> **证据**：PDB 字符串 off 130816；导出 RVA 0x2400/0x2480/0x46f0/0x4950；版本资源 ProductName=WPS Office、FileVersion=12,1,0,26375
> 
> **来源**：`ev-000015` · `ev-000016` · `ev-000021`

### 3. 导出脚本宿主接口

`T1218.011` · 置信度 **中** · 静态

导出接口可被外部宿主调用：_X86ScriptHostEntry 解析命令行参数后进入内部脚本执行函数，RunScript 包装 COM 初始化后进入同一执行路径；该能力需要外部宿主提供合法参数，未包含自启动调用。

> **证据**：0x46f0 _X86ScriptHostEntry -> CommandLineToArgvW/StrToIntExW -> FUN_0x180001900；0x2400 RunScript -> FUN_0x1800042f0；0x4950 RunDll32Entry 为空返回
> 
> **来源**：`ev-000014` · `ev-000015` · `ev-000016` · `ev-000017` · `ev-000019` · `ev-000020`

### 4. 无网络通信导入

`N/A` · 置信度 **高** · 静态

直接导入仅 KERNEL32.dll（83 个符号），延迟导入仅 USER32/SHELL32/ole32/OLEAUT32/SHLWAPI 五个用户态 DLL；不存在 WinINet、WinHTTP、WS2_32、URLMON 等网络 API，静态上无 C2、下载或外联通道。

> **证据**：导入表 dll_count=1（KERNEL32）；延迟导入解析得到 5 个用户态 DLL；无网络相关导入
> 
> **来源**：`ref:9bc311b081` · `ev-000022`

### 5. 无持久化写入导入

`N/A` · 置信度 **高** · 静态

未导入 RegCreateKey/RegSetValue/CreateService/StartService/Schtasks 等持久化 API，静态代码路径中未见开机自启、服务安装或计划任务创建实现。

> **证据**：导入表无 ADVAPI32 注册表/服务符号、无任务计划相关 API；导出代码仅围绕 COM 与脚本宿主初始化
> 
> **来源**：`ref:9bc311b081` · `ev-000022`

### 6. 未加壳且熵正常

`N/A` · 置信度 **高** · 静态

.text 熵 6.457、.rdata 5.001、.data 2.681，整体不存在高熵段；壳检测未命中，导入表完整，可直接进行静态分析。

> **证据**：packing.score=0；.text entropy 6.457；sections 无异常
> 
> **来源**：`ev-000004` · `ref:6c9c40004e`

### 7. 无密码学常量

`N/A` · 置信度 **高** · 静态

未识别 AES S-box、SHA/MD5 初始化常量、TEA/CRC 表或 base64 常量，静态上不支持加解密、哈希校验或配置解密。

> **证据**：密码学常量扫描 hit_count=0，algorithms=[]
> 
> **来源**：`ref:4cd55af4f8`

### 8. 运行库级调试探测

`T1497` · 置信度 **低** · 静态

静态存在 IsDebuggerPresent 导入、OutputDebugStringW、x64 gs:[0x60] PEB 访问与 cpuid 指令；这些与 MSVC 运行库初始化和 CPU 特性检测一致，未观测到主动反调试或环境规避行为。

> **证据**：IAT IsDebuggerPresent rva 98568；gs:[0x60] rva 48634；cpuid rva 24219
> 
> **来源**：`ref:fc77365f02`

### 9. 引爆未产生新进程

`N/A` · 置信度 **高** · 动态

动态沙箱自动引爆后 11 次轮询内未出现新进程或子进程（candidate_count=0、events=[]）；文件为 DLL（扩展名 .exe），自动引爆器未建立可执行的宿主调用链。

> **证据**：动态沙箱时间线：polls=11、candidate_count=0、events=[]；投放记录显示文件已进入自动引爆目录，但无进程创建事件
> 
> **来源**：`ref:fe270699ae`

### 10. 无样本相关外联

`N/A` · 置信度 **高** · 动态

网络监控记录到的会话均为系统更新或分析环境自身流量，未出现由样本进程发起的 DNS、TCP 或 HTTP 请求。

> **证据**：动态沙箱网络日志：仅系统/工具进程流量；样本进程未出现；时间线无候选进程
> 
> **来源**：`ref:fe270699ae`

### 11. 遥测无持久化变化

`N/A` · 置信度 **高** · 动态

比较引爆前后遥测：Run 键、安全软件排除、证书库与服务表无样本相关变化；新增服务与证书均来自分析环境自身组件。

> **证据**：遥测差分：run_keys 变更 0、defender 变更 0；services 仅新增分析环境组件；certificates 仅新增分析环境根证书
> 
> **来源**：`ref:fe270699ae`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

- **未恢复任何主机 IOC。**

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅因该文件出现在恶意样本隔离区就判定为恶意：其 Authenticode 签名有效，版本信息、调试符号路径与导出接口均指向 WPS Office 官方组件。
- 不能称其为窃密器、后门、下载器、注入器或勒索软件：导入面没有网络、注册表、服务、计划任务、进程注入或密码学相关能力。
- 不能声称样本自身执行了任意脚本或命令：RunScript/_X86ScriptHostEntry 是需外部宿主传入合法参数的导出接口，本次动态引爆未观测到任何执行链。
- 不能把 IsDebuggerPresent、OutputDebugStringW、CPUID 或 PEB 访问认定为恶意反分析：这些特征与 MSVC 运行库初始化和 CPU 特性检测一致，且无行为证据。
- 不能把该文件直接绑定到某一起具体 APT 或恶意家族：缺少母体加载器与外部情报，只能确认它是合法的 WPS Office 组件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 文件是 PE32+ DLL（扩展名 .exe），需要 rundll32 或 WPS 等外部宿主调用导出；自动引爆未建立宿主调用链，未取得运行时代码行为，动态结论仅基于未观察到异常。
2. 本次只分析了该文件本身，未获得投放它的母体或加载器，无法判断它是否被用于 DLL 侧加载或冒名投放；若与可疑宿主同目录出现，应按侧加载场景单独审查。
3. 隔离环境默认无真实外网，网络观测基于模拟网络；未观察到样本外联，但不能排除需要特定宿主参数才会触发的脚本或网络行为。
4. 恶意软件公开情报（首次出现时间、多引擎检测结果）在隔离环境不可达，家族判定仅基于文件自身签名、版本与代码证据。
5. 沙箱运行期间存在分析环境自身进程与网络噪音；已通过遥测差分剔除分析工具引入的服务、证书与流量，不将其归因于样本。

## 证据索引

<details>
<summary>展开 17 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=709fc7b4ba426bc3e05127a7c62759e6e813c7a2abf826daeb435dce007f8bfa，md5=78476064c5d9ac0145ebedbeb8628569，imphash=3bcb24a52c7aee5df21c5aa013a893b2 |
| `ev-000004` | scan.entropy | section .text 熵 6.457，.rdata 5.001，.data 2.681，无高熵段 |
| `ref:014137406e` | PE 结构解析 | PE32+ AMD64 DLL，7 个节区，入口 RVA 0x5e44，导出 4 项，SECURITY 目录 20984 字节，无结构异常 |
| `ref:9bc311b081` | 导入表解析 | 仅导入 KERNEL32.dll 的 83 个符号，imphash=3bcb24a52c7aee5df21c5aa013a893b2 |
| `ref:98d18ac58b` | pe.exports | DLL 名 kvpvbsext64.dll，导出 RunScript 两项、RunDll32Entry、_X86ScriptHostEntry |
| `ev-000015` | decompile.function | 反编译 _X86ScriptHostEntry @0x1800046f0：命令行解析、WOW64 检查、进入脚本执行函数 |
| `ev-000016` | decompile.function | 反编译 ScriptInterpreter::RunScript @0x180002400：COM 初始化后调用内部脚本执行函数 |
| `ev-000017` | decompile.function | 反编译 ScriptInterpreter::RunScript 的窄字符串重载 @0x180002480 |
| `ev-000019` | decompile.function | 反编译内部脚本执行函数 @0x1800042f0，包含 GUID 生成与脚本参数处理 |
| `ev-000020` | decompile.function | 反编译脚本加载/执行函数 @0x180001900 |
| `ref:4cd55af4f8` | 密码学常量识别 | 密码学常量扫描 hit_count=0 |
| `ref:6c9c40004e` | unpack.detect | 未检测到壳，packed=false，confidence=0 |
| `ref:fc77365f02` | unpack.antidebug | 静态识别 IsDebuggerPresent、OutputDebugStringW、gs:[0x60] PEB 访问、cpuid |
| `ev-000021` | evidence.record | 签名验证 Status=Valid；签署主体珠海金山办公；版本资源 WPS Office 12.1.0.26375 / kvpvbsext64.dll |
| `ev-000022` | evidence.record | 延迟导入仅 5 个用户态 DLL，无网络/注册表 API；SECURITY 目录覆盖文件尾，无 overlay |
| `ref:fe270699ae` | 动态分析平台 | 动态沙箱引爆 11 次轮询，candidate_count=0、events=[]、无 dump；网络与遥测无样本相关变化 |
| `telemetry:709fc7b4` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；已过滤工具/系统噪声 24 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
