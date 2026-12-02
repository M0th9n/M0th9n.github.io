---
title: "恶意样本分析：VenetianMirror Stego Loader（PE · exe · e8cce583）"
published: 2026-11-27
draft: false
description: "恶意（置信度中）：VenetianMirror Stego Loader · loader/dropper · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["VenetianMirror Stego","loader","dropper","PE"]
family: "VenetianMirror Stego"
behaviors: ["loader","dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **VenetianMirror Stego Loader**（存疑） · 置信度 **中**
> 
> 别名：ISLC Edited Loader、SokobanLoader、Murano Mirror Dropper
> 
> 该文件表面是 .NET WinForms 的『Venetian Mirror Foundry』镜面工艺模拟器（塔加洛语界面、可导出 XML 报告），但启动流程被劫持：重写的 SuspendLayout 在窗体初始化阶段调用 Kv3Runner.Run(Resources.Grok, 71680)，按列读取 155x155 32bpp BMP 的 R/G/B 通道重建 71,680 字节 PE，随后经 Enumerable.ToArray<byte> 转成字节数组，用 Assembly.InvokeMember("Load", ...) 反射加载，再实例化隐藏程序集中的类型。重建出的阶段2为合法 32 位 .NET DLL（模块名 ISLC Edited.dll），元数据伪装成 Wagnardsoft 的 ISLC 工具，实际内容包含 Sokoban 游戏窗体、字符串加密、反调试（Debugger.IsAttached 时抛 "Debugger Detected"）以及一套未被调用的原生 API 解析/内存写入封装。该样本具备隐蔽投递与内存加载能力，属于加载器/投放器类恶意软件；动态窗口内未观测到网络、子进程或持久化。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **VenetianMirror Stego Loader** · 别名 ISLC Edited Loader、SokobanLoader、Murano Mirror Dropper · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · dropper |
| 难度 | hard |
| 首次出现 | 2026-11-26 14:08:21 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装镜面模拟器</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">位图藏匿载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">启动解码像素载荷</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">反射加载阶段2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">沙箱单进程常驻</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd` |
| MD5 | _未记录_ |
| 大小 | 2,565,120 字节（2.4 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 伪装镜面模拟器

`T1036` · 置信度 **高** · 静态

外层为 .NET WinForms『Venetian Mirror Foundry』模拟器（塔加洛语界面、XML/XSD 报告导出），正常业务逻辑完整；恶意加载逻辑藏在窗体初始化链的 SuspendLayout 重写中，使应用启动即触发。

> **证据**：版本信息 FileDescription='Venetian Mirror Foundry'; FoundryForm.InitializeComponent @RVA 0x5ba0, FoundryForm.SuspendLayout @RVA 0x7884
> 
> **来源**：`ref:c78e69f4df` · `ref:dd8ac1f094`

### 2. 位图藏匿载荷

`T1027.003` · 置信度 **高** · 静态

.rsrc 的 .resources 中『Grok』为 155x155 32bpp BMP（96,154 字节），其像素通道承载 71,680 字节的可执行数据；.text 的高熵（7.952）主要来自该大尺寸、不可压缩的位图资源。

> **证据**：Grok BMP @ file off 0x14fd8, 96154 bytes, 155x155x32bpp; .text entropy 7.952
> 
> **来源**：`ref:d48c61b95d` · `ref:ab7558e1c1`

### 3. 启动解码像素载荷

`T1140` · 置信度 **高** · 静态

FoundryForm.SuspendLayout 调用 Kv3Runner.Run(Resources.Grok, 71680)，以列优先顺序遍历位图像素，按 slot%3 取 R/G/B 组成 List<byte>，得到 71,680 字节数据（开头为 MZ/PE，e_lfanew=0x80）。

> **证据**：RVA 0x7884: call Kv3Runner.Run(Resources.Grok,71680) -> stfld jqjq; Kv3Runner.Resolve/Pick @RVA 0xcf28/0xcf4c
> 
> **来源**：`ref:ab7558e1c1` · `ref:c86d30285b`

### 4. 反射加载阶段2

`T1620` · 置信度 **高** · 静态

InitializeComponent 中把 jqjq 经 Enumerable.ToArray<byte> 转为 byte[]，用 Type.InvokeMember("Load", BindingFlags.InvokeMethod, ...) 调用 Assembly.Load，再取 GetExportedTypes[1] 并以参数『4F6F595A』『64786B』『VenetianMirror』调用 Activator.CreateInstance，实例化隐藏程序集中的窗体类型。

> **证据**：RVA 0x5ba0 IL_0ce7: ldtoken Assembly / ldstr "Load" / call Type.InvokeMember; IL_0d1d GetExportedTypes; IL_0d56 Activator.CreateInstance
> 
> **来源**：`ref:ab7558e1c1` · `ref:c86d30285b`

### 5. 载荷伪装为ISLC

`T1036` · 置信度 **高** · 静态

阶段2程序集元数据自称『Intelligent Standby List Cleaner (ISLC) Edited』、公司 Wagnardsoft、版本 1.0.3[.]8，但模块实际包含 Sokoban 游戏窗体（默认类型 mx.g0 的 3 字符串构造器、关卡字符串、『Advanced Sokoban』提示）以及保护器/反调试运行时代码。

> **证据**：stage2 assembly attrs 'ISLC Edited'/'Wagnardsoft'/1.0.3[.]8; user strings 'Advanced Sokoban','Level Complete','Debugger Detected'
> 
> **来源**：`ref:e2d21f8f9a` · `ref:8367f0ff0e`

### 6. 反调试自保护

`T1622` · 置信度 **高** · 静态

阶段2的 mx.g0 构造器调用 jTg.ET2.ln5；该方法检查 Debugger.IsAttached，为真时抛出『Debugger Detected』异常终止运行。同时存在字符串加密、DynamicMethod/ILGenerator、资源异或/重排等保护器代码。

> **证据**：stage2 RVA 0x82b4 ln5: call Debugger.get_IsAttached / newobj Exception("Debugger Detected") / throw; mx.g0..ctor @0x2128 call ln5
> 
> **来源**：`ref:e2d21f8f9a` · `ref:c86d30285b`

### 7. 内置注入原语未触发

`T1106` · 置信度 **中** · 静态

阶段2包含通过 kernel32!LoadLibrary/GetProcAddress 动态解析 VirtualAlloc、VirtualProtect、WriteProcessMemory、OpenProcess、CloseHandle 的委托封装，以及 AES-256-CBC 硬编码密钥/IV 的资源解密函数；但静态调用图显示这些封装在样本执行路径上没有任何调用点，属于休眠/保护器残留能力。

> **证据**：jTg.ET2.Cne/mnE/Bnh/WnO/Qnc @0x866c/0x86c8/0x8730/0x878c/0x87e8; onH @0x8904 AES key/IV; 各方法在 IL 中无调用者
> 
> **来源**：`ref:c86d30285b` · `ref:e2d21f8f9a`

### 8. 沙箱单进程常驻

`T1204.002` · 置信度 **高** · 动态

样本在隔离 Windows 动态沙箱中真实执行，进程 pid 1080 建立后常驻；观测窗口内共 2 次定点内存转储（t0/t3，18 个文件，含进程 dmp 与 clr.dll 模块），全盘 监控组件 扫描 0 命中，时间线仅该一个进程事件、无子进程。

> **证据**：watch 时间线: candidate_count=1, pid=1080, det_dump_files=18, events=1; 无子进程
> 
> **来源**：`ref:dfc249262a`

### 9. 同进程CLR加载驻留

`T1620` · 置信度 **中** · 动态

两次进程内存转储包含 process_1080 的样本 dump 及 clr.dll 与其导入表，表明 .NET 运行时在样本进程内被加载并常驻，与『反射加载阶段2后在同一进程内实例化隐藏类型』一致；期间没有产生新的宿主进程。

> **证据**：watch 时间线 detonator_dumps: 1080/t0 与 1080/t3 的 sample.*.dmp + process_1080/7ffe763f0000.clr.dll(.imports.txt)
> 
> **来源**：`ref:dfc249262a` · `ref:e57cb5d02b`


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
| `stage2_carrier` | `Resources.Grok: 155x155 32bpp BMP, 96154 bytes, embedded in .rsrc .resources at file offset 0x14fd8` | 是 | 静态 |
| `stage2_decode` | `Kv3Runner.Run(bmp, 71680): slot=0..71679, pixelIndex=slot/3, channel=slot%3, GetPixel(pixelIndex/height, pixelIndex%height), R/G/B selected by channel` | 是 | 静态 |
| `stage2_sha256` | `ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e` | 是 | 静态 |
| `stage2_module` | `ISLC Edited.dll (PE32 .NET DLL, 71680 bytes, 3 sections)` | 是 | 静态 |
| `loader_ctor_args` | `4F6F595A / 64786B / VenetianMirror (passed to stage2 mx.g0(string,string,string))` | 否 | 静态 |
| `encryption_algo` | `AES-256-CBC with embedded key/IV (stage2 jTg.ET2.onH, present but not invoked on observed path)` | 否 | 静态 |
| `c2_hosts` | `none observed (no network APIs in either stage; no sample-originated traffic in dynamic window)` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不可仅凭阶段2含 AES/Rijndael 以及 VirtualAlloc/WriteProcessMemory 等 API 名称就判定其已实施进程注入、窃密或勒索——这些封装在静态调用图中没有调用点，动态窗口也未观察到注入或内存写入行为。
- 不可声称存在 C2 或数据外传：两阶段均无 System.Net/套接字依赖，动态 网络监控 日志中没有任何样本进程发起的域名解析或连接。
- 不可断言已持久化：未观测到注册表、服务、计划任务或启动项写入；本次动态采集未取得遥测差分，无法证明持久化。
- 不可把『ISLC Edited / Wagnardsoft』当作真实厂商程序或据此归因到某个已知家族——该元数据是伪装，阶段2实际是 Sokoban 游戏与保护器代码。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e`） |

**局限与待验证**

1. 动态沙箱采集阶段 zip 未取回（collect 失败），仅拿到宿主侧 live 时间线与 网络监控 日志；prep_baseline/collect_state 遥测不可用，无法确认注册表/文件/服务层面是否有写入。
2. 内存转储文件位于客体 C:\dyn\out 下，采集失败且实例已回滚，未能在宿主复核 dump 内容；仅能引用时间线中的路径、大小与哈希。
3. 阶段2存在 AES 解密、kernel32 API 解析与进程内存写入封装，但静态调用图中无调用点，动态也未观测到，故不能断言其已执行注入/加密外传。
4. 未获取多引擎/公开沙箱情报，家族名为基于自有证据的候选命名，且存在『模拟器—ISLC—Sokoban』三重命名冲突。
5. 两阶段静态导入与动态窗口均无网络行为，因此无法给出 C2；若存在未触发的深层载荷，本报告未覆盖。

## 证据索引

<details>
<summary>展开 6 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 外层 sha256=e8cce5831e00bccce296c119876bf9688c543981f97473b53d21ac1956f3ecdd, size=2565120 |
| `ev-000004` | 样本分诊 | 两个 section；.text 熵 7.952、导入 0，加壳可能性 0.6 |
| `ev-000005` | 字符串提取 | 外层字符串：VenetianMirror.Forms.*、Kv3Runner、XML/XSD、塔加洛语界面；无外部 URL/网络串 |
| `ev-000006` | 字符串提取 | 阶段2字符串：ISLC Edited.dll、AES/Rijndael、Debugger Detected、Sokoban、Read/Write Memory 等 |
| `ev-000007` | evidence.record | 用脚本复现像素解码：Grok BMP -> 71680 字节 PE (.NET DLL)，sha256=ee6d24c9487c4dcf70b00ec0d72e5896ee97ab22d67224f0e883b48f662b812e |
| `ev-000008` | evidence.record | 动态沙箱：pid 1080 真实执行并常驻，t0/t3 两次转储 18 个文件，无子进程，网络监控 无样本外联 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
