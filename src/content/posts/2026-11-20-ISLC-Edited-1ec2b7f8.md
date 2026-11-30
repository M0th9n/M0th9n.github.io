---
title: "恶意样本分析：ISLC Edited（PE · exe · 1ec2b7f8）"
published: 2026-11-20
draft: true
description: "恶意（置信度中）：ISLC Edited · loader/dropper · 难度 hard · 静态反编译（动态执行未取得运行时行为）"
tags: ["ISLC", "loader", "dropper", "PE"]
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ISLC Edited**（存疑） · 置信度 **中**
> 
> 别名：FenlandPumping loader、Wagnardsoft.GamePanel、Wagnardsoft.Form1
> 
> 这是一个被改造的 .NET WinForms 程序：原始的“Fenland Pumping”模拟界面代码仍在，但设计器方法 SuspendLayout、InitializeComponent 与 .cctor 中被插入了隐藏加载器。加载器从内嵌的 Credit 位图按 RGB 通道顺序取出 69632 字节，得到起始为 MZ 的第二阶段 .NET DLL（程序集名 ISLC Edited.dll），再以 AppDomain.Load 方式在内存中加载，并用拆分的字符串还原“Load”与分隔符，最后通过 Activator.CreateInstance 实例化载荷入口类型。第二阶段继续从宿主程序集资源 XveW 取图并反射调用后续入口（GetTypes[7].GetMethods[17].Invoke），属于典型的多级内存加载链。上述逻辑均由本地反编译 IL 直接核实。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ISLC Edited** · 别名 FenlandPumping loader、Wagnardsoft.GamePanel、Wagnardsoft.Form1 · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · dropper |
| 难度 | hard |
| 首次出现 | 2026-11-18 10:00:10 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/1ec2b7f895523883339da07104dab84ba8b912399496a0b2f3b20ec1884ad8a7/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">位图藏匿第二阶段</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">载荷伪装为图像数据</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">拆分字符串还原Load</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">反射加载内存程序集</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">实例化载荷入口</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `1ec2b7f895523883339da07104dab84ba8b912399496a0b2f3b20ec1884ad8a7` |
| MD5 | _未记录_ |
| 大小 | 2,561,024 字节（2.4 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 位图藏匿第二阶段

`T1027.003` · 置信度 **高** · 静态

在 MillForm.SuspendLayout 中读取内嵌的 Credit 位图资源，调用 Run(Bitmap, 0x11000) 提取隐藏字节，并保存到实例字段 das。

> **证据**：SuspendLayout rva 0x4101: call get_Credit / call Run / stfld das；Run rva 0x25c0 使用 GetPixel(x=pi/Height, y=pi%Height) 与 R/G/B 三通道拼接
> 
> **来源**：`ev-000002` · `ev-000006`

### 2. 载荷伪装为图像数据

`T1027.003` · 置信度 **高** · 静态

第二阶段 PE 完全存放在位图像素通道中，从磁盘看只是一个 93KB 的 Bitmap 资源，静态扫描不会直接命中 MZ/PE；提取后前 4 字节为 MZ，文件头为 32 位 DLL。

> **证据**：提取结果 stage_payload.bin 起始 4d5a9000；PE machine=I386、Characteristics=DLL、COM_DESCRIPTOR rva=0x2008
> 
> **来源**：`ev-000002` · `ev-000004`

### 3. 拆分字符串还原Load

`T1027` · 置信度 **高** · 静态

静态构造函数把连接串“5876655772D71DAD971627372D71DAD972D71DAD9”写入字段 intConn；随后用“72D71DAD9”切分，并以“L”+“oad”拼接得到“Load”，规避明文 API 名称。

> **证据**：.cctor rva 0x4119 ldstr 5876655772D71DAD971627372D71DAD972D71DAD9 / stsfld intConn；InitializeComponent 偏移 2605 起 ldstr 'L'、'oad'、String.Concat、Regex.Split
> 
> **来源**：`ev-000006`

### 4. 反射加载内存程序集

`T1620` · 置信度 **高** · 静态

通过 Thread.GetDomain 取得当前 AppDomain，利用 Microsoft.VisualBasic.CompilerServices.LateBinding.LateGet 以“Load”成员名调用，把 das（第二阶段字节数组）直接加载进当前进程，不落盘。

> **证据**：InitializeComponent 偏移 2599-2647: call Thread::GetDomain / LateBinding::LateGet / castclass System.Reflection.Assembly；das 由 SuspendLayout 写入
> 
> **来源**：`ev-000006`

### 5. 实例化载荷入口

`T1620` · 置信度 **高** · 静态

取加载程序集的第二个导出类型，用 Regex.Split 得到的参数与“FenlandPumping”构造三参数实例（Activator.CreateInstance），触发第二阶段初始化逻辑。

> **证据**：InitializeComponent 偏移 2653-2716: Assembly::GetExportedTypes → ldelem.ref 1 → Activator::CreateInstance，参数为 parts[0]、parts[1]、'FenlandPumping'
> 
> **来源**：`ev-000006`

### 6. 载荷读取宿主资源

`T1005` · 置信度 **高** · 静态

第二阶段通过 Assembly.GetEntryAssembly 取得外壳程序集，构造 ResourceManager 并按参数名读取宿主资源 XveW 位图，说明后续载荷仍由外壳资源承载。

> **证据**：stage2 方法 122 rva 0xd6c0 call Assembly::GetEntryAssembly；方法 17 rva 0x2c5c newobj ResourceManager / GetObject / castclass Bitmap
> 
> **来源**：`ev-000006` · `ev-000007`

### 7. 反射调用后续入口

`T1620` · 置信度 **高** · 静态

第二阶段取后续程序集的第 7 个类型、第 17 个方法，以 MethodBase.Invoke(null,null) 无参反射执行，形成第三级加载/执行链。

> **证据**：stage2 方法 13 rva 0x28c8: Assembly::GetTypes → ldelem.ref 7 → Type::GetMethods → ldelem.ref 17 → MethodBase::Invoke
> 
> **来源**：`ev-000006` · `ev-000007`

### 8. 伪装游戏面板组件

`T1036` · 置信度 **高** · 静态

第二阶段程序集自报名称“ISLC Edited.dll”，命名空间 Wagnardsoft，公开类型为 GamePanel/Form1，并带 SuppressIldasmAttribute 与 Georgian 字符标识符，表现出明显的规避分析特征。

> **证据**：stage2 #Strings: 'ISLC Edited.dll'、'ISLC Edited'、'Wagnardsoft'、'GamePanel'、'Form1'；TypeDef 2/3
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
| `stage2_resource` | `Properties.Resources.Credit（153x152、32bpp BMP，序列化于 .text 偏移 0x145f4）` | 是 | 静态 |
| `stage2_extract_size` | `0x11000 (69632) 字节，按像素 x=pi/Height、y=pi%Height 的 R/G/B 通道顺序` | 是 | 静态 |
| `stage2_sha256` | `073eaa28846bed6b2702b3cc9ce3d4c63669293d16714b8e07f5da0a59aa31dd` | 否 | 静态 |
| `delimiter` | `72D71DAD9` | 是 | 静态 |
| `loader_args` | `58766557,716273,FenlandPumping（前两项为十六进制，解码为 XveW 与 qbs）` | 是 | 静态 |
| `stage3_resource` | `Properties.Resources.XveW（929x977 RGBA PNG，序列化于 .text 偏移 0x145f4 之后的 0x25c377 字节块内）` | 是 | 静态 |
| `stage3_key` | `qbs` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得断言存在远程 C2、下载器或数据外传：两级载荷的元数据与 IL 中均未出现 System.Net/HTTP/Socket/DNS 等网络 API，也没有可解出的明文 URL。
- 不得断言第三阶段已被提取或执行成功：XveW 的取图与解密逻辑位于高度混淆的第二阶段中，尚未静态还原，也没有动态观测。
- 不得仅凭大体积位图资源就判定为勒索软件或窃密程序：位图是载荷容器，当前未观察到文件加密、凭据收集或浏览器数据访问行为。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱客户机代理在本次分析窗口内无响应（多次启动均返回工具忙/未就绪），因此没有取得真实运行时的进程、网络或内存观测；reproduced 记为 false。
2. 第二阶段为控制流平坦化 + 字符串加密的混淆 .NET 程序集，其内部取图/解密算法尚未完全还原，第三阶段载荷未提取。
3. XveW 位图按普通 RGB 顺序直接提取未得到 PE，说明第三阶段使用了按键（qbs）的变换逻辑；该逻辑需动态或进一步去混淆确认。
4. 样本 PE 的 AddressOfEntryPoint 为 0 且无原生导入表，属于新版 .NET 程序集的常见形态，但不能据此判定为损坏文件。

## 证据索引

<details>
<summary>展开 6 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=1ec2b7f8…ad8a7，md5=5c312e912449213d20c696057c18ef56 |
| `ev-000002` | scan.entropy | .text 熵 7.95（大小为 2.56MB，包含 2.47MB 的 .NET 资源与位图数据） |
| `ev-000004` | 样本分诊 | 加壳可能性 60%：可执行段高熵、导入符号为 0；无异常节表 |
| `ev-000005` | 字符串提取 | 字符串命中 DT{u$}（位于位图数据内，属偶然字节序列，非 flag） |
| `ev-000006` | 字符串提取 | ASCII 4986 条/UTF-16 296 条：FenlandPumping 业务字符串与 WinForms 元数据 |
| `ev-000007` | 字符串提取 | 第二阶段字符串：ISLC Edited.dll、Wagnardsoft、GamePanel、Form1、Georgian 类型名 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
