---
title: "恶意样本分析：Unattributed — Inno Setup-based loader（PE · exe · 8a7e85ac）"
published: 2026-11-27
draft: false
description: "恶意（置信度低）：Unknown (Inno Setup-based loader) · dropper/loader · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["dropper","loader","PE"]
behaviors: ["dropper","loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unknown (Inno Setup-based loader)**（存疑） · 置信度 **低**
> 
> 别名：InnoSetup dropper、SetupLdr packer
> 
> 文件是以 Inno Setup 6.1.0 构建的 28.5 MB 安装器，携带约 27.7 MB 附加安装数据；其 Authenticode 签名主体为已过期且与产品无关的 Unity Technologies ApS 证书，版本资源使用随机产品名 3PXj.exe。隔离动态分析中，样本启动后约 60 秒开始持续解析 DGA 风格域名并周期性地向 8080 端口发送加密二进制数据，符合加载器/投放器的外联特征，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unknown (Inno Setup-based loader)** · 别名 InnoSetup dropper、SetupLdr packer · _存疑_ |
| 置信度 | **低** |
| 行为类 | dropper · loader |
| 难度 | hard |
| 首次出现 | 2026-11-26 20:24:15 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">以 Inno Setup 打包</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">使用盗用签名证书</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪造产品元数据</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">运行后约 60 秒发起域名解析</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1568.002</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">向 8080 端口发送加密心跳</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6` |
| MD5 | _未记录_ |
| 大小 | 28,580,893 字节（27.3 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **4** 条静态可得、**3** 条经动态分析取得。

### 1. 以 Inno Setup 打包

`T1027.002` · 置信度 **高** · 静态

可执行文件是 Inno Setup 6.1.0 生成的安装器：导出表 dll_name 为 SetupLdr.exe，.data 段内保存 Inno Setup Setup Data (6.1.0) (u) 标记，文件末尾附加约 27.7 MB 安装数据。

> **证据**：pe_exports dll_name=SetupLdr.exe；0x0B79xx 处 'Inno Setup Setup Data (6.1.0) (u)'；附加数据起点 off=0x0C0200
> 
> **来源**：`ref:c994992a44` · `ref:e127d454ab`

### 2. 使用盗用签名证书

`T1553.002` · 置信度 **高** · 静态

Authenticode 签名链主体为 Unity Technologies ApS（Thawte 代码签名证书，2011-06-15 至 2013-08-06 有效，时间戳 2012 年），与安装器产品身份无关，属已过期/被滥用的证书。

> **证据**：WIN_CERTIFICATE @0x1B41F0D，证书 CN=Unity Technologies ApS，serial 0x1d23ac21eedcc535c67e84a4ec835ce7
> 
> **来源**：`ref:ceee9885cb`

### 3. 伪造产品元数据

`T1036.005` · 置信度 **高** · 静态

版本资源使用随机产品名 3PXj.exe 与 ProductVersion 14.76.370[.]810，Comments 为 'This installation was built with Inno Setup.'，用于降低静态识别度并伪装为普通软件。

> **证据**：VS_VERSIONINFO：ProductName=3PXj.exe，ProductVersion=14.76.370[.]810，Comments='This installation was built with Inno Setup.'
> 
> **来源**：`ref:00f33fcc35` · `ref:4a6c175fea`

### 4. 运行后约 60 秒发起域名解析

`T1568.002` · 置信度 **中** · 动态

样本启动约 60 秒后开始反复解析 www.rbsg9jsad[.]com，此后约每 10 秒重复一次，持续到观测结束，共记录 23 次 A 查询。

> **证据**：动态监控 02:00:02 起持续 A 查询 www.rbsg9jsad[.]com；进程时间线中样本于 01:59:02 启动
> 
> **来源**：`ref:e325d7ec1c` · `ref:c759e53136`

### 5. 向 8080 端口发送加密心跳

`T1095` · 置信度 **中** · 动态

域名解析后立即向 192[.]229[.]81[.]203:8080 建立 TCP 连接，发送以 4 字节长度开头的加密二进制数据块（438-472 字节，块内为固定头部加高熵数据），约每 10 秒一次，未收到服务端响应。

> **证据**：网络监控捕获 13 个 RawTCP 数据块，首块 D8 01 00 00 48 8D 64 24 D8 01 00 00 08 05 00 00 后接随机字节
> 
> **来源**：`ref:dcb21c83c7` · `ref:fdb007d3b3`

### 6. 进程常驻且无落地子进程

`T1055` · 置信度 **低** · 动态

整个观测窗口内样本进程保持存活，未观察到新子进程或明显落地文件；8080 外联由系统外壳进程发起，符合内存加载或注入后由宿主进程外联的特征。

> **证据**：进程时间线仅 1 个候选进程（pid 5556），无新进程事件；8080 连接归属进程为 sihost.exe
> 
> **来源**：`ref:c759e53136`

### 7. 安装数据不可静态解析

`T1027` · 置信度 **中** · 静态

附加安装数据头部标记之后紧跟高熵/加密内容，未出现明文文件名字符串，说明制作者对安装载荷做了压缩或加密处理以增加分析成本。

> **证据**：off=0x1A74820 处 'Inno Setup Setup Data (6.1.0) (u)' 之后为随机字节，834 KB 区域内无文件名字符串
> 
> **来源**：`ref:e127d454ab`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| dns | `www.rbsg9jsad[.]com` | 8080 | c2 | 静态 | ⏳ 未观测 |

### 主机

**服务**

- `_CgvlSUDwIZv_`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `installer_framework` | `Inno Setup 6.1.0` | 是 | 静态 |
| `product_name` | `3PXj.exe` | 否 | 静态 |
| `product_version` | `14.76.370[.]810` | 否 | 静态 |
| `code_signing_subject` | `CN=Unity Technologies ApS, OU=SECURE APPLICATION DEVELOPMENT, O=Unity Technologies ApS, C=DK` | 否 | 静态 |
| `c2_hosts` | `www.rbsg9jsad[.]com` | 是 | 静态 |
| `c2_port` | `8080` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 Inno Setup 安装器外观与随机产品名将其当作普通装机包或纯 PUA；签名证书异常与运行时外联均指向恶意用途。
- 本次只捕获到出站请求，没有服务端响应，不能声称 C2 会话已建立、指令已下发或已下载后续载荷。
- 未观察到文件加密、凭据读取等行为，不能将其判定为勒索软件或窃密木马。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 附加安装数据头部无法直接解析（内容经压缩/加密），未能提取内嵌 stage2，家族名暂无法确定。
2. 动态观测仅捕获出站 DNS 查询与 TCP 8080 二进制数据，无服务端响应，C2 是否可用未能确认。
3. 8080 外联由系统外壳进程发起，未能直接归因到样本进程（可能为注入或宿主代理）。
4. 分析后段动态通道不可用，未能补取进程内存转储以还原配置。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 |
| `ev-000026` | 字符串提取 | 字符串抽取：ASCII 54690 条 / UTF16 308 条 |
| `ev-000027` | 密码学常量识别 | 仅命中 CRC32 常量（常见编译器运行时） |
| `ref:a8212e8f8e` | PE 结构解析 | PE 结构：10 个节、附加数据 27.7MB、SECURITY 目录 5264 字节 |
| `ref:c994992a44` | pe.exports | 导出 SetupLdr.exe / TMethodImplementationIntercept |
| `ref:ceee9885cb` | manual | 签名证书链解析：Unity Technologies ApS 代码签名证书 |
| `ref:c759e53136` | manual | 动态进程时间线：样本 pid 5556，无新进程 |
| `ref:dcb21c83c7` | manual | 8080 端口 13 个加密数据块的结构统计 |
| `ref:e325d7ec1c` | manual | www.rbsg9jsad[.]com 的 23 次 DNS 查询时间分布 |
| `telemetry:8a7e85ac` | 动态遥测 | 动态遥测记录到：新增服务 1 个（_CgvlSUDwIZv_）；修改服务 1 个（MicrosoftEdgeElevationService）；监控组件 注册表事件 11 条；监控组件 进程/文件事件 164 条；ETW 短命进程事件 2 条；系统服务事件 2 条；已过滤工具/系统噪声 26 条 |
| `etw:8a7e85ac:5556` | 进程事件监控 | 短命进程事件：8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6.exe（pid 5556；MD5=E5255B956FB1BFF0C4A6841531FBB5B9,SHA256=8A7E85AC6F02A2D3CF8A4A0BA83A905C2CEC0D2B23C8B4122183FC9B9398C6F6,IMPHASH=E569E6F445D32BA23766AD67D1E3787F） |
| `etw:8a7e85ac:1964` | 进程事件监控 | 短命进程事件：8a7e85ac6f02a2d3cf8a4a0ba83a905c2cec0d2b23c8b4122183fc9b9398c6f6.tmp（pid 1964；MD5=87101AF364EB5FC5FABCABD5B122C6A1,SHA256=1D0E961E7196021CE297032AE59BD7466ED83A4E19353888545FE6D73FE041A2,IMPHASH=8507116E3D0E7E02E36E7DC5B8AA1AF8） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
