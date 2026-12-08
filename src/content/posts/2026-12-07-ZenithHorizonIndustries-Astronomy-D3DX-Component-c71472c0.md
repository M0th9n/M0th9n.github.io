---
title: "恶意样本分析：ZenithHorizonIndustries Astronomy/D3DX Component（PE · exe · c71472c0）"
listTitle: "ZenithHorizonIndustries Astronomy/D3DX Component · c71472c0"
published: 2026-12-07
draft: false
description: "良性（置信度中）：ZenithHorizonIndustries Astronomy/D3DX Component · benign · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["ZenithHorizonIndustries Astronomy/D3DX Component", "PE"]
family: "ZenithHorizonIndustries Astronomy/D3DX Component"
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!NOTE]
> **判定：良性** · 家族 **ZenithHorizonIndustries Astronomy/D3DX Component**（存疑） · 置信度 **中**
> 
> 样本是 Go 1.21.9 以 c-shared 方式构建的 DLL，导出 D3DX9 兼容函数，并在 main 包内实现恒星目录（GAIA DR3/HIPPARCOS/TYCHO2）解析、视差/自行/星等筛选、JSON 报告、PEM 快照与 HMAC-SHA256 完整性校验。静态、仿真与沙箱观测均未发现网络通信、进程创建、代码注入、持久化、凭据/键盘/剪贴板采集等恶意能力；独立投放因 DLL 形态未能建立进程。综合判定为良性软件组件（疑为星空/游戏引擎的 D3DX 兼容层），代码混淆与自签名证书属于发布保护手段，而非恶意证据。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ZenithHorizonIndustries Astronomy/D3DX Component** · _存疑_ |
| 置信度 | **中** |
| 行为类 | benign |
| 难度 | medium |
| 首次出现 | 2026-12-06 01:55:09 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">导出D3DX9兼容接口</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">启动阶段解析系统API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">DLL形态未派生进程</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">解析内置恒星目录</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">校验签名快照归档</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a` |
| MD5 | _未记录_ |
| 大小 | 5,717,816 字节（5.5 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `1c1ad2adeb06878a984583db245d2aa2` |
| TLSH | `T1824639037B8181A8E5D6EA39C9AB6669BB717C4C473233D35EA1B9344D323D17AB4F10` |
| 编译时间 | 无效（0） |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.17（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **6** 条行为，每条都挂了证据；其中 **4** 条静态可得、**2** 条经动态分析取得。

### 1. 导出D3DX9兼容接口

`T1574.002` · 置信度 **高** · 静态

PE 导出目录的 DLL 名为 File.dll，导出 13 个符号：12 个 D3DX9 数学/网格/纹理函数（D3DXCreateBox、D3DXCreateMeshFVF、D3DXMatrixMultiply、D3DXSaveSurfaceToFileW 等）与 _cgo_dummy_export；反编译显示这些函数包含实际的矩阵、包围盒与网格计算实现，而非转发桩。

> **证据**：导出表 dll_name=File.dll，D3DXCreateBox rva=0x31FD80 等；main.D3DXCreateBox 伪代码实现网格/矩阵运算，源码路径 ZenithHorizonIndustries/main.go:145535
> 
> **来源**：`ref:bcc95362d7` · `ref:bd3da323e1` · `ref:0d1cf6a161`

### 2. 启动阶段解析系统API

`T1106` · 置信度 **高** · 动态

DLL 初始化阶段由 Go 运行时按需加载 kernel32.dll 并解析 AddVectoredContinueHandler，同时尝试加载 bcryptprimitives.dll；导入表本身仅保留 kernel32/msvcrt 的少量 CRT/运行时函数，其余系统调用依赖运行时动态解析。

> **证据**：动态观测：560 次轮询未见样本新进程/网络；仿真初始化记录 LoadLibraryExW('kernel32.dll')、GetProcAddress('AddVectoredContinueHandler')、LoadLibraryExW('bcryptprimitives.dll')
> 
> **来源**：`ref:9806cfb094` · `ref:66473374fc` · `ref:411ec449f3`

### 3. DLL形态未派生进程

`T1129` · 置信度 **高** · 动态

作为共享库独立投放时，宿主环境中未出现由样本创建的新进程：560 次时间线轮询的候选进程数为 0，内存扫描/全量扫描均为 0 个命中，遥测中的 95 条进程事件没有样本路径或哈希；网络监控亦未见样本连接。

> **证据**：watch_timeline: polls=560, candidate_count=0, dumped_pids=[], hollows count=0；telemetry 监控组件 进程事件样本相关=0；网络监控 样本连接=0
> 
> **来源**：`ref:66473374fc` · `ref:d3f17655fd`

### 4. 解析内置恒星目录

`T1005` · 置信度 **高** · 静态

内置 ADD|<星名>|<星表>|<光谱型>|... 形式的恒星条目（QUASAR-3C273-REF、GJ-65A-LUYTEN、GJ-820A-61CYGNI-A/B、GJ-699-BARNARD、WD-0046+051-VANMAANEN 等），并以 JSON 字段（survey、parallax_mas、v_mag、pm_ra_mas_yr、pm_dec_mas_yr、epoch_year、star_count）组织查询、筛选与统计结果。

> **证据**：rodata 0x36c17a 起连续星表条目；json tag 位于 0x3430a1/0x3433f9 附近；0x36c17a 的格式串 survey=%-10s count=%02d sum_pm=%8.1fmas/yr mean_vmag=%5.2f high_vel=%d
> 
> **来源**：`ref:fd51b1d9ea` · `ref:9b8a7d5fca`

### 5. 校验签名快照归档

`T1027` · 置信度 **中** · 静态

使用 PEM（base64）封装快照归档，并以 HMAC-SHA256 校验归档完整性；校验失败路径输出 snapshot archive verification failed，成功路径记录 pem_bytes 与 hmac_prefix 且 verified=true。该机制属于数据完整性/防篡改，不是网络协议或加密外联。

> **证据**：rodata 0x36bf62: 'tick=%02d pem_bytes=%d hmac_prefix=%02x%02x%02x%02x verified=true'；0x36a1xx: 'snapshot archive verification failed: %v'；crypto 常量命中 SHA-256 K 表与标准/URL-safe base64 字母表
> 
> **来源**：`ref:fd51b1d9ea` · `ref:9ca2cfd21e`

### 6. 携带自签名代码证书

`T1553.002` · 置信度 **高** · 静态

PE 安全目录内嵌签名者证书 subject 与 issuer 均为 C=US, O=Zenith Horizon Industries, CN=Zenith Horizon Industries，属于自签名证书；同时带有 DigiCert RFC3161 时间戳链，证书有效期 2026-11-21 至 2027-11-28。自签名意味着发布者身份不由公共 CA 背书。

> **证据**：WIN_CERTIFICATE 文件偏移 0x571f70，长度 8136，类型 2；证书 subject=issuer=Zenith Horizon Industries；时间戳链含 DigiCert Trusted Root G4
> 
> **来源**：`ref:9a94430131` · `ref:0d1cf6a161`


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
| `embedded_catalog_format` | `ADD\|<designation>\|<survey>\|<spectral_class>\|<ra_deg>\|<dec_deg>\|<pm_ra_mas_yr>\|<pm_dec_mas_yr>\|<parallax_mas>\|<v_mag>` | 否 | 静态 |
| `catalog_json_schema` | `survey/parallax_mas/v_mag/pm_ra_mas_yr/pm_dec_mas_yr/epoch_year/star_count/scenario/search_radius_arcsec` | 否 | 静态 |
| `snapshot_integrity` | `PEM(base64) + HMAC-SHA256 snapshot archive verification` | 否 | 静态 |
| `code_signing_subject` | `C=US, O=Zenith Horizon Industries, CN=Zenith Horizon Industries (self-signed signer certificate)` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为导出 D3DX9 函数就判定为 DLL 侧加载/劫持木马：导出函数包含实际的矩阵与网格实现，未观察到被恶意宿主加载或替换系统 d3dx9 的行为。
- 不要因为 Go 符号随机化（main.KL8ZR 等）和自签名证书就判定为恶意：两者同样常见于独立/商业软件的知识产权保护与自签名分发。
- 不要把星表 DSL、JSON 字段、PEM/HMAC 文本误报为 C2 配置或窃密模块：这些字段是天文测量数据与归档完整性校验。
- 不要声称样本执行过网络通信、持久化或子进程创建：独立投放未产生进程，网络监控与遥测中没有样本相关事件。
- 不要把静态反调试信号（rdtsc、int 2Dh、cpuid）直接当作恶意反分析：它们与 Go 运行时/CPU 特性探测高度重合，本次未观测到调试器检测行为。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本是 DLL，直接按可执行文件投放无法启动；560 次轮询未产生新进程，因此没有取得真实运行时的文件、注册表或网络行为。
2. 动态观测仅覆盖 DLL 初始化阶段（动态解析 kernel32/bcryptprimitives 并写标准输出），未覆盖 D3DX 导出函数或天文目录处理路径。
3. Go 符号被随机化，部分函数反编译为空或输出被截断；D3DX 实现与天文仿真的结论主要来自导出表、字符串/JSON 字段与局部反编译的结构级确认。
4. 签名者证书为自签名，未链接到公共 CA；只能确认签名数据存在，不能据此确认发布者真实身份。
5. 未发现 URL、IP、域名或 C2 字符串；若程序在运行时构造远端地址，静态分析与有限的仿真均未触发。
6. 反调试静态信号（rdtsc、int 2Dh、cpuid）与 Go 运行时/CPU 探测重合，未观测到实际调试器检测或反虚拟机行为。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 静态哈希 | sha256=c71472c037403e0a332d8d926ec125935a5675f83be6e1fec487c9b1c5880e7a，md5=759ecbca301fcca3b395ea9899a478c8，大小 5717816 |
| `ev-000002` | 导入表哈希 | imphash=1c1ad2adeb06878a984583db245d2aa2；仅 kernel32.dll/msvcrt.dll 共 80 个符号 |
| `ev-000027` | 反编译 | main.init 初始化 Go 运行时/任务指针，未见网络或进程操作 |
| `ev-000028` | 反编译 | main.D3DXCreateBox 实现 D3DX9 网格/矩阵运算，源码路径 ZenithHorizonIndustries/main.go:145535 |
| `ev-000029` | 脚本推导 | Go buildinfo（module ZenithHorizonIndustries、go1.21.9、c-shared）与自签名证书/时间戳链 |
| `ev-000030` | 脚本推导 | 星表 DSL、JSON 字段、PEM/HMAC 完整性校验；未发现 C2、注入、WinHTTP、os/exec、服务/计划任务 |
| `ev-000031` | 脚本推导 | 沙箱遥测：样本相关进程 0、网络连接 0、注册表事件 0；watch 轮询 560 次候选 0 |
| `ref:bcc95362d7` | 导出表 | File.dll 导出 12 个 D3DX9 函数与 _cgo_dummy_export |
| `ref:9806cfb094` | 仿真观测 | 初始化阶段 LoadLibraryExW/GetProcAddress/WriteFile，无文件、网络、注册表事件 |
| `ref:66473374fc` | 动态沙箱观测 | watch 时间线 560 次轮询，候选进程 0、内存扫描 0、已回滚 |
| `telemetry:c71472c0` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 95 条；已过滤工具/系统噪声 23 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
