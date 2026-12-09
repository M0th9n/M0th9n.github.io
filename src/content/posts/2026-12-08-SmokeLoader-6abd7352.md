---
title: "恶意样本分析：SmokeLoader（PE · exe · 6abd7352）"
listTitle: "SmokeLoader · 6abd7352"
published: 2026-12-08
draft: false
description: "恶意（置信度低）：SmokeLoader · loader/implant · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["SmokeLoader", "loader", "implant", "PE"]
family: "SmokeLoader"
behaviors: ["loader", "implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SmokeLoader**（存疑） · 置信度 **低**
> 
> 别名：Smoke Loader、Smoking Loader、Dofoil
> 
> 样本为 UPX 打包的 64 位 Windows GUI 程序，运行时在内存中自解压出约 930KB 的原始映像，并持续通过 HTTPS 向 telegram[.]me 与 steamcommunity[.]com 的 /gate 路径回连，POST 中携带 build_id、hwid 与 format=json 主机指纹。载荷具备 WinHTTP 通信、bcrypt(AES) 加解密、原生 API 动态解析、杀软进程探测及反调试特征，属于以合法 Web 服务为死投递通道的加载器/植入体。动态观测到实际回连与内存解包，故判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SmokeLoader** · 别名 Smoke Loader、Smoking Loader、Dofoil · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · implant |
| 难度 | hard |
| 首次出现 | 2026-12-08 15:28:19 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">UPX 解壳并内存执行</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解析死投递配置</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">上报主机指纹</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">轮询回连并重试</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">动态解析系统 API</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00` |
| MD5 | _未记录_ |
| 大小 | 323,109 字节（315.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | _未采集_ |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.95（`UPX1`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **4** 条静态可得、**5** 条经动态分析取得。

### 1. UPX 解壳并内存执行

`T1027` · 置信度 **高** · 动态

样本以 UPX 壳启动，运行时在内存中解压出约 930762 字节（0xE33CA）的原始映像，解包后代码段存在 1865 处补丁，随后跳入解包代码执行。

> **证据**：动态时间线 pid 1492；内存取证 code_scan unpacked_sections=1、patches=1865；静态解包得到 u_len=0xE33CA，解包映像起于 RVA 0x1000。
> 
> **来源**：`ev-000008` · `ev-000016` · `ev-000021`

### 2. 解析死投递配置

`T1102` · 置信度 **高** · 动态

向 Telegram/Steam 页面发起 HTTPS 请求读取死投递内容，并使用 “sepword” 分隔词从中解析 C2 配置，解析失败会落入重试分支。

> **证据**：内存字符串 0xbfb50/0xbfd90（两个 base URL）、0xd6608 “Dead drop: sepword '%s'”、0xd6698；网络监控记录 03:23:10 的 GET /mon0cot 与 GET /profiles/76561198602102832。
> 
> **来源**：`ev-000019` · `ev-000018`

### 3. 上报主机指纹

`T1082` · 置信度 **高** · 动态

以上线心跳形式向 /gate 发送 multipart/form-data，字段为 build_id、hwid、format=json，其中 hwid 由卷序列号、硬件配置等信息拼装。

> **证据**：网络监控记录 POST /mon0cot/gate 与 POST /profiles/76561198602102832/gate 的完整报文体（build_id=61480380…、hwid=EB58BBD0…、format=json）；内存字符串 0xd6ca8/0xd6cec/0xc0b50/0xc0f94。
> 
> **来源**：`ev-000018` · `ev-000019`

### 4. 轮询回连并重试

`T1071.001` · 置信度 **高** · 动态

以数秒至十余秒的间隔反复向两个 /gate 端点回连；失败分支打印 “C2 unavailable, attempt %lu/%lu” 并继续重试。

> **证据**：网络监控时间线 03:23:10–03:25:40 期间同一进程对 443 端口重复请求数十次；内存字符串 0xd67e0。
> 
> **来源**：`ev-000018` · `ev-000019`

### 5. 动态解析系统 API

`T1106` · 置信度 **高** · 动态

通过 LoadLibraryA/GetProcAddress 按名称解析 winhttp、bcrypt、advapi32 与 ntdll 的导出，内存重建的导入表包含 100 余个原生 API，用于文件、进程、内存与注册表操作。

> **证据**：内存重建导入表：winhttp.WinHttpOpen/Connect/SendRequest、bcrypt.BCryptDecrypt、ntdll.NtOpenProcess/NtReadVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx/NtOpenKey 等；内存字符串 0xd8b78–0xd8e58 列出 API 名。
> 
> **来源**：`ev-000017` · `ev-000012`

### 6. AES 解密通信数据

`T1140` · 置信度 **中** · 静态

使用 bcrypt 的对称算法完成报文加解密，并解析 JSON 响应；内存中存在 64 位十六进制常量，疑为 AES-256 密钥。

> **证据**：导入 bcrypt.BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptDecrypt/BCryptEncrypt；内存字符串 0xd5bd8 “parse_response: invalid JSON”、0xd5e00 “Protocol v3”、0xd6d20（64 位十六进制常量）。
> 
> **来源**：`ev-000017` · `ev-000019`

### 7. 探测杀软进程

`T1518.001` · 置信度 **中** · 静态

内置 MsMpEng.exe、MpCmdRun.exe 等安全软件进程名，并结合模块枚举结果判断是否存在防护，输出 “AV: none detected”。

> **证据**：内存字符串 0xd84c0/0xd84d0（进程名）、0xd8598（AV: none detected）、0xd84e0（dll: %s）；导入 Process32FirstW/Process32NextW/CreateToolhelp32Snapshot。
> 
> **来源**：`ev-000012` · `ev-000017`

### 8. 反调试与环境检测

`T1497.001` · 置信度 **中** · 静态

反汇编中可见 rdtsc 时间差检测、int 2Dh 与 cpuid 探测，用于识别调试器与虚拟化环境。

> **证据**：静态反调试识别：rdtsc 位于 RVA 0x971E6，int 2Dh 位于 RVA 0xBE6B6，cpuid 位于 RVA 0x978B1（均位于 UPX1 段）。
> 
> **来源**：`ev-000014`

### 9. 读取主机标识

`T1012` · 置信度 **中** · 静态

读取卷信息、硬件配置文件、屏幕参数以及 Explorer 注册表项，用于生成主机指纹。

> **证据**：导入 kernel32.GetVolumeInformationA、advapi32.GetCurrentHwProfileA、user32.GetSystemMetrics；内存字符串 0xd6ba0 “Software\Microsoft\Windows\CurrentVersion\Explorer”。
> 
> **来源**：`ev-000017` · `ev-000019`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::note
**已动态观测到连接**：样本实际向该目标发起 TCP 连接（短时间内多次重试）。
:::

:::caution
**真实服务器侧仍未验证**：上述连接/握手是与本地受控仿真服务完成的，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://telegram[.]me/mon0cot/gate` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://steamcommunity[.]com/profiles/76561198602102832/gate` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://telegram[.]me/mon0cot` | 443 | other | 动态 | 已观测 |
| http | `hxxps://steamcommunity[.]com/profiles/76561198602102832` | 443 | other | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `C:\ProgramData\700fd3590`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer（读取）`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `telegram[.]me/mon0cot; steamcommunity[.]com/profiles/76561198602102832` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/gate` | 是 | 动态 |
| `build_id` | `61480380ef58f120ef011d9e5105b2b1` | 是 | 动态 |
| `hwid` | `EB58BBD087C9E80BDA85-2946089e-c3c4-CACDB74` | 是 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | 是 | 动态 |
| `install_path` | `C:\ProgramData\700fd3590` | 否 | 静态 |
| `aes_key_candidate` | `4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a` | 否 | 静态 |
| `protocol_version` | `Protocol v3` | 否 | 静态 |
| `dead_drop_parser` | `sepword` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://telegram[.]me/mon0cot/gate`、`hxxps://steamcommunity[.]com/profiles/76561198602102832/gate`、`hxxps://telegram[.]me/mon0cot`、`hxxps://steamcommunity[.]com/profiles/76561198602102832`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\ProgramData\700fd3590` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer（读取）`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭导入表中出现 NtWriteVirtualMemory/NtCreateThreadEx 就断言样本执行了进程注入——观测窗口内未见注入行为。
- 不能将其归类为勒索软件或纯窃密木马——未见文件加密、凭据读取或数据外传内容。
- 不能断言样本已建立持久化——注册表 Run 键、服务与计划任务均无样本相关变更。
- 不能把 telegram[.]me / steamcommunity[.]com 直接认定为攻击者自有基础设施——其被用作借用合法服务的死投递/回连通道。
- 不能声称已获取完整 C2 列表——除两个 /gate 地址外，其他 C2 需服务端响应才能解析。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `60be186bb4b40a274fb26af836d79cd8730e88ca895bd27db4b53ed5d871ce93`） |

**局限与待验证**

1. 动态窗口内未取得真实 C2 响应，未观测到下载、注入、凭据收集等后续动作，相关能力无法确认。
2. 死投递页面在受控网络中被重定向，sepword 解析出真实 C2 的完整链路未能复现。
3. AES 密钥候选值与 bcrypt 用法来自静态与内存推断，未捕获实际加解密报文。
4. 路径 C:\ProgramData\700fd3590 仅来自内存字符串，未观测到创建或写入。
5. 家族归属仅基于行为与字符串特征，缺少家族专属标识或多引擎命名佐证。
6. 运行前防护基线已被调整（实时监控关闭等），不能据此判断样本是否主动篡改防护。

## 证据索引

<details>
<summary>展开 21 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 sha256=6abd7352…e0d00，md5=22ec3bd40409abe020b48752f41129c7，sha1=a879efdd2f16b81b0b06e10863b7adf4b78bbd3e，大小 323109 字节。 |
| `ev-000002` | scan.imphash | imphash=6ed4f5f04d62b18d96b26d6db7c18840，导入仅 KERNEL32 的 4 个符号。 |
| `ev-000003` | scan.entropy | UPX0 熵 0.0，UPX1 熵 7.946（高），UPX2 熵 1.372。 |
| `ev-000006` | PE 结构解析 | UPX0/UPX1 同时可写可执行（W^X），为壳的典型特征。 |
| `ev-000007` | PE 结构解析 | 入口点 RVA 0xE5660 位于 UPX1 段，映像基址 0x143BF0000。 |
| `ev-000008` | 样本分诊 | 加壳可能性 85%：导入符号极少、W^X 段、已知壳段名 UPX0。 |
| `ev-000010` | 字符串提取 | 原始文件字符串 712 条，均为压缩数据中的碎片，无可读配置。 |
| `ev-000011` | 字符串提取 | 静态解包重建映像的字符串扫描（899 条），用于确认解包有效性。 |
| `ev-000012` | 字符串提取 | 运行期内存镜像字符串：包含 C2 URL、User-Agent、build_id、hwid、AES 常量、杀软进程名与原生 API 名。 |
| `ev-000013` | unpack.detect | 壳检测：packer=upx，置信度 0.9，策略 upx_unpack。 |
| `ev-000014` | unpack.antidebug | 静态反调试：rdtsc 时间差（RVA 0x971E6）、int 2Dh（RVA 0xBE6B6）、cpuid（RVA 0x978B1）。 |
| `ev-000015` | dyn.run | 仿真执行仅观测到两次 VirtualProtect 调用（基址 0x143BF0000 附近），未越过壳完成解包，故动态结论以沙箱内存转储为准。 |
| `ev-000016` | 动态分析平台 | 隔离环境中样本以 pid 1492 运行并被内存转储：解包段 1 个、代码补丁 1865 处；观测窗口内无子进程；产物包内含网络日志、内存转储与遥测前后状态。 |
| `ev-000017` | 内存导入表重建 | 从运行进程内存重建的导入：winhttp 全套、bcrypt 7 项、ntdll 40 余项（进程/线程/内存/令牌/注册表/文件），以及 advapi32 事件写入与 user32 系统参数。 |
| `ev-000018` | 网络监控日志 | pid 1492 于 03:23:10–03:25:40 反复向 443 发起请求：GET/POST hxxps://telegram[.]me/mon0cot/gate 与 hxxps://steamcommunity[.]com/profiles/76561198602102832/gate，报文体含 build_id、hwid、format=json。 |
| `ev-000019` | 内存镜像字符串 | RVA 0xBFB50 起为 hxxps://telegram[.]me/mon0cot；0xBFD90 为 Steam 资料页；0xC0BD0 为 Steam /gate；0xD6CA8/D6CEC/D6CF4 为 build_id/format//gate；0xD6D20 为 64 位十六进制常量；0xD6608 为 Dead drop 解析串。 |
| `ev-000020` | 遥测前后状态比对 | 注册表 Run 键与防护配置前后一致；新增服务/证书均属于分析环境自身组件，无样本相关持久化变更。 |
| `ev-000021` | 自写解包脚本 | 按 UPX 入口 stub 的 RIP 相对偏移定位压缩流（RVA 0x97025）、目的地址 RVA 0x1000，仿真 8489383 条指令完成解压，输出长度 0xE33CA，与壳头记录的 u_len 一致；重建映像 sha256=686d92b9046f358c4de7beaeddd1a6ff819881eff4b1622272e823ca2a7e7da0。 |
| `c2_evidence:6abd7352` | 连接证据提取 | 动态网络监控记录到 228 次到 steamcommunity[.]com:443, telegram[.]me:443 的连接尝试；未捕获完整会话 |
| `telemetry:6abd7352` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 131 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 23 条 |
| `etw:6abd7352:1492` | 进程事件监控 | 短命进程事件：6abd73522864d85de3570e5fb98b4d19db737a5bf6b36703cea831c4036e0d00.exe（pid 1492；MD5=22EC3BD40409ABE020B48752F41129C7,SHA256=6ABD73522864D85DE3570E5FB98B4D19DB737A5BF6B36703CEA831C4036E0D00,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
