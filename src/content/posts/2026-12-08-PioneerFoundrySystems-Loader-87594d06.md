---
title: "恶意样本分析：PioneerFoundrySystems Loader（PE · exe · 87594d06）"
listTitle: "PioneerFoundrySystems Loader · 87594d06"
published: 2026-12-08
draft: false
description: "恶意（置信度低）：PioneerFoundrySystems Loader · loader/implant/spyware · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["PioneerFoundrySystems Loader", "loader", "implant", "spyware", "PE"]
family: "PioneerFoundrySystems Loader"
behaviors: ["loader", "implant", "spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PioneerFoundrySystems Loader**（存疑） · 置信度 **低**
> 
> 别名：PioneerFoundrySystems
> 
> 样本为 Go 1.21.9 构建的加载器；运行时将内嵌的原生 PE 映射到 0x140000000 的私有可执行内存（内存扫描判定为植入 PE），该模块具备 GDI 截屏、桌面/窗口枚举与 WMI/COM 能力；真实动态环境中样本解析 blue07[.]tattoo 并经 443 端口多次 POST 回传带有 hwid/tag 标识及加密数据的表单。上述行为均由动态观测直接证实，因此判定为恶意加载器/间谍模块。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PioneerFoundrySystems Loader** · 别名 PioneerFoundrySystems · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · implant · spyware |
| 难度 | hard |
| 首次出现 | 2026-12-06 11:58:41 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内存映射原生载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">截屏与窗口枚举</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">回连C2并上报指纹</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">ChaCha20加密回传</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1041</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">经WMI收集系统信息</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd` |
| MD5 | _未记录_ |
| 大小 | 12,061,632 字节（11.5 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T156C62A27BBD501F8D496DA34C1B99327A620BD8D973037936E11EEB42E317C4A729F48` |
| 编译时间 | 无效（0） |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.01（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **4** 条静态可得、**4** 条经动态分析取得。

### 1. 内存映射原生载荷

`T1620` · 置信度 **高** · 动态

Go 加载器在自身进程内将内嵌的原生 PE 以 MEM_PRIVATE/PAGE_EXECUTE_READWRITE 方式映射到 0x140000000，未登记为已加载模块；内存扫描将其判定为植入 PE 并成功转储出 264769 字节的可执行模块。

> **证据**：内存扫描: module=140000000, size=40000, MEM_PRIVATE, protection=0x40, implanted_pe=1; dump sha256=12863d342906ebf94a9f6d7ff8cb5e31a95ddd77fff79479e7bbedfd8d28c4d8
> 
> **来源**：`ref:4c98a0e8a0` · `ref:40e11db720` · `ref:6898f09837`

### 2. 截屏与窗口枚举

`T1113` · 置信度 **高** · 静态

被映射的原生模块导入 GDI32 的 BitBlt/GetDIBits/CreateCompatibleBitmap/CreateCompatibleDC 与 USER32 的 GetForegroundWindow/GetWindowRect/OpenDesktopW/EnumDisplaySettingsW，具备抓取屏幕与枚举桌面/前台窗口的能力；进程运行期间确实加载了 user32/gdi32。

> **证据**：dump 导入表: gdi32.BitBlt/GetDIBits, user32.GetForegroundWindow/GetWindowRect/OpenDesktopW; 进程模块列表含 user32.dll/gdi32.dll
> 
> **来源**：`ref:6898f09837` · `ref:7529e89572` · `ref:1c0b2473fe`

### 3. 回连C2并上报指纹

`T1071.001` · 置信度 **高** · 动态

样本进程解析 blue07[.]tattoo 后建立到 192.0.2[.]123:443 的 TCP 连接，并以 Chrome 浏览器 User-Agent 发送 POST 表单：tag=f26332d3a0491d80f0849eb8805eb1a7&exp=1796267644&hwid=0137dfff850f0689d389fd2b7a15aa35；三次请求均来自同一进程。

> **证据**：网络监控: DNS A blue07[.]tattoo; TCP 443; Host: blue07[.]tattoo; POST 表单含 tag/exp/hwid
> 
> **来源**：`ref:147b33285c` · `ref:e82f3005d4` · `ref:4c98a0e8a0`

### 4. ChaCha20加密回传

`T1041` · 置信度 **高** · 动态

随后两次 POST 使用 multipart/form-data（access_token、type=0、file=data，约 1252 字节）与 application/octet-stream 上传加密数据；转储模块中含 ChaCha20 常量 "expand 32-byte k"，表明回传内容使用 ChaCha20 加密。

> **证据**：网络监控: multipart POST file=data 1252 字节; 内存转储字符串 0x3d060 "expand 32-byte k"
> 
> **来源**：`ref:e82f3005d4` · `ref:1c0b2473fe`

### 5. 经WMI收集系统信息

`T1082` · 置信度 **中** · 动态

进程在运行期间加载 wbemprox.dll、wbemcomn.dll、wbemsvc.dll、fastprox.dll，原生模块导入 CoCreateInstance/CoInitializeSecurity/CoSetProxyBlanket，显示其通过 COM 调用 WMI 查询主机信息。

> **证据**：进程模块列表: wbemprox/wbemcomn/wbemsvc/fastprox; dump 导入: combase.CoCreateInstance, CoInitializeSecurity, CoSetProxyBlanket
> 
> **来源**：`ref:7529e89572` · `ref:6898f09837`

### 6. 伪装铁路仿真程序

`T1036` · 置信度 **高** · 静态

载荷以 WINDOWS_GUI 子系统发布，内含大量铁路调度主题字符串（SCEN_%d、railway: telegraph、SIGNALLING/LOCOMOTIVE 等）与 CSV/base32/DOT 输出逻辑，main 包符号经混淆，构建模块名为 PioneerFoundrySystems，用于掩饰真实功能。

> **证据**：Go 构建信息 path=PioneerFoundrySystems; .rdata 铁路主题字符串; 符号 main.LDGieP0rLBR8k 等随机名
> 
> **来源**：`ref:938d9ae98e` · `ref:db012c6a92`

### 7. Base32/CSV编解码载荷

`T1140` · 置信度 **中** · 静态

main.150720 组合调用 encoding/csv、encoding/base32、crypto/md5 与 encoding/binary 读取并校验分块数据，main.13fb00 以同样的编码写出 CSV，错误串为 "stage3 rope extraction failed"，显示内置载荷/配置采用 base32+CSV+MD5 的分块封装。

> **证据**：符号: main.150720 -> csv.NewReader/base32.DecodeString/md5.Sum; main.13fb00 -> base32.EncodeToString/csv.NewWriter; 字符串 stage3 rope extraction failed
> 
> **来源**：`ref:938d9ae98e` · `ref:ad36e58503`

### 8. 动态解析Win32接口

`T1129` · 置信度 **高** · 静态

除 Go 运行时外仅静态导入 kernel32；main 包中多个函数在运行时通过 syscall.LoadLibrary/GetProcAddress 解析接口，main.main 直接调用 LazyProc.Call 与 SyscallN，降低导入表可读性。

> **证据**：导入表仅 kernel32.dll 45 项; main.fK8vp4HYUw/eUAYRa7LsGW/n6h1P 调用 LoadLibrary+GetProcAddress; main.main 调用 LazyProc.Call/SyscallN
> 
> **来源**：`ref:dcb737b329` · `ref:ad36e58503`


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
| http | `hxxps://blue07[.]tattoo/` | 443 | c2 | 动态 | 已观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `blue07[.]tattoo` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/` | 是 | 动态 |
| `http_method` | `POST` | 是 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0[.]0 Safari/537.36` | 否 | 动态 |
| `encryption_algo` | `ChaCha20 (expand 32-byte k)` | 是 | 静态 |
| `hwid` | `0137dfff850f0689d389fd2b7a15aa35` | 是 | 静态 |
| `campaign_tag` | `f26332d3a0491d80f0849eb8805eb1a7` | 是 | 静态 |
| `upload_format` | `multipart/form-data (access_token,type,file)` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://blue07[.]tattoo/`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其判定为勒索软件或文件加密器：ChaCha20 仅用于 C2 回传数据加密，动态窗口内未观察到文件加密或勒索信。
- 不要断言存在磁盘持久化：本次观测未发现落地文件、服务、计划任务或注册表写入，持久化能力未被证实。
- 不要把它当作纯铁路仿真/计算工具：铁路主题字符串只是伪装层，样本已在内存中展开原生 PE 并外联 C2。
- 不要声称具备完整的交互式远程控制能力：仅观测到上行回传与系统信息收集，未取得下发指令执行或远程桌面控制的证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `12863d342906ebf94a9f6d7ff8cb5e31a95ddd77fff79479e7bbedfd8d28c4d8`） |

**局限与待验证**

1. 动态窗口内未观察到文件落地、服务/计划任务/注册表持久化，不能排除更长延迟或重启后的行为。
2. 回传体为 ChaCha20 加密，网络监控返回的是默认响应，未取得真实服务端指令，C2 协议细节（任务下发、下载）未能确认。
3. 家族命名缺少厂商/YARA/多引擎佐证，仅依据样本自身 Go 模块路径与行为特征，属候选命名。
4. Go 二进制约 12MB 且 main 包符号被混淆，静态反编译未完整还原全部函数；部分功能判定依赖导入表、符号表与动态行为。
5. 仿真通道因缺少 bcryptprimitives.dll 初始化失败，只作为辅助，相关结论以真实动态与内存取证为准。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:d16e9c7ffe` | 样本分诊 | 哈希/sha256=87594d06…、8 个节、熵与加壳评分 0 |
| `ref:db012c6a92` | PE 结构解析 | AMD64 GUI PE，入口 RVA 0x5f3a0，仅导入 1 个 DLL |
| `ref:dcb737b329` | 导入表解析 | 仅 kernel32.dll 45 个符号，imphash 4f2f006e… |
| `ref:938d9ae98e` | 字符串提取 | ASCII 7258 条，含 Go build ID 与铁路主题字符串 |
| `ref:c37c5bc60a` | dyn.run | 仿真因 bcryptprimitives.dll 缺失在堆初始化前失败 |
| `ref:4c98a0e8a0` | 动态分析平台 | 真实引爆 pid 4728，时间线/转储/回滚完成 |
| `ref:40e11db720` | dynamic-artifact | 内存扫描判定 implanted_pe=1（0x140000000, MEM_PRIVATE, RWX） |
| `ref:7529e89572` | dynamic-artifact | 进程模块列表含 ws2_32/winhttp/wbemprox/gdi32/user32 等 |
| `ref:147b33285c` | dynamic-artifact | 网络监控: DNS blue07[.]tattoo 与样本身份的 TCP 443 连接 |
| `ref:e82f3005d4` | dynamic-artifact | POST 表单 tag/exp/hwid 及 multipart 加密文件上传 |
| `ref:1c0b2473fe` | dynamic-artifact | 转储模块含 hxxps://blue07[.]tattoo、tag、hwid 与 ChaCha20 常量 |
| `ref:ad36e58503` | script | COFF 符号表解析: 79 个 main.* 函数与 stdlib 调用关系 |
| `c2_evidence:87594d06` | 连接证据提取 | 动态网络监控记录到 2 次到 blue07[.]tattoo:443 的连接尝试；未捕获完整会话 |
| `telemetry:87594d06` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 121 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:87594d06:4728` | 进程事件监控 | 短命进程事件：87594d06cd82e30362186e0c3bf46327151e6a174930aa50acf7d980d8b1fbfd.exe（pid 4728；MD5=8F9D74578972EECD620BD20F1C0F1C0A,SHA256=87594D06CD82E30362186E0C3BF46327151E6A174930AA50ACF7D980D8B1FBFD,IMPHASH=4F2F006E2ECF7172AD368F8289DC96C1） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
