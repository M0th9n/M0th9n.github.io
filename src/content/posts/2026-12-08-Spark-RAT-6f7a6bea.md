---
title: "恶意样本分析：Spark RAT（PE · exe · 6f7a6bea）"
listTitle: "Spark RAT · 6f7a6bea"
published: 2026-12-08
draft: false
description: "恶意（置信度中）：Spark RAT · loader/rat · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Spark RAT", "loader", "rat", "PE"]
family: "Spark RAT"
behaviors: ["loader", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Spark RAT**（存疑） · 置信度 **中**
> 
> 别名：Spark、SparkRAT、XZB-1248/Spark、GolangRAT
> 
> 样本在隔离沙箱中真实运行后，在自身进程内反射映射了一个约 7.9MB 的植入 PE（导出名 tcp_windows_amd64.dll，配置结构与 Spark RAT 客户端一致），运行期间反复连接 134.175.194[.]17:5432，内存中可提取到明文 C2 配置。静态侧同时存在文件尾的反射式 PE 加载器、被混淆的 Go 符号与 3.3MB 高熵嵌入数据，属于以 Go 为宿主、加载内置 RAT 的加载器。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Spark RAT** · 别名 Spark、SparkRAT、XZB-1248/Spark、GolangRAT · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · rat |
| 难度 | medium |
| 首次出现 | 2026-12-06 12:01:04 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">反射加载内置RAT</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">连接C2的5432端口</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">内存明文C2配置</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">文件尾反射加载器</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">屏幕截取能力</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597` |
| MD5 | _未记录_ |
| 大小 | 5,105,152 字节（4.9 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `29c78be06b08f1034fb52a93199307ff` |
| TLSH | `T15036F047B89000FAD1AAD2348A665662BB717CA50F2157D33B10B7F82F73BE85E39354` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.97（`.data`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **2** 条静态可得、**9** 条经动态分析取得。

### 1. 反射加载内置RAT

`T1620` · 置信度 **高** · 动态

进程启动后数秒内，在自身进程内出现基址 0x67700000、大小 0x7c5000 的 MEM_PRIVATE 植入 PE（不在已加载模块列表中，PE 头完整、11 个节），即内置 RAT 客户端被内存映射执行。

> **证据**：内存扫描：module=67700000, module_size=0x7c5000, has_pe=1, is_listed_module=0, mapping_type=MEM_PRIVATE；植入模块转储 sha256=1102bee14e205d86f9828a4286813fd53b8936082025c480c9a2ca942371aff9
> 
> **来源**：`ref:6ec5b8e60d` · `ref:0918360c9a` · `ref:ca08f83b29` · `ref:01aa8a3ca6`

### 2. 连接C2的5432端口

`T1095` · 置信度 **高** · 动态

运行期间进程 7 次向 134.175.194[.]17:5432 发起 TCP 连接（首次在启动后约 3 秒，间隔 6 至 36 秒重试）；5432 为 PostgreSQL 默认端口，被用于伪装 C2 通道。

> **证据**：网络监控日志（pid 4668）：requested TCP 134.175.194[.]17:5432，时间 23:46:02 / 23:46:08 / 23:46:28 / 23:46:38 / 23:47:14 / 23:47:19 / 23:48:25
> 
> **来源**：`ref:6ec5b8e60d` · `ref:ad25e7b42c`

### 3. 内存明文C2配置

`T1027` · 置信度 **高** · 动态

运行期内存中存在明文客户端配置 JSON：server=134.175.194[.]17:5432、type=tcp、vkey=qwe123qwe、salt=qwe123qwe、d=30、h=10，说明内置数据在启动后被解密为明文配置。

> **证据**：进程内存转储偏移 40945216：{"server":"134.175.194[.]17:5432","type":"tcp","vkey":"qwe123qwe","proxy":"","salt":"qwe123qwe","l":false,"e":false,"d":30,"h":10}
> 
> **来源**：`ref:ad25e7b42c` · `ref:6ec5b8e60d`

### 4. 文件尾反射加载器

`T1620` · 置信度 **高** · 静态

文件偏移 0x4DE000 起 1536 字节（位于最后一个节之后、不属于任何节）为 x64 位置无关的反射式 PE 加载器：校验 MZ/PE、复制节与重定位、遍历 PEB 模块链表，并按大写名称的 CRC32 解析 LoadLibraryA/GetProcAddress。

> **证据**：0x4DE039: mov eax,0x5A4D / cmp word [rbx],ax；0x4DE094: cmp dword [rdi],0x4550；CRC32 常量 0x6ae69f02=CRC32("KERNEL32.DLL")、0x3fc1bd8d=CRC32("LOADLIBRARYA")、0xc97c1fff=CRC32("GETPROCADDRESS")
> 
> **来源**：`ref:6e4f736889` · `ref:92a376ebdb`

### 5. 屏幕截取能力

`T1113` · 置信度 **中** · 动态

植入模块导入表含 gdi32.BitBlt/CreateDIBSection/CreateCompatibleDC 与 user32.GetDC/GetMonitorInfoW/EnumDisplayMonitors，具备截取桌面画面用于远程桌面的能力。

> **证据**：植入模块 IAT：gdi32.BitBlt @0x7C1454、CreateDIBSection @0x7C1464；user32.EnumDisplayMonitors/GetDC @0x7B80C8 区域
> 
> **来源**：`ref:01aa8a3ca6` · `ref:175dc8e434`

### 6. 注入键鼠操作

`T1219` · 置信度 **中** · 动态

植入模块导入表含 user32.SendInput/MapVirtualKeyA/VkKeyScanA/GetCursorPos/SetForegroundWindow/PostMessageA，可向桌面注入键盘鼠标事件，实现远程控制。

> **证据**：user32.SendInput @IAT 0x7C1814、MapVirtualKeyA @0x7C17E4、GetCursorPos @0x7C1794、SetForegroundWindow @0x7C181C
> 
> **来源**：`ref:01aa8a3ca6`

### 7. 读写剪贴板

`T1115` · 置信度 **中** · 动态

内存中出现 GetClipboardData、SetClipboardData 等剪贴板 API 名称，与配置串位于同一区域，具备读取与写入剪贴板内容的能力。

> **证据**：内存转储偏移 40205300 附近：GetClipboardData / SetClipboardData / GetFileAttributesExW 与 134.175.194[.]17:5432 相邻
> 
> **来源**：`ref:ad25e7b42c`

### 8. 执行系统命令

`T1059.001` · 置信度 **中** · 动态

植入模块字符串含 C:\Windows\System32\cmd.exe、powershell 与 os/exec 包路径，具备以系统 shell 执行操作员命令的能力。

> **证据**：植入模块字符串：C:\Windows\System32\cmd.exe（偏移 4222752）、powershell（偏移 4175719）、os/exec（偏移 4168183）
> 
> **来源**：`ref:175dc8e434` · `ref:d1a140050b`

### 9. 枚举进程窗口

`T1057` · 置信度 **中** · 动态

植入模块导入表与字符串含 EnumWindows/GetWindowTextA/GetWindowThreadProcessId 及 EnumProcesses/Process32FirstW，可枚举窗口与进程并获取前台窗口标题。

> **证据**：user32.EnumWindows @0x7C1784、GetWindowTextA @0x7C17CC；内存字符串 EnumProcesses / Process32FirstW
> 
> **来源**：`ref:01aa8a3ca6`

### 10. 收集主机账号信息

`T1033` · 置信度 **中** · 动态

内存中出现 GetComputerNameExW、GetTokenInformation、ConvertSidToStringSidW，并可见实际主机名，说明客户端会收集主机名、令牌与用户 SID 等主机信息。

> **证据**：内存转储偏移 40205389 附近：GetComputerNameExW / DESKTOP-7QK4M2P / GetTokenInformation / ConvertSidToStringSidW
> 
> **来源**：`ref:ad25e7b42c`

### 11. 符号与字符串混淆

`T1027` · 置信度 **高** · 静态

Go 符号与字符串被混淆：buildinfo 版本串为 unknown，函数/包名被替换为随机标识符，.data 段 3.3MB 高熵数据（熵 7.97）承载加密字面量与嵌入数据。

> **证据**：.data 熵 7.97；.rdata 名称表出现 TuKWTbxFG/WpKps2juo 等随机标识符；Go buildinf 版本为 unknown
> 
> **来源**：`ref:c0b72a8802` · `ref:d6e97f0f03` · `ref:d30b255e41`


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
| tcp | `134.175.194[.]17:5432` | 5432 | c2 | 动态 | 已观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `134.175.194[.]17` | 是 | 静态 |
| `c2_port` | `5432` | 是 | 静态 |
| `transport` | `tcp` | 是 | 动态 |
| `vkey` | `qwe123qwe` | 是 | 动态 |
| `salt` | `qwe123qwe` | 是 | 动态 |
| `heartbeat` | `h=10` | 否 | 动态 |
| `disconnect_time` | `d=30` | 否 | 动态 |
| `encrypt_flag` | `e=false` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `134.175.194[.]17:5432`（端口 5432）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为样本含 rdtsc、cpuid、GetThreadContext 就判定其具备反调试/反虚拟机能力：这些是 Go 运行时的例行指令与线程上下文接口。
- 不要声称已建立持久化：动态窗口内未观察到 HKCU/HKLM Run 键、服务或计划任务的变更。
- 不要将其归类为下载器或勒索软件：植入模块由内置数据在内存中直接映射，未观察到落地文件或文件加密行为。
- 不要断言已窃取凭据或键盘记录内容：仅从导入表与字符串确认具备剪贴板、屏幕与输入控制能力，未捕获实际操作员会话。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `1102bee14e205d86f9828a4286813fd53b8936082025c480c9a2ca942371aff9`） |

**局限与待验证**

1. C2 仅有连接尝试：网络监控记录到多次 TCP 握手式外联，但未取得完整请求/响应或回连会话，因此 C2 条目标记为静态恢复并保留待动态复核。
2. 家族判定基于植入模块的导出名（tcp_windows_amd64.dll）、Go 配置结构与 robotgo 依赖，样本符号被混淆且无显式家族字符串，属于中等置信度结论。
3. 植入模块为内存重建版本，非原始文件字节；两次时间点转储的哈希略有差异（运行时内存被修改），所报哈希对应主转储。
4. 屏幕截取、键鼠注入、剪贴板与命令执行能力由植入模块的导入表和字符串确认，未捕获操作员实际下发指令的会话。
5. 未对嵌入 .data 的高熵数据做静态解密；内置载荷与植入模块的对应关系由时间顺序与内存映射行为推断。
6. 沙箱内观察到的主机名等信息属于测试环境，不作为受害主机 IOC。

## 证据索引

<details>
<summary>展开 21 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c0b72a8802` | 样本分诊 | 哈希/分段熵/结构异常分诊：.data 熵 7.97，导入仅 2 个 DLL |
| `ref:d6e97f0f03` | PE 结构解析 | PE64 GUI，11 个节，入口 RVA 0x14B0，无资源/调试目录 |
| `ref:7c1528a78b` | 导入表解析 | KERNEL32+msvcrt 共 101 个导入，Go/MinGW 运行时特征 |
| `ref:b061d9ef9e` | pe.exports | 唯一导出 _cgo_dummy_export，属 Go cgo 链接产物 |
| `ref:d30b255e41` | 字符串提取 | 7603 条 ASCII 字符串；Go 运行时错误串与随机化标识符 |
| `ref:c64ba5e47f` | 密码学常量识别 | 仅 CRC32 与 base64 常量，无 AES/SHA 算法常量命中 |
| `ref:555407a976` | unpack.detect | 未命中常见壳特征，非 UPX/常见 packer |
| `ref:9d8a505a0c` | unpack.antidebug | GetThreadContext/rdtsc/cpuid 命中，属 Go 运行时例行实现 |
| `ref:6e4f736889` | disasm.bytes | 覆盖层反汇编：MZ/PE 校验与间接调用入口 |
| `ref:92a376ebdb` | evidence.record | 脚本确认覆盖层为 CRC32 哈希解析导出的反射式 PE 加载器 |
| `ref:7ec48f650f` | dyn.run | 仿真仅到达 Go 运行时初始化，未产生恶意 API 行为 |
| `ref:6ec5b8e60d` | 动态分析平台 | 真实动态：进程 4668，内存植入 PE 转储，7 次 TCP 134.175.194[.]17:5432 |
| `ref:0918360c9a` | PE 结构解析 | 植入模块为 PE64 DLL，11 节，导入 126 项，入口 RVA 0x1330 |
| `ref:ca08f83b29` | pe.exports | 植入模块导出 DLL 名 tcp_windows_amd64.dll |
| `ref:01aa8a3ca6` | 导入表解析 | 植入模块 IAT：user32/gdi32 屏幕、输入、窗口与剪贴板相关 API |
| `ref:d1a140050b` | 字符串提取 | 植入模块字符串 12409 条，含 Go 运行时与网络/命令相关串 |
| `ref:ad25e7b42c` | evidence.record | 从内存转储提取明文 C2 配置与主机信息字符串 |
| `ref:175dc8e434` | evidence.record | 植入模块配置结构、robotgo 依赖与 cmd.exe/powershell 字符串 |
| `c2_evidence:6f7a6bea` | 连接证据提取 | 动态网络监控记录到 7 次到 134.175.194[.]17:5432 的连接尝试；未捕获完整会话 |
| `telemetry:6f7a6bea` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 126 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:6f7a6bea:4668` | 进程事件监控 | 短命进程事件：6f7a6beaee97bbdc9cadd45ac2d35db9673e77a610dd577c5587ded2e7183597.exe（pid 4668；MD5=F275B989397C9193B3962FF7AA1CC716,SHA256=6F7A6BEAEE97BBDC9CADD45AC2D35DB9673E77A610DD577C5587DED2E7183597,IMPHASH=29C78BE06B08F1034FB52A93199307FF） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
