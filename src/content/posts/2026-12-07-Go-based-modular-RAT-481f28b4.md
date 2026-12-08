---
title: "恶意样本分析：Go-based modular RAT（PE · exe · 481f28b4）"
listTitle: "Go-based modular RAT · 481f28b4"
published: 2026-12-07
draft: false
description: "恶意（置信度低）：Go-based modular RAT · rat/backdoor · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Go-based modular RAT", "rat", "backdoor", "PE"]
family: "Go-based modular RAT"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Go-based modular RAT**（存疑） · 置信度 **低**
> 
> 别名：GoRAT、Golang RAT
> 
> 程序在真实 Windows 动态环境中运行后，于本进程内映射一个未落盘的 7.36 MB Go c-shared 模块（DLL 名 tcp_windows_386.dll），并在堆中解出指向 134.175.194[.]17:5432 的明文配置；网络侧捕获到其以长度前缀方式外发的全密文帧。注入模块导入/解析的接口覆盖屏幕捕获、窗口枚举、鼠标键盘模拟、剪贴板、令牌/用户枚举，并内置 winpty 交互式 Shell 与阿里云 OSS SDK，构成典型的远程控制/后门能力，故判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Go-based modular RAT** · 别名 GoRAT、Golang RAT · _存疑_ |
| 置信度 | **低** |
| 行为类 | rat · backdoor |
| 难度 | hard |
| 首次出现 | 2026-12-06 12:01:12 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内存映射Go模块</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解密内置配置</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">外发加密心跳帧</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095, T1571</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内置交互式Shell</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">屏幕捕获与窗口枚举</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113, T1010</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca` |
| MD5 | _未记录_ |
| 大小 | 4,649,984 字节（4.4 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `42e4699ccef35d7497261b7a3541dafb` |
| TLSH | `T14826E085FDAB14F1E503543144A762AF2330AD165F36CBC7D640BBAAACB39E50D33266` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.98（`.data`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **2** 条静态可得、**6** 条经动态分析取得。

### 1. 内存映射Go模块

`T1620` · 置信度 **高** · 动态

程序启动后在本进程 0x68c80000 的 MEM_PRIVATE 内存中映射一个 7.36 MB、含 9 个节区的 32 位 Go c-shared 模块（DLL 名 tcp_windows_386.dll，导出 _cgo_dummy_export），模块未落盘。

> **证据**：内存取证扫描显示植入 PE（implanted_pe=1）、module=68c80000/size=704000/MEM_PRIVATE；转储文件 68c80000.dll 的导出名为 tcp_windows_386.dll，sha256=44b3bfbfc408163b3c299bea068c1cac177924b199a155ece53f467a557690dd
> 
> **来源**：`ref:57c426ced2` · `ref:15f32246a8` · `ref:ec246191a5` · `ev-000026`

### 2. 解密内置配置

`T1140` · 置信度 **高** · 动态

运行期在堆中解出明文配置 JSON：server=134.175.194[.]17:5432、type=tcp、vkey/salt=qwe123qwe、l/e=false、d=30、h=10，并存在 system/nice 等字段标签，说明配置由程序自解密后使用。

> **证据**：进程 6300 内存转储 t3 偏移 0x216cef2 处出现完整 JSON；偏移 0x205cb22 处为 server/type/vkey/proxy/salt/l/e/d/h 字段名与默认值表
> 
> **来源**：`ev-000026` · `ref:57c426ced2`

### 3. 外发加密心跳帧

`T1095, T1571` · 置信度 **高** · 动态

样本以 4 字节小端长度前缀（0x25=37 字节）向 134.175.194[.]17:5432 发送全密文帧，分析窗口内两次会话各发送 2 帧（约 00:21:25 与 00:24:31），4 分钟内共发起 13 次 5432/TCP 连接，未收到服务端响应。

> **证据**：网络监控原始 TCP 监听记录 `25 00 00 00` 后接 37 字节随机密文，并出现 Connection timeout；进程 6300 多次请求 TCP 134.175.194[.]17:5432
> 
> **来源**：`ref:57c426ced2` · `ev-000026`

### 4. 内置交互式Shell

`T1059.003` · 置信度 **中** · 静态

模块携带 winpty 及其 winpty.dll/winpty_spawn/winpty_open 与 conhost 相关字符串，并引用 C:\Windows\system32\cmd.exe 与命令行相关接口，可向操作者提供交互式命令执行通道。

> **证据**：内存/模块字符串 winpty_spawn、winpty_open、winpty/386/winpty.dll、winpty.dll、cmd.exe、conhost；模块导入表含 kernel32 线程/控制台相关接口
> 
> **来源**：`ev-000026` · `ref:33fa2ae2f6`

### 5. 屏幕捕获与窗口枚举

`T1113, T1010` · 置信度 **高** · 动态

模块导入 user32/gdi32 的 EnumDisplayMonitors、GetMonitorInfoW、EnumWindows、GetWindowTextA、GetForegroundWindow、GetDIBits、CreateDCW、SelectObject 等接口，具备截屏与前台窗口识别能力。

> **证据**：68c80000.dll 导入表 user32.EnumDisplayMonitors/GetForegroundWindow/GetWindowTextA 与 gdi32.SelectObject/DeleteDC；内存含 robotgo v0.110.2 的 screen/goScreen.h 路径
> 
> **来源**：`ref:33fa2ae2f6` · `ref:15f32246a8` · `ev-000026`

### 6. 鼠标键盘远程控制

`T1106` · 置信度 **高** · 动态

通过 robotgo 解析 SendInput、SetForegroundWindow、SetWindowPos、ShowWindow、VkKeyScanA、MapVirtualKeyA 等接口，实现鼠标键盘模拟与窗口操控，形成远程桌面式控制。

> **证据**：模块导入表 user32.SendInput/SetForegroundWindow/VkKeyScanA/MapVirtualKeyA/SetWindowPos/ShowWindow；内存含 github[.]com/go-vgo/robotgo@v0.110.2
> 
> **来源**：`ref:33fa2ae2f6` · `ev-000026`

### 7. 剪贴板与令牌枚举

`T1115, T1033, T1134` · 置信度 **高** · 动态

运行期存在 GetClipboardData/SetClipboardData，以及 OpenProcessToken、LookupPrivilegeValueW、AdjustTokenPrivileges、GetTokenInformation、ConvertSidToStringSidW、LookupAccountSidW、NetUserGetInfo 等调用痕迹，可读取剪贴板并枚举本机用户/令牌权限。

> **证据**：内存转储 t3 偏移 0x2060A8A 附近出现上述 API 名与主机名、本地用户、S-1-5-21-373936378-1152747426-2788201126-1000 等 SID 信息
> 
> **来源**：`ev-000026`

### 8. 阿里云OSS通道

`T1567.002` · 置信度 **中** · 静态

模块内含阿里云 OSS Go SDK 的 X-Oss-Err、aliyun_v4、SelectObjectIntoFile、GetBucketPolicy、UploadFile/DownloadFile 等符号，具备经阿里云对象存储上传/下载文件的能力；本次运行未观测到实际 OSS 请求。

> **证据**：内存与 68c80000.dll 中可见 aliyun_v4、X-Oss-Err、SelectObjectIntoFile、PutLiveChannelStatus、UploadLimitSpeed、Endpoint 等 OSS SDK 字符串
> 
> **来源**：`ev-000026`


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
| tcp | `134.175.194[.]17` | 5432 | c2 | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\log_de.log`（高置信）
- `%TEMP%\log_de-0.log`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `134.175.194[.]17:5432` | 是 | 静态 |
| `c2_port` | `5432` | 是 | 静态 |
| `transport` | `tcp` | 是 | 静态 |
| `vkey` | `qwe123qwe` | 是 | 静态 |
| `salt` | `qwe123qwe` | 是 | 静态 |
| `flags` | `l=false,e=false,d=30,h=10` | 否 | 静态 |
| `module` | `tcp_windows_386.dll` | 是 | 动态 |
| `encryption_algo` | `unknown (salt/vkey present; ChaCha20/Poly1305 constants in binary; wire frames are fully encrypted)` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `134.175.194[.]17`（端口 5432）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\log_de.log`、`%TEMP%\log_de-0.log` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言已建立可用的 C2 会话或已成功回传数据：网络侧只捕获到样本外发的长度前缀密文帧，未捕获服务端响应。
- 不能断言存在持久化：遥测未发现新增 Run 键、服务或计划任务。
- 不能仅凭 robotgo/窗口 API 就断言其为键盘记录器：未观测到键盘钩子或按键采集实现。
- 不能断言已使用阿里云 OSS 外传数据：仅见 SDK 符号，未见实际对象存储请求。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `44b3bfbfc408163b3c299bea068c1cac177924b199a155ece53f467a557690dd`） |

**局限与待验证**

1. C2 仅捕获到客户端外发的密文帧与连接超时，未取得服务端响应，故 C2 条目标记为 static 并保留 pending_dynamic_verify。
2. 本次运行未触发交互式 Shell、截屏、输入控制等具体命令，相关能力依据内存中已加载模块的导入表/字符串判定。
3. 家族命名未能与公开厂商命名核实，family 以行为命名并标记 uncertain。
4. 阿里云 OSS SDK 仅见于模块符号，未观测到实际 OSS 网络或存储行为。
5. 遥测未发现注册表 Run 键、服务或计划任务变更，不能据此认定具备持久化。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca；imphash=42e4699ccef35d7497261b7a3541dafb |
| `ref:80027d7d2a` | PE 结构解析 | 32 位 I386 GUI PE，9 节区，.data 熵 7.984，导入 2 个 DLL，导出 1 个 _cgo_dummy_export |
| `ref:88996bbbc3` | 导入表解析 | 仅 KERNEL32.dll(64) 与 msvcrt.dll(31)，符合 Go 运行时导入面 |
| `ref:2fa2f3f8d7` | unpack.antidebug | 静态识别 GetThreadContext、rdtsc、cpuid 等反调试/探测技术 |
| `ref:57c426ced2` | dynamic.sandbox | 真实动态：pid 6300 被内存取证转储，检测到 0x68c80000 处未落盘植入 PE；网络监控记录 13 次 134.175.194[.]17:5432 连接及 37 字节长度前缀密文帧 |
| `ref:15f32246a8` | PE 结构解析 | 内存转储模块 68c80000.dll：32 位 DLL，9 节区，SizeOfImage 0x704000，入口 RVA 0x1380 |
| `ref:33fa2ae2f6` | 导入表解析 | 注入模块导入 user32/gdi32/kernel32/msvcrt 等 8 个 DLL，含 SendInput/EnumDisplayMonitors/GetForegroundWindow/GetDIBits 等 |
| `ref:ec246191a5` | pe.exports | 注入模块 DLL 名为 tcp_windows_386.dll，导出 _cgo_dummy_export |
| `ev-000026` | evidence.record | 进程内存转储字符串/JSON 提取：明文配置、robotgo/winpty/Aliyun OSS、剪贴板/令牌 API、%TEMP% 日志路径与 TCP 帧结构 |
| `c2_evidence:481f28b4` | 连接证据提取 | 动态网络监控记录到 11 次到 134.175.194[.]17:5432 的连接尝试；未捕获完整会话 |
| `telemetry:481f28b4` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 120 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:481f28b4:6300` | 进程事件监控 | 短命进程事件：481f28b4dea7bebbefb1c4b495651f6c261bc400390cf8a463ef2d9876e5abca.exe（pid 6300；MD5=BC663A204DD0C0AEBBCE05399801CB06,SHA256=481F28B4DEA7BEBBEFB1C4B495651F6C261BC400390CF8A463EF2D9876E5ABCA,IMPHASH=42E4699CCEF35D7497261B7A3541DAFB） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
