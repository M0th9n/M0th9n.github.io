---
title: "恶意样本分析：PliarerexSneshork（PE · exe · 62de3fd6）"
published: 2026-12-01
draft: false
description: "恶意（置信度低）：PliarerexSneshork · injector/spyware · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["PliarerexSneshork","injector","spyware","PE"]
family: "PliarerexSneshork"
behaviors: ["injector","spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PliarerexSneshork**（存疑） · 置信度 **低**
> 
> 动态沙箱运行期间，explorer.exe(pid 4128) 内存中出现手工映射的 64 位 PE 模块：位于 0x8e60000 的 MEM_PRIVATE/PAGE_EXECUTE_READWRITE 区域，PE 头在偏移 0xe000 处，共 8 个节区且无对应磁盘文件。内存取证得到的载荷导入前台窗口、键盘布局、光标位置与系统指标等 API，并内嵌 C:\\Windows\\Explorer.EXE 注入目标与多条随机命名的 ProgramData/Program Files 路径；主程序同时具备 TLS 回调解密字符串、反调试/环境探测、按键状态轮询与低层文件读写能力。运行窗口内未观察到样本自身的网络外联。综合判定为以进程注入方式投放本地采集载荷的恶意程序。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PliarerexSneshork** · _存疑_ |
| 置信度 | **低** |
| 行为类 | injector · spyware |
| 难度 | hard |
| 首次出现 | 2026-12-01 10:44:25 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">注入资源管理器</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">投放窃密载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">轮询按键状态</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">TLS回调解密</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">检测调试器</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9` |
| MD5 | _未记录_ |
| 大小 | 969,216 字节（946.5 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 注入资源管理器

`T1055.002` · 置信度 **高** · 动态

在 explorer.exe 内发现手工映射的 64 位 PE 模块：私有可执行内存、8 个节区、无对应磁盘文件，符合 PE 注入/模块镂空特征。

> **证据**：动态内存扫描：explorer.exe(pid 4128) 0x8e60000 区域 MEM_PRIVATE/0x40，偏移 0xe000 处为 DLL PE；转储模块 sha256 b30b2dae…
> 
> **来源**：`ev-000036` · `ev-000025` · `ref:3ef024d3b2`

### 2. 投放窃密载荷

`T1056.001` · 置信度 **高** · 动态

注入模块导入 GetForegroundWindow、GetKeyboardLayout、GetCursorPos、GetSystemMetrics、ScreenToClient 等输入/窗口上下文 API，并在数据区保存 C:\\Windows\\Explorer.EXE，具备按键与前台窗口采集能力。

> **证据**：8e6e000.dll 导入 user32!GetForegroundWindow/GetKeyboardLayout/GetCursorPos/GetSystemMetrics/ScreenToClient；.data 0xb6640 处为 C:\\Windows\\Explorer.EXE
> 
> **来源**：`ev-000037` · `ev-000036` · `ev-000025`

### 3. 轮询按键状态

`T1056.001` · 置信度 **高** · 静态

主模块调用 GetKeyState 与 GetAsyncKeyState 轮询键盘状态，可用于按键采集或反分析环境判断。

> **证据**：交叉引用：0x1400156b9 call [user32!GetKeyState]，0x1400156ef call [user32!GetAsyncKeyState]
> 
> **来源**：`ref:bc94aa2ec4` · `ev-000019`

### 4. TLS回调解密

`T1027` · 置信度 **高** · 静态

TLS 回调在进程启动早期执行，使用滚动加法/XOR 密钥把 .rdata 数组还原到 TLS 存储，用于隐藏字符串与配置。

> **证据**：TLS 回调 0x14000dc60 调用 0x140016b10；后者向 TLS+0x08/0x68/0x88/0x94 写入滚动密钥解密结果
> 
> **来源**：`ev-000014` · `ev-000016`

### 5. 检测调试器

`T1622` · 置信度 **高** · 静态

导入并调用 IsDebuggerPresent，同时使用 rdtsc 时间差与 cpuid 指令进行调试/虚拟化环境探测。

> **证据**：静态反调试扫描命中 IsDebuggerPresent 导入、rdtsc 时间差 @rva 74369、cpuid 探测 @rva 106146
> 
> **来源**：`ref:e8e79df370`

### 6. 探测虚拟机环境

`T1497.001` · 置信度 **中** · 静态

主模块集中调用 GlobalMemoryStatusEx、GetSystemInfo、GetVolumeInformationW、GetLogicalDrives、GetProcessHandleCount 等 API，采集内存、CPU、卷与进程数量等环境指纹。

> **证据**：0x140015160/0x140015184/0x14001565c/0x1400156da/0x14001517b 分别调用上述系统信息 API，均位于同一大函数 0x14000e19f
> 
> **来源**：`ref:bc94aa2ec4` · `ev-000019`

### 7. 低层文件读写

`T1106` · 置信度 **高** · 静态

通过 NtReadFile/NtWriteFile 封装文件读写，绕过常规 Win32 文件 API 监控。

> **证据**：0x140001801 封装 NtReadFile（含等待与 NTSTATUS 处理）；0x14001674e 调用 NtWriteFile；载荷导入表同样包含 NtReadFile/NtWriteFile
> 
> **来源**：`ev-000020` · `ref:bc94aa2ec4` · `ev-000037`

### 8. 篡改文件时间戳

`T1070.006` · 置信度 **中** · 静态

载荷导入 SetFileTime 与 SetFileInformationByHandle，可在写入/处理文件后修改文件时间戳，具备反取证能力。

> **证据**：8e6e000.dll 导入 kernel32!SetFileTime(IAT RVA 0xAE0E0) 与 kernel32!SetFileInformationByHandle(IAT RVA 0xAE0D0)
> 
> **来源**：`ev-000037` · `ref:744fbc1492`

### 9. 暂存采集数据

`T1074.001` · 置信度 **中** · 静态

载荷内嵌多条随机命名的 ProgramData/Program Files 路径（.dat/.inf/.pdf/.txt），结合 WriteFile/NtWriteFile 导入，疑似将采集数据写入本地暂存文件；本次运行未直接观察到写入。

> **证据**：8e6e000.dll .rdata 内嵌 C:\\ProgramData\\momentary\\khepaaysauents.dat、C:\\ProgramData\\Go\\iounyuiecs.inf、C:\\ProgramData\\unsurprised\\aionsuys.pdf、C:\\Program Files\\manured\\cleyoiwnal.txt
> 
> **来源**：`ev-000037` · `ref:9e14fc452e`

### 10. 枚举磁盘卷

`T1082` · 置信度 **中** · 静态

调用 GetLogicalDrives 与 GetVolumeInformationW 枚举本地磁盘与卷信息，可能用于选择采集或投放目标。

> **证据**：0x1400156da call [kernel32!GetLogicalDrives]；0x14001565c call [kernel32!GetVolumeInformationW]
> 
> **来源**：`ref:bc94aa2ec4`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

**落地路径**

- `C:\\Windows\\Explorer.EXE`
- `C:\\ProgramData\\momentary\\khepaaysauents.dat`
- `C:\\ProgramData\\Go\\iounyuiecs.inf`
- `C:\\ProgramData\\unsurprised\\aionsuys.pdf`
- `C:\\Program Files\\manured\\cleyoiwnal.txt`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `未发现（导入表无 winsock/wininet/winhttp，运行窗口内未见样本自身外联）` | 否 | 静态 |
| `injection_target` | `C:\\Windows\\Explorer.EXE` | 是 | 动态 |
| `embedded_paths` | `C:\\ProgramData\\momentary\\khepaaysauents.dat; C:\\ProgramData\\Go\\iounyuiecs.inf; C:\\ProgramData\\unsurprised\\aionsuys.pdf; C:\\Program Files\\manured\\cleyoiwnal.txt` | 否 | 静态 |
| `encryption_algo` | `TEA/XTEA (delta 0x9E3779B9)` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要声称存在网络 C2 或数据外传：样本导入表无 winsock/wininet/winhttp，网络监控未观察到其自身外联，内嵌路径也未动态证实为回传配置。
- 不要定性为勒索软件：未观察到文件加密、扩展名批量改写或勒索提示，.pdf/.txt/.dat 路径目前只是载荷内嵌字符串。
- 不要断言已建立持久化：遥测差分未见服务、计划任务或注册表 Run 项新增。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `b30b2daed83019bdc18106b26d4d5b085a76a05740801e29127043db94612910`） |

**局限与待验证**

1. 载荷代码高度混淆（控制流平坦化、TLS 字符串解密），未能还原完整配置与文件写入逻辑。
2. 未进行人工键盘交互，未捕获实际击键日志；按键采集能力由导入 API 与内嵌窗口/光标上下文 API 推导。
3. 内嵌的 ProgramData/Program Files 路径用途（日志、暂存或诱饵）未在本次运行中观察到实际写入。
4. 注入模块来自内存转储，.pdata/.reloc 等节区为 0，静态结构不完整，函数边界可能失真。
5. 网络监控为隔离假网，样本未见外联；不排除离线或延迟外联设计。
6. 未能从公开情报匹配到同名家族，家族命名为样本自报，置信度低。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 sha256=62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9 |
| `ev-000002` | scan.imphash | 样本 imphash=8ffd4ee5816dfb31ffb711152d24be41 |
| `ev-000013` | 密码学常量识别 | 主模块命中 TEA/XTEA delta 0x9E3779B9 @ off 0xc06c |
| `ev-000014` | decompile.function | TLS 回调 0x14000dc60 调用 0x140016b10 |
| `ev-000016` | decompile.function | 0x140016b10 使用滚动加法/XOR 解密 .rdata 数组到 TLS 存储 |
| `ev-000019` | decompile.function | 主逻辑大函数 0x14000e19f，含控制流平坦化与环境/按键相关调用 |
| `ev-000020` | decompile.function | 0x140001801 封装 NtReadFile 与等待/错误处理 |
| `ev-000025` | 哈希与指纹 | 注入载荷转储 sha256=b30b2daed83019bdc18106b26d4d5b085a76a05740801e29127043db94612910 |
| `ev-000026` | scan.imphash | 注入载荷 imphash=bac649398de23f9749c1d8dfd32f1d0b |
| `ev-000036` | evidence.record | 动态内存扫描与网络监控摘要：explorer.exe 注入 PE、隔离假网未见样本外联 |
| `ev-000037` | evidence.record | 载荷导入/字符串/常量分析：输入上下文 API、注入目标、随机路径、TEA 常量 |
| `ref:3ef024d3b2` | 动态分析平台 | 动态沙箱投放与内存扫描运行记录 |
| `ref:e8e79df370` | unpack.antidebug | IsDebuggerPresent、rdtsc 时间差、cpuid 探测 |
| `ref:bc94aa2ec4` | script | 主模块 IAT 交叉引用：GetAsyncKeyState/GetKeyState、系统信息、NtWriteFile 等调用点 |
| `ref:9e14fc452e` | script | 载荷 .rdata 字符串提取：内嵌 ProgramData/Program Files 路径 |
| `ref:744fbc1492` | 导入表解析 | 载荷导入表：SetFileTime/SetFileInformationByHandle/NtWriteFile 等 |
| `telemetry:62de3fd6` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 113 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 20 条 |
| `etw:62de3fd6:2148` | 进程事件监控 | 短命进程事件：62de3fd6bb534264020ef1edcf4442a38314153e93983ef44e8d055dc1de97d9.exe（pid 2148；MD5=F245D74A06A6E18E7B859EF068575FCE,SHA256=62DE3FD6BB534264020EF1EDCF4442A38314153E93983EF44E8D055DC1DE97D9,IMPHASH=8FFD4EE5816DFB31FFB711152D24BE41） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
