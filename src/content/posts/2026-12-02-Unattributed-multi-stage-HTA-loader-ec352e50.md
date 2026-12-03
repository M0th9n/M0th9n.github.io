---
title: "恶意样本分析：Unattributed multi-stage HTA loader（other · hta · ec352e50）"
listTitle: "Unattributed multi-stage HTA loader · ec352e50"
published: 2026-12-02
draft: false
description: "恶意（置信度低）：Unattributed multi-stage HTA loader · loader/dropper/downloader · 难度 medium · 纯静态分析"
tags: ["loader", "dropper", "downloader", "HTA", "Script"]
behaviors: ["loader", "dropper", "downloader"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed multi-stage HTA loader**（存疑） · 置信度 **低**
> 
> 样本是一个多阶段 HTA 投放/加载链：HTA 内脚本经三层解码后，用 PowerShell 隐藏窗口重新拉起自身，通过 WScript.Shell 与 .NET 反射执行内嵌 C#；C# 将内嵌 32 位 PE 镂空注入 nslookup.exe 并清理父进程/隐藏窗口。上述行为均可由样本自身解密出的代码与反编译结果直接证实，非推测。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed multi-stage HTA loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · dropper · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-02 10:37:54 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/ec352e50f914d664f92d4f5029f757bd467bfc6a7f5b87f60c75aeb487e00e2b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">隐藏窗口执行脚本</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">PowerShell 重新拉起自身</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">HTTP 自复制下载</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">按标记解密 stage2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">镂空 nslookup 注入</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `ec352e50f914d664f92d4f5029f757bd467bfc6a7f5b87f60c75aeb487e00e2b` |
| MD5 | _未记录_ |
| 大小 | 474,355 字节（463.2 KB） |
| 类型 | other · `hta` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 隐藏窗口执行脚本

`T1564.003` · 置信度 **高** · 静态

HTA 将 html/body 设为 display:none，把窗口移动到屏幕外并缩放为 0，使用 WScript.Shell 与 Add-Type 调用 FindWindowW/GetWindowLong/SetWindowLong/ShowWindow 隐藏窗口；stub 侧还通过 ITaskbarList 删除任务栏标签。

> **证据**：analysis/decoded_0.js: window.moveTo(-32000,-32000)、ShowWindow(h,0)；stub 0x40d330/0x404dd0 附近 CreateWindowExW + PayloadView 窗口类
> 
> **来源**：`ev-000014` · `ref:43184b1529`

### 2. PowerShell 重新拉起自身

`T1059.001` · 置信度 **高** · 静态

主脚本通过 WScript.Shell.Run 启动 %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -Command "[scriptblock]::Create($env:yjtvVO).Invoke"，把 stage2 逻辑放入环境变量后在子 PowerShell 中执行，并在新进程中隐藏控制台窗口。

> **证据**：analysis/decoded_0.js / decoded_1.js: WScript.Shell.Run(powershell.exe ... -Command [scriptblock]::Create($env:yjtvVO))
> 
> **来源**：`ev-000014`

### 3. HTTP 自复制下载

`T1105` · 置信度 **高** · 静态

当 document.location.href 以 hxxp:// 或 hxxps:// 开头时，脚本用 MSXML2.ServerXMLHTTP.6.0 拉取自身内容，校验响应中包含 "exit /b" 后，再通过 PowerShell WebClient.DownloadFile 将自身写入 %TEMP%\fOVJtaIxry.hta 并以此路径继续执行。

> **证据**：analysis/decoded_1.js: zPdggU.open("GET",XaGetozp); WebClient.DownloadFile(...fOVJtaIxry.hta)
> 
> **来源**：`ev-000014`

### 4. 按标记解密 stage2

`T1140` · 置信度 **高** · 静态

PowerShell 在自身文件中定位 "exit /b"，读取其后 0x9d 作为单字节 XOR 密钥及 4 字节长度 15837，解密出 C# 源码并用 Add-Type 在内存中编译执行；C# 再以 8 字节标记 + 16 字节重复掩码 + raw DEFLATE 还原内嵌 32 位 PE。

> **证据**：stage2 C# ljiIOUnnjpBu.gpfvilRXwRRR: marker {12,165,57,251,8,186,227,132}、mask 循环 XOR、DeflateStream；密文起始偏移 22878，密钥 0x9d
> 
> **来源**：`ev-000016` · `ev-000017`

### 5. 镂空 nslookup 注入

`T1055.012` · 置信度 **高** · 静态

C# 以挂起方式 CreateProcessW 启动 SysWOW64/Sys32 的 nslookup.exe，VirtualAllocEx 分配镜像空间、WriteProcessMemory 写入内嵌 PE、修补基址重定位、伪造 GetThreadContext/SetThreadContext 的入口点后 ResumeThread，随后结束原进程句柄，构成进程镂空注入。

> **证据**：stage2 C# mawpaup: CreateProcessW(0x0800000C) -> VirtualAllocEx(0x3000,0x40) -> WriteProcessMemory -> SetThreadContext -> ResumeThread；stub 导入 use32 全量 API
> 
> **来源**：`ev-000016` · `ref:50067a67cc` · `ref:69f8f0c058`

### 6. 清理父进程链

`T1562` · 置信度 **高** · 静态

C# 用 NtQueryInformationProcess 逐级读取父进程 PID，若进程名为 cmd、powershell 或 conhost 则调用 Process.Kill 终止，以切断从 HTA 到加载器的进程链；同时用 Toolhelp 快照枚举子进程并隐藏其窗口。

> **证据**：stage2 C# EndAncestors/ParentPid: NtQueryInformationProcess(class 0) 循环 4 级，name==cmd/powershell/conhost -> proc.Kill
> 
> **来源**：`ev-000016`

### 7. 内存承载 .NET 载荷

`T1027.009` · 置信度 **中** · 静态

内嵌 PE stub 由 Rust 构建（含 rustc 路径字符串与 StreamCipherError），导入 mscoree!CLRCreateInstance、user32/gdi32 与 PayloadView 窗口类，导出唯一序号函数作为加载入口（xxxxxxx_stub.exe），表明其用于在内存中创建窗口并承载/执行 .NET 载荷。

> **证据**：stub 字符串 "PayloadView"、"/rustc/..."、"StreamCipherError"、"xxxxxxx_stub.exe"；导入 mscoree.dll!CLRCreateInstance 与 gdi32!StretchDIBits
> 
> **来源**：`ref:fc821eee44` · `ref:5f1784f2a3` · `ref:43184b1529`

### 8. 清空控制台与任务栏

`T1564.003` · 置信度 **高** · 静态

加载器在进入注入前调用 GetConsoleWindow，设置窗口扩展样式为不可见并 ShowWindow(SW_HIDE)、SetWindowPos 隐藏，再通过 ITaskbarList::DeleteTab 从任务栏移除，降低用户可见性。

> **证据**：stage2 C# mwrfivx/DropTab/OnHideWindow: GetWindowLong(-20)|128 & ~262144、ShowWindow(h,0)、ITaskbarList.DeleteTab
> 
> **来源**：`ev-000016`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\fOVJtaIxry.hta`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `download_source` | `document.location.href（仅当以 http/https 打开时，从自身 URL 下载副本）` | 是 | 静态 |
| `stage2_temp_path` | `%TEMP%\fOVJtaIxry.hta` | 是 | 静态 |
| `injection_target` | `%SystemRoot%\SysWOW64\nslookup.exe（不存在时回退 %SystemRoot%\System32\nslookup.exe）` | 是 | 静态 |
| `env_vars` | `DfqfOQrn,PHzpCtxt,kzEkpqOp,FzuWrC,yjtvVO,tqBVer,gwJqdBdeNBVaTaKT` | 是 | 静态 |
| `encryption_algo` | `单字节 XOR 0x9d（stage2 C#）+ 8 字节标记/16 字节重复 XOR 掩码 + raw DEFLATE（内嵌 PE）` | 是 | 静态 |
| `embedded_pe_sha256` | `bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e` | 是 | 静态 |
| `window_class` | `PayloadView` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\fOVJtaIxry.hta` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不可断言样本已建立持久化：未发现注册表 Run 键、服务、计划任务或启动目录写入。
- 不可断言存在硬编码 C2/外联地址：全量字符串与解密产物中未出现 URL、域名或 IP，且未进行动态运行。
- 不可仅凭 mscoree/CLR 与 GDI 导入就把最终载荷定性为勒索软件或窃密器：最终 .NET 载荷功能尚未还原。
- 不可声称已实际观测到进程镂空或网络行为：进程镂空来自静态反编译的能力证据，非运行时事件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 是（stage2 `bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e`） |

**局限与待验证**

1. 本次为纯静态分析，未取得运行时进程、内存、注册表或网络行为；reproduced=false。
2. 未发现硬编码 C2/下载 URL；仅当样本以 http(s) 方式打开时才从 document.location.href 下载自身副本，实际分发地址需结合来源情报或动态捕获确认。
3. 内嵌 Rust stub 的最终 .NET 载荷未在静态数据中呈现可读的元数据/方法名字符串（疑似运行时解密或由 CLR 承载），其具体功能未能完整还原，需动态内存取证确认。
4. 未发现 mutex、注册表、服务、计划任务等持久化或单实例标记，不能推断其持久化能力。
5. C# 的进程镂空逻辑包含基址重定位与上下文改写，但未运行；实际目标进程、注入结果与后续载荷行为均未观测。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000015` | evidence.record | HTA 文件校验：474355 字节文本，SHA-256 与题面一致，含 HTA:APPLICATION 与两个 fromCharCode 编码脚本块 |
| `ev-000014` | evidence.record | 解码 HTA 两段十进制字符编码脚本，得到启动器与主载荷 JScript（analysis/decoded_0.js、decoded_1.js） |
| `ev-000016` | evidence.record | 按 exit /b 标记与 XOR 0x9d 提取并解密 15837 字节 C# stage2（含进程镂空与反分析逻辑） |
| `ev-000017` | evidence.record | 按 8 字节标记 + 16 字节掩码 + raw DEFLATE 提取内嵌 32 位 PE stub，SHA-256=bc89…785e |
| `ref:0e2acd47ab` | PE 结构解析 | 内嵌 stub 为 I386 32 位 PE，5 节，入口 RVA 0x1F2A8，导出 1 个符号，含 .fptable 节 |
| `ref:50067a67cc` | 导入表解析 | stub 导入 kernel32/ntdll/user32/gdi32/ole32/oleaut32/mscoree；含 CreateProcessW、VirtualAllocEx、WriteProcessMemory、SetThreadContext、CLRCreateInstance |
| `ref:c6ff26aee5` | 哈希与指纹 | stub MD5=11b9e09889418b11e27e0f8b24aaeaef，SHA-256=bc89c5b89e95ad527bf38f48675a2c1fcb6c51efef203cfa0699a53ec895785e，imphash=518393cbaf8ff5cb9480a8826361712c |
| `ref:96d7896844` | 样本分诊 | stub 各节熵正常（.text 6.657），无加壳信号，8 个导入 DLL/120 符号 |
| `ref:fc821eee44` | pe.exports | 唯一导出（序号 1，RVA 0xD130），DLL 名 xxxxxxx_stub.exe，与 C# 通过导出表取入口一致 |
| `ref:69f8f0c058` | decompile.function | 反编译导出入口 0x40D130：定位自身 MZ/PE、解析导入表并跳转入口，说明其作为内存映射加载 stub 使用 |
| `ref:5f1784f2a3` | decompile.symbols | 识别 741 个函数，字符串含 rustc 路径、StreamCipherError、PayloadView、xxxxxxx_stub.exe 等 Rust/CLR 加载器特征 |
| `ref:43184b1529` | disasm.function | 0x404DD0 附近反汇编显示使用 0x42F5BA("PayloadView") 作为窗口类调用 CreateWindowExW 并进入消息循环 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
