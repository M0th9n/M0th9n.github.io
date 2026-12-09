---
title: "恶意样本分析：Dragon Core Assistant（PE · exe · 668f0024）"
listTitle: "Dragon Core Assistant · 668f0024"
published: 2026-12-08
draft: false
description: "灰色/PUA（置信度中）：Dragon Core Assistant · loader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Dragon Core Assistant", "loader", "PE"]
family: "Dragon Core Assistant"
behaviors: ["loader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **Dragon Core Assistant**（存疑） · 置信度 **中**
> 
> 别名：DragonCoreAssistant、Dragon_Core_Assistant
> 
> 该样本是 Nuitka onefile 打包的 Windows 桌面程序 Dragon Core Assistant，动态沙箱中确认其会自解包到临时目录、启动子进程，并在首次运行约 6 秒后写入 HKCU 的 Run 自启动项（值名 DragonCoreAssistant，附加 --startup）。程序本体不含窃密、下载、注入或 C2 代码，但具备开机自启、单实例常驻、托盘隐藏、按计划关停外部进程以及调用 shutdown.exe 强制重启系统的能力，并且专门用于启动和监管一个外部的 Dragon Core 可执行文件，属于潜在不受欢迎的启动器/守护器。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Dragon Core Assistant** · 别名 DragonCoreAssistant、Dragon_Core_Assistant · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader |
| 难度 | medium |
| 首次出现 | 2026-12-07 02:00:46 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解包释放运行时</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">写入开机自启</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">单实例互斥驻留</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">校验外部载荷路径</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">启动外部程序</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f` |
| MD5 | _未记录_ |
| 大小 | 14,070,272 字节（13.4 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `b7dc6fbd2a902b70212ddd0fc7f1496c` |
| TLSH | `T144E63306A6D50CCAEFF3E9785D140C83AE79786B6720D9EF1282D62D2E13DD85E31352` |
| 编译时间 | 2026-12-03 20:44:17 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 8.00（`.rdata`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **9** 条静态可得、**2** 条经动态分析取得。

### 1. 解包释放运行时

`T1027` · 置信度 **高** · 动态

外层 onefile 程序把 48 MB 运行时与主程序解压到 %TEMP%\onefile_<pid>_<rand>\（动态中为 onefile_5464_710314_jQNTF95mcCI），随后创建同镜像子进程继续运行（动态中 pid 8044）。

> **证据**：动态时间线：pid 5464 在 19:05:53 创建 assistant.dll、python314.dll、tcl86t.dll、tk86t.dll、PIL/psutil 等文件，19:06:13 创建 pid 8044；静态解包确认 .rdata 偏移 0x35936 为 zstd 帧，解压 48,215,523 字节。
> 
> **来源**：`ref:c84d652066` · `ev-000170`

### 2. 写入开机自启

`T1547.001` · 置信度 **高** · 动态

程序把自身路径写入 HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant，值为 '<样本路径> --startup'，实现登录自启动。

> **证据**：动态遥测：pid 8044 于 19:06:19 写入 HKU\...\CurrentVersion\Run\DragonCoreAssistant，Details='C:\dyn\samples\...exe --startup'；采集状态 run_keys 中可见该值。
> 
> **来源**：`ref:c84d652066`

### 3. 单实例互斥驻留

`T1106` · 置信度 **高** · 静态

通过命名互斥体 Local\DragonCoreAssistant.SingleInstance 保证同一用户会话只运行一个实例，便于常驻而不重复弹窗。

> **证据**：stage1_main.exe 字符串：CreateMutexW、'Local\DragonCoreAssistant.SingleInstance'；辅助类/静态属性与主函数元数据。
> 
> **来源**：`ev-000171`

### 4. 校验外部载荷路径

`T1204.002` · 置信度 **高** · 静态

设置界面通过文件对话框选择 Dragon Core 的 .exe/.py/.pyw，启动前校验路径存在并解析启动命令，拒绝非法目标。

> **证据**：字符串 'Select a valid Dragon Core EXE or main.py.'、'Dragon Core executable'、'*.exe *.py *.pyw'、'launch_command'、'Select Dragon Core executable.'。
> 
> **来源**：`ev-000171`

### 5. 启动外部程序

`T1106` · 置信度 **高** · 静态

使用 subprocess.Popen 启动用户指定的 Dragon Core 进程，注入 DRAGON_ASSISTANT_PORT/TOKEN 环境变量，并等待 IPC 握手；若已有实例运行则拒绝重复启动。

> **证据**：字符串 'Starting Dragon Core…'、'Dragon Core already open. Close it first.'、'Launched PID '、'Popen'、'Starting Dragon Core'；动态加载 psutil/_psutil_windows.pyd 与 _socket.pyd。
> 
> **来源**：`ev-000171` · `ref:f6583afdf5`

### 6. 本地IPC认证握手

`T1071` · 置信度 **高** · 静态

在 127.0.0[.]1 上监听随机端口，使用随机 token 与 HMAC 比较做认证，要求 IPC v3 握手成功后才进入后续调度。

> **证据**：字符串 '127.0.0[.]1'、'DRAGON_ASSISTANT_PORT'、'DRAGON_ASSISTANT_TOKEN'、'compare_digest'、'IPC v3 authenticated.'、'Dragon Core IPC authentication failed'。
> 
> **来源**：`ev-000171` · `ref:f6583afdf5`

### 7. 请求启动Worker

`T1106` · 置信度 **高** · 静态

通过 IPC 发送 START_WORKERS 命令并要求对端确认启动的内部 Worker 数量，确认成功后才会启动定时器。

> **证据**：字符串 'START_WORKERS'、'IPC: requesting internal Worker startup.'、'Worker startup not confirmed'、'Worker start(s) accepted'、'Internal Workers'。
> 
> **来源**：`ev-000171`

### 8. 定时关停载荷

`T1106` · 置信度 **高** · 静态

按设置的分钟数在定时器到期后通过 IPC 请求 SHUTDOWN；若未确认则用 EnumWindows/GetWindowThreadProcessId/PostMessageW 向目标进程窗口发送关闭消息。

> **证据**：字符串 'SHUTDOWN'、'stop_minutes'、'Closing Dragon Core safely…'、'EnumWindows'、'PostMessageW'、'Graceful close not confirmed'。
> 
> **来源**：`ev-000171`

### 9. 强制重启系统

`T1529` · 置信度 **高** · 静态

定时器条件满足且安全关闭确认后，调用 shutdown.exe 发起 Windows 重启，用于周期性重置会话。

> **证据**：字符串 'shutdown.exe'、'Windows restart requested.'、'Restart failed:'，以及函数 do_restart 的 call 链；'Restart Windows' 界面文案。
> 
> **来源**：`ev-000171`

### 10. 托盘隐藏驻留

`T1564` · 置信度 **中** · 静态

窗口关闭时最小化到系统托盘并保持驻留，仅在用户显式退出时取消定时器与自启动。

> **证据**：字符串 'Minimize to Tray'、'Cancel Startup'、'Exit Assistant'、'deiconify'、'WM_DELETE_WINDOW'、'Quit'。
> 
> **来源**：`ev-000171`

### 11. 枚举进程去重

`T1057` · 置信度 **高** · 静态

启动前用 psutil 遍历进程，按可执行文件名/命令行匹配已运行的 Dragon Core，避免多开；关闭阶段也轮询目标进程是否退出。

> **证据**：字符串 'process_iter'、'cmdline'、'same_path'、'existing'、'Dragon Core exited'；动态加载 psutil\_psutil_windows.pyd。
> 
> **来源**：`ev-000171` · `ref:f6583afdf5`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `Local\DragonCoreAssistant.SingleInstance`（高置信）

**落地路径**

- `%TEMP%\onefile_{PID}_*\`（高置信）
- `%LOCALAPPDATA%\Dragon Core Assistant\settings.json`（高置信）
- `%LOCALAPPDATA%\Dragon Core Assistant\assistant.log`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `mutex` | `Local\DragonCoreAssistant.SingleInstance` | 是 | 静态 |
| `install_path` | `%LOCALAPPDATA%\Dragon Core Assistant` | 是 | 静态 |
| `settings_file` | `%LOCALAPPDATA%\Dragon Core Assistant\settings.json` | 是 | 静态 |
| `log_file` | `%LOCALAPPDATA%\Dragon Core Assistant\assistant.log` | 否 | 静态 |
| `startup_registry` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant = <sample_path> --startup` | 是 | 动态 |
| `external_target` | `Dragon Core executable/path chosen via settings (*.exe, *.py, *.pyw)` | 否 | 静态 |
| `ipc_endpoint` | `127.0.0[.]1:<ports>; token via DRAGON_ASSISTANT_TOKEN, port via DRAGON_ASSISTANT_PORT` | 是 | 静态 |
| `support_url` | `hxxps://dragon-core-website[.]pages[.]dev` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\onefile_{PID}_*\`、`%LOCALAPPDATA%\Dragon Core Assistant\settings.json`、`%LOCALAPPDATA%\Dragon Core Assistant\assistant.log` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DragonCoreAssistant`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `Local\DragonCoreAssistant.SingleInstance` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能称其为信息窃取器：全量字符串、导入面与动态遥测均未见浏览器凭据、Cookie、钱包、键盘记录或数据打包外传行为。
- 不能称其存在 C2 或下载器行为：动态网络监控与假网日志中未见样本进程发起 DNS/TCP/HTTP 请求，程序内也没有 URL 下载或上传逻辑。
- 不能称其会加密/勒索文件：未见文件遍历、加密写回、扩展名改写或勒索备注。
- 不能把 onefile 解包到 %TEMP% 的运行时文件释放当作恶意 dropper 行为；这是该打包器的正常启动流程。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `8143fc6af87df495e854f3053f3fa50522ce1d3080cd215370a72d3cc23dbf32`） |

**局限与待验证**

1. 外部 Dragon Core 可执行文件未随样本分发，无法分析其真实功能；本次结论只覆盖启动器/守护器本体。
2. 本次自动引爆未进行 GUI 交互（未选择目标路径、未点击 Start），因此 Dragon Core 启动、Worker 握手、定时关停与 Windows 重启仅由静态代码证实，未在运行中触发。
3. 程序为 Nuitka 编译产物，函数被内联/重命名，反编译可读性有限；关键语义主要依据字符串表、导入面和解包后的模块元数据。
4. 动态遥测中系统自身也会产生计划任务与注册表事件，已按进程号和时间窗剔除，仅采用样本子进程 pid 8044 的 Run 键写入记录。
5. 未取得外部情报比对（无厂商命名/多引擎结果），family 为产品自名，存在不确定性。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f, md5=4c304c7ecab854d96a7580bf115c804d |
| `ev-000002` | scan.imphash | imphash=b7dc6fbd2a902b70212ddd0fc7f1496c |
| `ref:fe4f8a3582` | PE 结构解析 | AMD64 GUI PE, 7 sections, entry rva 60704, .rdata 13.7MB/entropy 7.996, version info Dragon_Core_Assistant.exe |
| `ref:f6583afdf5` | 导入表解析 | stage1_main.exe 导入 python314.dll（254）、KERNEL32、VCRUNTIME140 等；运行时动态加载 _socket/psutil |
| `ref:ec3209fc17` | 字符串提取 | stage1_main.exe 字符串面：Dragon Core Assistant、Run 键、IPC、shutdown.exe、settings.json 等 |
| `ev-000170` | evidence.record | 自写脚本解包 zstd@0x35936 得 48,215,523 字节，stage1_main.exe 13,345,280 字节 |
| `ev-000171` | evidence.record | 自写脚本定位启动器逻辑字符串：Run 键、互斥体、settings.json、IPC、shutdown.exe |
| `ref:c84d652066` | 动态分析平台 | 动态引爆：pid 5464 解包到 onefile_5464_*，pid 8044 创建，19:06:19 写入 Run\DragonCoreAssistant，无网络事件 |
| `telemetry:668f0024` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 133 条；ETW 短命进程事件 2 条；已过滤工具/系统噪声 25 条 |
| `etw:668f0024:5464` | 进程事件监控 | 短命进程事件：668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f.exe（pid 5464；MD5=4C304C7ECAB854D96A7580BF115C804D,SHA256=668F0024636AE707F29ECFD3E7A20C1E0DDD03A90A52C0D16DCB6F73CFA4840F,IMPHASH=B7DC6FBD2A902B70212DDD0FC7F1496C） |
| `etw:668f0024:8044` | 进程事件监控 | 短命进程事件：668f0024636ae707f29ecfd3e7a20c1e0ddd03a90a52c0d16dcb6f73cfa4840f.exe（pid 8044；MD5=4C304C7ECAB854D96A7580BF115C804D,SHA256=668F0024636AE707F29ECFD3E7A20C1E0DDD03A90A52C0D16DCB6F73CFA4840F,IMPHASH=B7DC6FBD2A902B70212DDD0FC7F1496C） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
