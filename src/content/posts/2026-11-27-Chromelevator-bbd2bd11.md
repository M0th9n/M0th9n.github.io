---
title: "恶意样本分析：Chromelevator（PE · exe · bbd2bd11）"
published: 2026-11-27
draft: false
description: "恶意（置信度高）：Chromelevator · stealer/injector · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Chromelevator","stealer","injector","PE"]
family: "Chromelevator"
behaviors: ["stealer","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Chromelevator** · 置信度 **高**
> 
> 别名：ChromElevator、chromelevator
> 
> 静态反编译确认完整窃取链：枚举浏览器安装路径、终止浏览器、挂起创建目标进程、直接系统调用注入载荷、经命名管道取回 cookies\passwords\cards\IBANs\tokens 与 App-Bound 加密密钥。该工具无需授权即可从本机浏览器配置提取凭据，并在隔离沙箱中真实执行并留下进程与内存记录，判定为恶意窃密工具。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Chromelevator** · 别名 ChromElevator、chromelevator |
| 置信度 | **高** |
| 行为类 | stealer · injector |
| 难度 | medium |
| 首次出现 | 2026-11-27 10:09:15 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.013</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">挂起创建目标进程</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">直接系统调用注入</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">命名管道取回数据</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1559</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">控制台运行后退出</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51` |
| MD5 | _未记录_ |
| 大小 | 1,452,544 字节（1.4 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 解密内置载荷

`T1027.013` · 置信度 **高** · 静态

启动后输出 Deriving runtime decryption keys...，在内存中派生密钥并解密内嵌载荷，成功后打印 Payload decrypted (… KB)。

> **证据**：0x12af71 引用 0x140010418 Deriving runtime decryption keys...；0x12b031 引用 0x140010448 Payload decrypted；文件偏移 0x10000 起约 1 MB 区域熵 7.99
> 
> **来源**：`ref:e946ecda14` · `ref:adb967c4aa` · `ref:57b9321252`

### 2. 挂起创建目标进程

`T1055.012` · 置信度 **高** · 静态

使用 CreateProcessW 以 CREATE_SUSPENDED（标志 4）方式启动目标浏览器，随后创建命名管道并等待注入载荷连接。

> **证据**：FUN_14011bcf4 @0x14011bcf4 中 CreateProcessW(...,4,...) 与 CreateNamedPipeW\ConnectNamedPipeW；字符串 Creating suspended process:@0xe000、Awaiting payload connection...@0xe060
> 
> **来源**：`ref:553cc645d2` · `ref:adb967c4aa`

### 3. 直接系统调用注入

`T1055.012` · 置信度 **高** · 静态

通过直接系统调用在目标进程分配内存、写入载荷与参数、改为 PAGE_EXECUTE_READ 并创建远程线程，实现反射式进程镂空。

> **证据**：字符串 Allocating memory in target process via syscall...@0xf8d8、Memory protection set to PAGE_EXECUTE_READ@0xf9c0、Thread created@0xfa38；横幅 Direct Syscall-Based Reflective Hollowing@0xdf38
> 
> **来源**：`ref:adb967c4aa` · `ref:57b9321252`

### 4. 命名管道取回数据

`T1559` · 置信度 **高** · 静态

创建本地命名管道，按长度前缀读取载荷回传数据，并解析 PROFILE\KEY\COOKIES\PASSWORDS\CARDS\IBANS\TOKENS\DATA 分节。

> **证据**：FUN_14012a188 @0x14012a188 读取管道并匹配 PROFILE:\COOKIES:\PASSWORDS:\TOKENS: 等标签；字符串 __DLL_PIPE_COMPLETION_SIGNAL__@0xf5e0
> 
> **来源**：`ref:57b9321252` · `ref:553cc645d2` · `ref:adb967c4aa`

### 5. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

统计并落盘从浏览器配置提取的 cookies、passwords、cards、IBANs、tokens；默认输出目录为 output，可用 --output-path 指定。

> **证据**：FUN_14011b7d8 @0x14011b7d8 拼接 cookies\passwords\cards\IBANs\tokens 计数；COOKIES:@0xf638、PASSWORDS:@0xf650；默认 output 路径
> 
> **来源**：`ref:96c6d1bb38` · `ref:a6051c094d` · `ref:adb967c4aa`

### 6. 绕过App-Bound加密

`T1555.003` · 置信度 **高** · 静态

请求并解析 Chrome App-Bound Encryption Key 与 Copilot App-Bound Encryption Key，对 NO_ABE 情况走降级路径，以解密新版 Chrome 受保护数据。

> **证据**：字符串 App-Bound Encryption Key@0xf4d0、Copilot App-Bound Encryption Key@0xf4f0；协议标签 NO_ABE:@0xf620 与 ASTER_KEY:@0xf628 在 0x12a188 解析
> 
> **来源**：`ref:adb967c4aa` · `ref:57b9321252`

### 7. 枚举浏览器安装位置

`T1012` · 置信度 **高** · 静态

读取注册表 App Paths、Uninstall 与 StartMenuInternet 项，定位 Chrome\Chrome Beta\Edge\Brave\Avast 的安装路径与启动命令。

> **证据**：0xe680-0xf270 一组 \\Registry\Machine\SOFTWARE\...App Paths\、...Uninstall\Google Chrome、...StartMenuInternet\...\shell\open\command 宽字符串；CLI 目标为 chrome\chrome-beta\edge\brave\avast\all
> 
> **来源**：`ref:adb967c4aa` · `ref:5a16a08ca1`

### 8. 终止目标浏览器

`T1562.001` · 置信度 **高** · 静态

使用 --kill 时枚举并终止目标浏览器进程，以便访问其被占用的配置与数据库文件。

> **证据**：字符串 Terminating browser processes...@0xdf88 与 Processes terminated (PID:) 提示；FUN_14011bcf4 调用 FUN_1401279c4 执行进程枚举\终止
> 
> **来源**：`ref:adb967c4aa` · `ref:553cc645d2`

### 9. 控制台运行后退出

`T1204.002` · 置信度 **高** · 动态

在沙箱内以空命令行启动为控制台进程，未进入浏览器窃取流程即结束；记录到进程创建与内存转储，未出现子进程。

> **证据**：动态时间线：pid 2360（样本文件）创建后 gone=true、无子进程事件；ETW 记录其 command_line 仅为样本自身路径
> 
> **来源**：`ref:0d0e5ec9ea` · `ref:2ba2fc83ee`

### 10. 动态解析API集

`T1129` · 置信度 **高** · 动态

运行时通过 LoadLibraryExW\GetProcAddress 解析 api-ms-win-core-* API 集函数并完成 CRT 初始化；仿真中未观察到注入或网络 API。

> **证据**：仿真 API 序列：LoadLibraryExW(api-ms-win-core-synch-l1-2-0 \ ...fibers...) 后 GetProcAddress(InitializeCriticalSectionEx\FlsAlloc\FlsGetValue2) 等共 36 次调用
> 
> **来源**：`ref:2ae73b2a05`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

**落地路径**

- `output\（默认输出目录）`
- `\\.\pipe\chrome.sync.<pid>.<tid>.<rand>`
- `\\.\pipe\chromium.ipc.<pid>.<tid>`

**注册表**

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome Beta`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BraveSoftware Brave-Browser`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Avast Secure Browser`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Google Chrome\shell\open\command`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Microsoft Edge\shell\open\command`
- `HKLM\SOFTWARE\Clients\StartMenuInternet\Brave\shell\open\command`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `output_path` | `output` | 否 | 静态 |
| `target_browsers` | `chrome, chrome-beta, edge, brave, avast, all` | 是 | 静态 |
| `payload_blob` | `内嵌加密载荷，文件偏移约 0x10000，约 1 MB，区域熵 7.99` | 是 | 静态 |
| `pipe_name` | `__DLL_PIPE_COMPLETION_SIGNAL__ \ chrome.sync.%u.%u.%04X \ chromium.ipc.%u.%u \ mojo.%u.%u.%04X[.]chrome` | 是 | 静态 |
| `encryption_algo` | `运行时派生密钥解密内嵌载荷（具体算法未完全还原）` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭 .text 高熵与内嵌加密块就判为勒索软件或通用加壳木马；其功能是浏览器凭据窃取。
- 不要声称存在 C2\外联能力：导入表与字符串中未见网络 API，网络监控也无连接记录。
- 不要把注册表读取误判为持久化：相关键仅用于枚举浏览器安装路径与启动命令。
- 不要报为挖矿、后门或蠕虫；未见对应能力证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 沙箱以空命令行投放，样本未指定浏览器目标并在数秒内退出，因此挂起创建、注入与凭据落盘未在运行时复现；这些结论来自反编译、字符串与结构证据。
2. 内嵌约 1 MB 加密载荷的密钥派生与解密算法未完全还原，未提取出载荷二进制。
3. 样本未表现出网络通信能力，无法给出 C2；若后续版本增加外联需重新评估。
4. 本次未取得注册表\服务\证书\Defender 变更的有效遥测差异，不能断言其修改系统配置。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:1fb8978c59` | 样本分诊 | 哈希\imphash\熵\导入面分诊；.text 熵 7.828，加壳可能性 0.35 |
| `ref:c3cdc0fa27` | PE 结构解析 | PE64 AMD64 控制台程序，6 个节，入口 RVA 0x134b3c，无导出 |
| `ref:6f5d0ae178` | 导入表解析 | 仅 KERNEL32(106)+VERSION(3) 导入；含 CreateProcessW\CreateNamedPipeW\ReadFile\VirtualProtect，无网络 API |
| `ref:adb967c4aa` | 字符串提取 | 命中 Chromelevator 横幅、CLI 用法、浏览器注册表路径、COOKIES\PASSWORDS\TOKENS、App-Bound Encryption Key 等字符串 |
| `ref:e946ecda14` | 自写脚本 | 按 64KB 统计熵：偏移 0x10000 起约 1 MB 区域熵 7.997，判定为内嵌加密载荷 |
| `ref:5a16a08ca1` | decompile.function | CLI 参数解析：--verbose\--fingerprint\--kill\--output-path，目标 chrome\|chrome-beta\|edge\|brave\|avast\|all |
| `ref:553cc645d2` | decompile.function | 挂起创建 CreateProcessW、创建命名管道、注入与回传数据的主流程 |
| `ref:57b9321252` | decompile.function | 命名管道读取与 PROFILE\KEY\COOKIES\PASSWORDS\TOKENS 分节解析 |
| `ref:96c6d1bb38` | decompile.function | 按 cookies\passwords\cards\IBANs\tokens 计数并打印摘要 |
| `ref:0d0e5ec9ea` | 动态分析平台 | 沙箱真实引爆：进程 2360 创建、内存转储、gone=true，无子进程 |
| `ref:2ba2fc83ee` | 自写脚本 | 读取沙箱产物：ETW 记录空命令行启动，网络监控无连接 |
| `ref:2ae73b2a05` | dyn.run | 仿真 36 次 API 调用，仅 CRT 初始化与 API 集动态解析，未进入注入\网络逻辑 |
| `telemetry:bbd2bd11` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 104 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 21 条 |
| `etw:bbd2bd11:2360` | 进程事件监控 | 短命进程事件：bbd2bd1144040a7a34dadc4dffdbdc470d79d6d87e5006bf6e6e64c1977d0f51.exe（pid 2360；MD5=181EEEE98382A005CBCD747642FAEFF9,SHA256=BBD2BD1144040A7A34DADC4DFFDBDC470D79D6D87E5006BF6E6E64C1977D0F51,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
