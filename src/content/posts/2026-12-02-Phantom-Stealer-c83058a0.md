---
title: "恶意样本分析：Phantom Stealer（PE · exe · c83058a0）"
listTitle: "Phantom Stealer · c83058a0"
published: 2026-12-02
draft: false
description: "恶意（置信度高）：Phantom Stealer · stealer/spyware · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Phantom Stealer", "stealer", "spyware", "PE"]
family: "Phantom Stealer"
behaviors: ["stealer", "spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Phantom Stealer** · 置信度 **高**
> 
> 别名：PhantomStealer4、Phantom Stealer 4、Phantom
> 
> 样本是已配置的 Phantom Stealer 4.x 窃密载荷（.NET，程序集 PhantomStealer4）。静态侧可从 Config 类的静态构造函数与解密函数完整还原被 AES 加密的 FTP 回传配置；动态侧在隔离环境中真实启动样本进程，观测到其解析 ftp[.]quebradaputique[.]cl 并反复连接 TCP/21，同时内存中生成包含用户名、计算机名、系统语言与 CPU 型号的主机指纹串，证实窃密与回传链路真实运行。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Phantom Stealer** · 别名 PhantomStealer4、Phantom Stealer 4、Phantom |
| 置信度 | **高** |
| 行为类 | stealer · spyware |
| 难度 | medium |
| 首次出现 | 2026-12-02 06:40:31 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置配置</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">外联FTP回传</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器凭据</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">记录键盘与剪贴板</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">定时截取屏幕</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491` |
| MD5 | _未记录_ |
| 大小 | 2,007,040 字节（1.9 MB） |
| 类型 | PE · `exe` |
| IMPHASH | _未计算_ |
| TLSH | `T16495CF5623F40268F2FFA674D9B20A15CA72F8079A71E74F0AC4549E0E73B90DD25B63` |
| 编译时间 | 2026-11-25 08:53:15 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.48（`.text`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 解密内置配置

`T1140` · 置信度 **高** · 静态

程序在启动阶段调用配置解密逻辑，将静态构造函数中保存的三段 Base64 密文用硬编码的 256 位主密钥与 IV 做 AES-CBC 解密，得到 FTP 主机、账号与口令，并据此启用回传链路。

> **证据**：Config..cctor @RVA 0xa120（三段 Base64 密文字符串）；DecryptConfig @RVA 0xba18；AesDecrypt @RVA 0xbb0c（Aes.Create, Mode=CBC, Padding=PKCS7）；Decrypt..cctor @RVA 0xbd10 提供 MasterKey/MasterIV/MasterSalt。
> 
> **来源**：`ev-000019` · `ev-000018` · `ref:30c0a1c121` · `ref:d508216fba`

### 2. 外联FTP回传

`T1071.002` · 置信度 **高** · 动态

样本进程解析攻击者控制的 FTP 域名并主动连接 21 端口，在运行窗口内以约 35 秒间隔重复建链，符合窃密数据分包上传的重试行为。

> **证据**：动态遥测：PID 1416 在启动后约 26 秒发起 DNS 查询 ftp[.]quebradaputique[.]cl（解析结果 192.0.2[.]123）；网络模拟日志记录该进程于 00:39:57、00:40:03、00:40:38、00:41:14 四次连接 192.0.2[.]123:21，FTP 会话反复打开/关闭。
> 
> **来源**：`ev-000020` · `ref:97e6035d16` · `ref:5c56c8c36d`

### 3. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

内置 Chromium/Gecko 凭据、Cookie 与信用卡恢复组件，遍历主流浏览器用户数据目录，读取登录密码、会话 Cookie 及带 CVV 的银行卡记录，并整理为 HTML/文本报告。

> **证据**：类型 Passwords/Cookies/CreditCard/ChromiumRecovery/GeckoRecovery；方法 GetValidCookies、GetAllCreditCards、GetCreditCardsWithCVV、RecoverCookiesFromProfile；字符串含 Chrome/Edge/Brave/Firefox/Thunderbird 路径与 'passwords.json'、'cookies.json'；配置 Password/Cookies/CreditCard=1。
> 
> **来源**：`ev-000018` · `ev-000016` · `ref:0a95149a46` · `ref:1146a96258`

### 4. 记录键盘与剪贴板

`T1056.001` · 置信度 **高** · 静态

安装低级键盘钩子持续记录按键，并启动剪贴板监控线程捕获复制内容，按键日志与剪贴板日志可分别通过 FTP 等通道外送。

> **证据**：类型 Keylogger/ClipLogger/Clipper；方法 RunKeylogger、CaptureKeylogger、ClipboardMonitor、ClipBoardLogger、ClipperLoop；原生 API LowLevelKeyboardProc、OpenClipboard/GetClipboardData；配置 Keylogger=1、Clipboard=1。
> 
> **来源**：`ev-000018` · `ev-000016` · `ref:0a95149a46`

### 5. 定时截取屏幕

`T1113` · 置信度 **高** · 静态

按配置周期抓取全屏截图并保存，随后通过已启用的回传通道发送截图文件。

> **证据**：类型 Screenshot；方法 CaptureFullScreen、CaptureAndSendScreenshot、RunScreenShot、SendScreenShotFtp；配置 ScreenshotCheckBox=1。
> 
> **来源**：`ev-000018` · `ev-000016` · `ref:0a95149a46`

### 6. 采集主机指纹

`T1082` · 置信度 **高** · 动态

运行期收集用户名、计算机名、系统语言、CPU 型号、内网/公网 IP 与杀毒软件信息，拼接为带互斥体标识的主机指纹串，供回传报告标识受害者。

> **证据**：类型 SystemInfo/Utils；方法 GetLocalIp/GetPublicIpAsync（api[.]ipify[.]org、icanhazip[.]com）；进程内存转储中可见 '5ZUUGV91LMAFT11D81DY-<用户名>-<计算机名>-<系统语言>-12th Gen Intel(R) Core(TM) i5...' 指纹串。
> 
> **来源**：`ev-000020` · `ref:226ca9b267` · `ev-000016`

### 7. 加载内嵌提取器

`T1027.009` · 置信度 **中** · 静态

在需要抓取浏览器 Cookie 时，从程序集资源中取出内嵌的 64 位 PE 提取器，并通过自带的内存加载/进程注入组件在宿主进程中执行，以绕过浏览器对 Cookie 库的加密保护。

> **证据**：ManifestResource 'chromelevator.exe'（RVA 0x87e1c，1,452,544 字节，sha256 e857298fd2f8d1c7d48780769433f33e7b3ceaae5ea5a74c13ce8c10bcc7b690，x64 控制台 PE）；类型 RunPE/SharpInjector；字符串 '[ChromiumCookieRecovery] ... Running via RunPE'、'all -k --output-path'。
> 
> **来源**：`ev-000018` · `ref:3f4b1a89d4` · `ref:0a95149a46`

### 8. 内置EDR对抗

`T1562.001` · 置信度 **中** · 静态

代码内置反分析开关：检测调试器、虚拟机、分析工具进程、可疑机器 GUID/用户名/计算机名/IP，并具备关闭 Windows Defender、任务管理器、运行对话框与命令行的实现；本次配置中这些开关均为 0，未观察到执行。

> **证据**：类型 AntiAnalysis/WindowDefender/DisableTaskManager；检测字符串 SbieDll、processhacker、wireshark、x64dbg、ida、fakenet 等；方法 DisableWindowsDefender、DisableTaskMgr、DisableCmd、WindowsDefenderException；配置 AntiAnalysis/WinDef/TaskMgr/Cmd/Run=0。
> 
> **来源**：`ev-000018` · `ev-000016` · `ref:7046d5f46d`

### 9. 预留勒索模块

`T1486` · 置信度 **中** · 静态

程序包含完整勒索模块（AES-GCM 加密文件、.phantom 扩展名、赎金信生成与 FTP 上传密钥），但本次构建的勒索开关为 0，运行窗口内未产生加密文件或勒索信。

> **证据**：类型 Ransomware；方法 RunRansomware @RVA 0x133a0、EncryptFileAsync、ShowRansomNote、UploadKeyToFtpAsync；字符串 '.phantom'、'RANSOM_NOTE.txt'、'=== RANSOMWARE DECRYPTION KEYS ==='；配置 RansomCheckBox=0。
> 
> **来源**：`ev-000019` · `ev-000016` · `ref:0a95149a46`

### 10. 安装启动项

`T1547.001` · 置信度 **中** · 静态

安装逻辑会把可执行文件复制到 %APPDATA% 并在注册表 Run 键写入启动项；本次配置关闭自动启动，动态窗口未观察到该路径的文件创建或 Run 键新增。

> **证据**：Startup.Install @RVA 0x16150：复制自身到 %APPDATA%\<文件名>，打开 SOFTWARE\Microsoft\Windows\CurrentVersion\Run 并写入 StartupName；配置 AutoRunCheckBox=0，遥测 Run 键无新增。
> 
> **来源**：`ev-000021` · `ref:feb03d5560` · `ref:5c56c8c36d`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `ftp://ftp[.]quebradaputique[.]cl:21` | 21 | exfil | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `5ZUUGV91LMAFT11D81DY`（高置信）

**落地路径**

- `%APPDATA%\<sample_filename>.exe`（上下文）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `ftp[.]quebradaputique[.]cl` | 是 | 静态 |
| `c2_port` | `21` | 是 | 静态 |
| `ftp_user` | `Admin@quebradaputique[.]cl` | 是 | 静态 |
| `ftp_password` | `NewPass#2024` | 是 | 静态 |
| `mutex` | `5ZUUGV91LMAFT11D81DY` | 是 | 静态 |
| `install_path` | `%APPDATA%\<sample_filename>.exe` | 否 | 静态 |
| `version` | `v4.0.0` | 否 | 静态 |
| `encryption_algo` | `AES-256-CBC/PKCS7（内置换传配置）；勒索模块使用 AES-GCM` | 是 | 静态 |
| `feature_flags` | `Keylogger/Clipboard/Screenshot/Passwords/Cookies/CreditCard/FTP=1；AntiAnalysis/AutoRun/Ransom/FileGrabber/BrowserWallet/DesktopWallet/Clipper/WindowsDefender/TaskMgr/Melt=0` | 是 | 静态 |
| `exfil_channels` | `FTP（唯一已配置；Telegram/Discord/SMTP 字段为空）` | 是 | 静态 |
| `ransom_extension` | `.phantom（勒索模块存在但本次配置禁用）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `ftp://ftp[.]quebradaputique[.]cl:21`（端口 21）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：`%APPDATA%\<sample_filename>.exe` 属受影响/环境路径，仅作排查上下文；结合文件时间与进程树确认是否被利用。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `5ZUUGV91LMAFT11D81DY` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能因为样本内含 Ransomware 类、.phantom 扩展名和赎金信模板就认定本次执行了文件加密：配置中 RansomCheckBox=0，动态窗口内未产生勒索信或加密文件。
- 不能仅凭内嵌 chromelevator.exe 与 RunPE 代码就断言本次发生了进程注入：内存扫描显示未植入 PE/shellcode，提取器可能未实际运行或已退出。
- 不能把 ftp[.]quebradaputique[.]cl 描述为已成功完成上传：仅观测到 DNS 解析与 TCP/21 连接，未捕获完整登录与文件传输会话。
- 不能把注册表 RASAPI32 tracing 写入当作持久化：该写入由系统 RAS API 触发，遥测中未见 Run 键、服务或计划任务的恶意变更。
- 不能把该样本归类为通用木马、下载器或勒索软件：它是具名的 Phantom Stealer 4.x 窃密载荷，本次启用的核心能力是浏览器凭据/Cookie/银行卡窃取与键盘、剪贴板、截屏监控。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱仅捕获到 DNS 解析与 TCP/21 连接，网络模拟环境未记录完整的 FTP 登录/上传请求响应，因此 C2 会话内容按保守标准记为静态恢复、待动态确认。
2. FTP 主机、账号与口令是通过静态复现样本自身的 AES-CBC 解密逻辑恢复的，并非从进程内存直接读取；内存转储未命中明文凭据。
3. 反分析、Defender 关闭、启动项与勒索等代码路径存在，但本次配置开关均为 0，未在动态窗口观察到执行；相关条目只能作为能力证据，不能作为已发生行为。
4. 内嵌 chromelevator.exe 依据清单资源与 RunPE 调用链识别，内存扫描未见植入 PE/shellcode，尚不能确认其实际加载执行。
5. 动态观测窗口约两分钟，未捕获到完整的窃密数据打包与成功上传；样本可能因运行环境中缺少浏览器数据而提前结束。
6. 样本为 .NET 单体可执行文件，单一可执行段熵值 7.48 属 .NET 元数据/资源正常表现，不能用传统加壳阈值直接判定加壳。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希计算 | sha256=c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491，大小 2,007,040 字节 |
| `ev-000002` | 熵分析 | .text 段熵 7.478，为 .NET 单体映像 |
| `ev-000003` | 静态分诊 | 单段 PE、无导入、熵高，加壳可能性 0.6（.NET 元数据导致的表象） |
| `ev-000016` | 字符串扫描 | ASCII 6023 条 / UTF-16 2679 条；含 Phantom Stealer、RANSOM_NOTE、KL_、CL_、钱包与浏览器路径等 |
| `ev-000017` | 密码学常量 | 检测到 MD5 初始化常量；与配置 AES-CBC 解密无冲突 |
| `ev-000018` | 元数据解析脚本 | .NET 程序集 Phantom_98765ccc7a60，命名空间 PhantomStealer4，416 类型/1748 方法，内嵌 chromelevator.exe |
| `ev-000019` | 配置解密脚本 | AES-256-CBC 解密得到 ftp[.]quebradaputique[.]cl:21 / Admin@quebradaputique[.]cl / NewPass#2024，互斥体与功能开关 |
| `ev-000020` | 动态产物提取脚本 | 样本进程 PID 1416 创建、DNS 查询 ftp[.]quebradaputique[.]cl、四次 TCP/21 连接、内存主机指纹串 |
| `ev-000021` | 启动逻辑脚本 | Startup.Install 复制到 %APPDATA% 并写 Run 键；配置关闭，动态未观察到 |
| `ref:f81352cd80` | 动态沙箱 | 一键引爆时间线：回滚→投放→观测→定点转储→全扫→打包回滚完成，PID 1416 被转储 |
| `ref:97e6035d16` | 网络模拟日志 | 样本进程四次连接 192.0.2[.]123:21，FTP 会话打开/关闭 |
| `ref:5c56c8c36d` | 主机遥测 | 监控组件 事件：进程创建、DNS 查询 ftp[.]quebradaputique[.]cl、RASAPI32 注册表写入；无 Run 键/服务变更 |
| `ref:d508216fba` | 配置解密脚本 | 复现 DecryptConfig/AesDecrypt 的密钥与两层解密，得到 FTP 明文凭据 |
| `telemetry:c83058a0` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 147 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 31 条 |
| `etw:c83058a0:1416` | 进程事件监控 | 短命进程事件：c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491.exe（pid 1416；MD5=AFB81382BA1A4D4161AF794984E8131A,SHA256=C83058A003675371539C138A94F3E39E1EDEB72585035B4A861107A26782B491,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
