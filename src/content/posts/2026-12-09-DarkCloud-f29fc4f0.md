---
title: "恶意样本分析：DarkCloud（PE · exe · f29fc4f0）"
listTitle: "DarkCloud · f29fc4f0"
published: 2026-12-09
draft: false
description: "恶意（置信度高）：DarkCloud · stealer/dropper · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["DarkCloud", "stealer", "dropper", "PE"]
family: "DarkCloud"
behaviors: ["stealer", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **DarkCloud** · 置信度 **高**
> 
> 别名：DARKCLOUD V5.0、DarkCloud Stealer、DCS
> 
> 该样本为 VB6 编写的信息窃取程序：内置 Chromium/Firefox 系浏览器 Login Data、Cookies、信用卡表查询语句，读取 Outlook/Foxmail/FileZilla/WinSCP/CoreFTP/Pidgin 等客户端配置，具备键盘记录与屏幕截取调用；将窃取数据打包后按 SMTP(587/SSL) → HTTP/FTP 上传 → Telegram sendDocument 的顺序外传；并内嵌投放 UPX 压缩的 VBSQLite3.dll 与 Chrome 解密辅助程序。程序内自带 "Agent: DARKCLOUD V5.0" 家族标识。多项行为已由反编译伪代码直接确认（CDO 发信、FTP/HTTP 兜底、Telegram 文档上传），判定为恶意高置信。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **DarkCloud** · 别名 DARKCLOUD V5.0、DarkCloud Stealer、DCS |
| 置信度 | **高** |
| 行为类 | stealer · dropper |
| 难度 | medium |
| 首次出现 | 2026-12-08 16:16:27 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f29fc4f0debf6c0f630828ce6b5d20c2f995bea01fe35eb7c582df3fe6ae03f6/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器登录凭据</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">读取邮件与FTP客户端配置</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1552.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">记录键盘输入</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">截取屏幕画面</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">收集主机与网络信息</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082, T1016</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f29fc4f0debf6c0f630828ce6b5d20c2f995bea01fe35eb7c582df3fe6ae03f6` |
| MD5 | _未记录_ |
| 大小 | 495,616 字节（484.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `63188fba16188090cd2f35054eb46278` |
| TLSH | `T19CB45A43AA90602DF1A3C9F0ADB46196282A7D361BDCEC5BB3405F5939705D3ACB172F` |
| 编译时间 | 2026-11-25 07:16:43 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.88（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据，且全部静态可得。

### 1. 窃取浏览器登录凭据

`T1555.003` · 置信度 **高** · 静态

遍历 Chrome/Brave/Edge/Opera/Firefox 等浏览器用户目录，复制 Login Data/Web Data 并用 SQLite 查询 logins、credit_cards，再用 BCryptDecrypt/CryptUnprotectData 解密保存的密码与卡号。

> **证据**：SQL "SELECT origin_url, username_value, password_value FROM logins"@0x442ec 与 credit_cards 查询@0x443a4；浏览器路径 @0x49564-0x49c50；BCryptDecrypt thunk@0x4201c；CryptUnprotectData thunk@0x422b4
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e` · `ref:f78901ff4e`

### 2. 读取邮件与FTP客户端配置

`T1552.001` · 置信度 **高** · 静态

读取 Outlook 配置档注册表、Foxmail 安装/账号文件、FileZilla sitemanager.xml、WinSCP 会话、CoreFTP 站点与 Pidgin accounts.xml，提取服务器、账号和口令。

> **证据**：Software\FTPWare\COREFTP\Sites\@0x42f64；Martin Prikryl\WinSCP 2\Sessions\@0x42fa8；Application: FileZilla/Pidgin/Outlook/FoxMail @0x434b0-0x452c8；RegOpenKeyA thunk@0x41ee4
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e`

### 3. 记录键盘输入

`T1056.001` · 置信度 **中** · 静态

轮询 GetAsyncKeyState 获取按键状态，将按键数据归入 KeyData 字段随窃取结果上报。

> **证据**：GetAsyncKeyState thunk@0x42258；字符串 "KeyData"@0x425fc
> 
> **来源**：`ref:9f3cbc233e` · `ref:7b21c91103`

### 4. 截取屏幕画面

`T1113` · 置信度 **中** · 静态

调用 GetDIBits 抓取桌面位图并保存为 Screenshot 附件。

> **证据**：GetDIBits thunk@0x441e34；字符串 "Screenshot"@0x425e0
> 
> **来源**：`ref:9f3cbc233e` · `ref:7b21c91103`

### 5. 收集主机与网络信息

`T1082, T1016` · 置信度 **高** · 静态

通过 WMI 查询 Win32_OperatingSystem/Win32_Processor，读取计算机名、用户名、时区，并访问 showip[.]net 获取外网 IP，拼入上报头部。

> **证据**：Win32_OperatingSystem@0x48f3c；Win32_Processor@0x46cd8；hxxp://showip[.]net@0x46590；Computer Name/User Name/CPU 标签 @0x483ac-0x485b4
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e`

### 6. 打包暂存窃取数据

`T1560.001, T1074.001` · 置信度 **高** · 静态

把收集到的文本、截图和数据库副本放入临时目录，用 Shell.Application CopyHere 压缩为 .zip，作为邮件/上传附件。

> **证据**：".zip"@0x49304；Namespace/CopyHere@0x49340-0x49354；Temporary Directory * for @0x493d8；shell.application@0x4931c
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e`

### 7. SMTP邮件外传数据

`T1048.003` · 置信度 **高** · 静态

创建 CDO.Message 对象，配置 smtpserver、smtpserverport=587、smtpusessl、sendusername/sendpassword，附加 ZIP 后调用 send 发送到配置邮箱。

> **证据**：反编译 FUN_00474030@0x474030：CDO.Message/AddAttachment/smtpserver/smtpserverport(0x24b)/sendusername/sendpassword/send；配置调用点 FUN_004731a0@0x4731a0
> 
> **来源**：`ref:7e79f91fda` · `ref:eb14a72e60` · `ref:13f3718636`

### 8. HTTP/FTP兜底上传

`T1048.003` · 置信度 **高** · 静态

SMTP 失败后调用上传函数，构造 "Uploader?id=<id>"，以 multipart/form-data 上传文件；同时声明 FtpPutFileA/FtpCreateDirectoryA/InternetConnectA 等 FTP 上传原语。

> **证据**：反编译 FUN_00473480@0x473480 构造 "?id=" 并调用 FUN_004735f0；FtpPutFileA@0x430fc、FtpCreateDirectoryA@0x4310c、InternetConnectA@0x43190；multipart boundary 3fbd04f5-...@0x4a770
> 
> **来源**：`ref:eea434e22b` · `ref:7b21c91103`

### 9. Telegram机器人外传

`T1567` · 置信度 **高** · 静态

SMTP/上传失败后，用 Microsoft.XMLHTTP 向 hxxps://api[.]telegram[.]org/bot<token>/sendDocument?chat_id=<id>&caption=<name> 发送窃取文件。

> **证据**：反编译 FUN_00474a30@0x474a30 拼接 "hxxps://api[.]telegram[.]org/bot" 与 "/sendDocument?chat_id="/"&caption="；disasm@0x474a88 引用 0x44aae4/0x44ad18
> 
> **来源**：`ref:3d2f6ad851` · `ref:ff9b758575` · `ref:7b21c91103`

### 10. 投放SQLite组件

`T1027.009, T1105` · 置信度 **高** · 静态

在 .text 中内嵌 UPX 压缩的 VBSQLite3.dll（导出 168 个 sqlite3_* 接口），运行时释放到 C:\Users\Public\Libraries\vbsqlite3.dll 供查询浏览器数据库；另内嵌 ConsoleApplication1 控制台程序用于 Chrome User Data/EncKey 处理。

> **证据**：内嵌 PE@0x4078（UPX0/UPX1，导出 VBSQLite3.dll/sqlite3_*）；路径 "C:\Users\Public\Libraries\vbsqlite3.dll"@0x43da0；内嵌 EXE@0x2c807（PDB ConsoleApplication1，引用 Chrome User Data 与 C:\Users\Public\EncKey）
> 
> **来源**：`ref:bcc8b348f8` · `ref:bd8000b1e4` · `ref:23d31b2d78` · `ref:c60b4d3334` · `ref:22f003073e`

### 11. VBS提权解码执行

`T1059.005, T1548.002` · 置信度 **高** · 静态

生成 C:\Users\Public\strEncodedData.vbs 与 .txt，VBS 内使用 ADODB.Stream + MSXML2.DOMDocument 的 bin.base64 解码写入文件，并通过 ShellExecute "wscript.exe" /elevated runas 提请管理员执行。

> **证据**：strEncodedData.vbs@0x46790；Option Explicit@0x468a4；MSXML2.DOMDocument/bin.base64@0x46d18-0x46d38；ShellExecute wscript.exe /elevated runas@0x48084-0x48110；ADODB.Stream@0x47888
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e`

### 12. 运行后自删除

`T1070.004` · 置信度 **高** · 静态

写入 HKCU\...\RunOnce\*RD_<随机名>，以 cmd /c rd /s /q 删除自身/临时目录；* 前缀使系统执行后自动移除该 RunOnce 键，属于清理痕迹而非持久化。

> **证据**：HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_@0x4943c；@TITLE Removing@0x494dc；@RD /S /Q "@0x49514；ComSpec /C@0x494b8；RegWrite@0x4952c
> 
> **来源**：`ref:7b21c91103` · `ref:9f3cbc233e`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| smtp | `mail[.]mokasco[.]com` | 587 | exfil | 静态 | ⏳ 未观测 |
| ftp | `ftp://mail[.]mokasco[.]com` | 21 | exfil | 静态 | ⏳ 未观测 |
| telegram | `hxxps://api[.]telegram[.]org/bot<TOKEN>/sendDocument?chat_id=<CHAT_ID>` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `C:\Users\Public\Libraries\vbsqlite3.dll`（高置信）
- `C:\Users\Public\EncKey`（高置信）
- `C:\Users\Public\strEncodedData.txt`（高置信）
- `C:\Users\Public\strEncodedData.vbs`（高置信）
- `%APPDATA%\Microsoft\Windows\Templates\`（上下文）
- `%TEMP%\<随机名>.zip`（高置信）

**注册表**

- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_<随机名>`（高置信）
- `HKCU\Software\FTPWare\COREFTP\Sites\`（高置信）
- `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\`（高置信）
- `HKCU\Software\Microsoft\Office\15.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\`（高置信）
- `HKCU\Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook\9375CFF0413111d3B88A00104B2A6676\`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `mail[.]mokasco[.]com` | 是 | 静态 |
| `c2_port` | `587 (SMTP/SSL); 21 (FTP)` | 是 | 静态 |
| `smtp_user` | `e[.]bautista@mokasco[.]com` | 是 | 静态 |
| `smtp_password` | `Qz9fqIk0MlKp` | 是 | 静态 |
| `smtp_to` | `Adam[.]bkheet@mokasco[.]com` | 否 | 静态 |
| `ftp_user` | `e[.]bautista@mokasco[.]com` | 否 | 静态 |
| `ftp_password` | `Qz9fqIk0MlKp` | 否 | 静态 |
| `c2_uri` | `/Uploader?id=<id>; /sendDocument?chat_id=<id>&caption=<name>` | 否 | 静态 |
| `gate_url` | `-` | 否 | 静态 |
| `telegram_bot_token` | `-` | 否 | 静态 |
| `telegram_chat_id` | `-` | 否 | 静态 |
| `install_path` | `C:\Users\Public\Libraries\vbsqlite3.dll` | 是 | 静态 |
| `encryption_algo` | `Chromium: AES-GCM/BCrypt + DPAPI CryptUnprotectData; Firefox NSS: 3DES/AES; 传输前 ZIP 打包` | 否 | 静态 |
| `multipart_boundary` | `3fbd04f5-b1ed-4060-99b9-fca7ff59c113` | 否 | 静态 |
| `campaign_id` | `-` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `mail[.]mokasco[.]com`、`ftp://mail[.]mokasco[.]com`、`hxxps://api[.]telegram[.]org/bot<TOKEN>/sendDocument?chat_id=<CHAT_ID>`（端口 587, 21, 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\Users\Public\Libraries\vbsqlite3.dll`、`C:\Users\Public\EncKey`、`C:\Users\Public\strEncodedData.txt` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\*RD_<随机名>`、`HKCU\Software\FTPWare\COREFTP\Sites\`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为勒索软件：样本没有文件加密、扩展名改写或赎金提示逻辑，AES/BCrypt 仅用于解密浏览器保存的密码/密钥。
- 不能声称存在常规持久化：仅发现 RunOnce\*RD_ 自删除技巧，未发现 Run/RunOnce 常驻、服务安装或计划任务。
- 不能声称已实际外联或上传成功：本次为静态分析加仿真，仿真未加载 VB6 运行时、未取得任何网络/文件 API 事件。
- 不能声称 Telegram 通道已配置可用：bot token 与 chat id 在样本中为空占位；GateUrl 同样为空。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**未复现原因**：缺少伴随文件或运行依赖。

**局限与待验证**

1. 动态通道未取得行为：仿真执行 0 个 API 事件（未能加载 VB6 运行时/依赖组件），无运行期文件、注册表或网络证据；reproduced=false。
2. 全部 C2/外联与窃取行为均为静态恢复（字符串、反编译、内嵌 PE 解析），因此标 recoverability=static 且 pending_dynamic_verify=true。
3. 样本内 GateUrl、Telegram bot token、chat id 为空占位，无法确定实际启用的外传通道；SMTP/FTP 凭据已内置，但未实际发送。
4. 内嵌 VBSQLite3.dll 仅静态确认为 UPX 压缩并读取其导出表，未在本次分析中脱壳；ConsoleApplication1 的完整调用链未逐一还原。
5. 未发现互斥体、常规持久化、钱包文件窃取或蠕虫传播逻辑；这些不应写入结论。

## 证据索引

<details>
<summary>展开 20 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:13f3718636` | 样本分诊 | 哈希/熵/导入面/加壳分诊：.imphash=63188fba16188090cd2f35054eb46278，3 段，无异常，packing.score=0 |
| `ref:f819193412` | PE 结构解析 | PE32 I386 GUI，入口 RVA 0x3F2C，导入表 RVA 0x75704，资源段 0x78000 |
| `ref:f78901ff4e` | 导入表解析 | 仅导入 MSVBVM60.DLL，218 个 VB6 运行时符号 |
| `ref:9f3cbc233e` | 字符串提取 | ASCII 1334 条 / UTF-16LE 547 条；flag 命中均为字母表误报 |
| `ref:7e79f91fda` | decompile.function | FUN_00474030 @0x474030：CDO.Message 构造、smtpserver/587/SSL、AddAttachment、send |
| `ref:eb14a72e60` | decompile.function | FUN_004731a0 @0x4731a0：加载 SMTP/FTP/Telegram 配置并按失败顺序调用三路外传 |
| `ref:eea434e22b` | decompile.function | FUN_00473480 @0x473480：构造 Uploader?id= 并调用上传例程 |
| `ref:3d2f6ad851` | decompile.function | FUN_00474a30 @0x474a30：拼接 Telegram bot sendDocument 请求 |
| `ref:ff9b758575` | disasm.function | RVA 0x74a88 反汇编引用 0x44aae4(api[.]telegram[.]org/bot) 与 0x44ad18(/sendDocument?chat_id=) |
| `ref:66261737bd` | disasm.function | RVA 0x73210 反汇编显示配置字符串赋值：StrFtpUser/Pass/Server、两个邮箱、口令、mail[.]mokasco[.]com、GateUrl/StrBotToken/ChatID |
| `ref:7b21c91103` | evidence.record | 只读脚本提取：DARKCLOUD V5.0 标识、SMTP/FTP 凭据、浏览器 SQL/路径、Telegram 模板、RunOnce 自删除、两个内嵌 PE 的偏移与哈希（自述证据） |
| `ref:bcc8b348f8` | PE 结构解析 | 内嵌 PE@0x4078：I386 DLL，UPX0/UPX1 段，导出目录 RVA 0x67498 |
| `ref:bd8000b1e4` | pe.exports | 内嵌 DLL 导出名 VBSQLite3.dll，共 168 个导出（sqlite3_*/sqlite_exec 等） |
| `ref:23d31b2d78` | unpack.detect | 内嵌 VBSQLite3.dll 判定 UPX 加壳（confidence 0.9，UPX1 熵 7.92） |
| `ref:c60b4d3334` | PE 结构解析 | 内嵌 PE@0x2c807：I386 控制台 EXE，5 段，PDB=ConsoleApplication1 |
| `ref:22f003073e` | 导入表解析 | 内嵌控制台程序导入 KERNEL32/USER32/SHELL32/ole32/OLEAUT32，含 LoadLibrary/GetProcAddress/VirtualAlloc |
| `ref:60f1ec7ecf` | unpack.detect | 主样本判定未加壳（packed=false，packer=null） |
| `ref:5aa0b762aa` | dyn.run | Speakeasy 仿真：api_calls/file_access/network/registry 均为空，未取得行为（安全阴性） |
| `ref:9d99c55910` | 密码学常量识别 | 未命中 AES S-box 等静态常量；密码学能力由 API/字符串确认而非常量表 |
| `dynamic_plan:f29fc4f0` | PE 结构解析 | 纯字节预检类型 pe_exe，建议档位 static_only |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
