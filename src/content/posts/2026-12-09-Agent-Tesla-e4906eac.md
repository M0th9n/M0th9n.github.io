---
title: "恶意样本分析：Agent Tesla（PE · exe · e4906eac）"
listTitle: "Agent Tesla · e4906eac"
published: 2026-12-09
draft: false
description: "恶意（置信度中）：Agent Tesla · stealer/loader/injector · 难度 hard · 纯静态分析"
tags: ["Agent Tesla", "stealer", "loader", "injector", "PE"]
family: "Agent Tesla"
behaviors: ["stealer", "loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Agent Tesla**（存疑） · 置信度 **中**
> 
> 别名：AgentTesla、OriginLogger
> 
> 样本是一个 64 位 DLL，导出 203 个与 secur32/SSPI 同名的函数并把调用转发到被改名的真实 secur32；DllMain 在宿主导入表中定位 KERNEL32!ExitProcess 并覆盖其 IAT 指针，宿主退出时执行内置载荷。载荷区经 ChaCha20 变体解密后得到两个 x86/x64 RunPE/DllMain 代理 DLL、一个 .NET 窃密组件（浏览器/FTP/邮件/VPN 凭据、Windows 凭据库、键盘记录、截屏）、一个带 OPSWAT EV 签名的内核驱动（按 PID 结束进程）以及一份 562 条安全产品进程名单。解密与载荷结构均在本地指令级仿真/解析中直接得到，结论依据自证事实。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Agent Tesla** · 别名 AgentTesla、OriginLogger · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer · loader · injector |
| 难度 | hard |
| 首次出现 | 2026-12-06 20:03:15 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/e4906eac2820dba87444ce4b32d531e54a7f7986f0b2ab742138f9db7191eeb8/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪造 secur32 代理</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">劫持退出流程触发</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1546</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">解密内置载荷</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内存加载注入模块</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">投递 BYOVD 驱动</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1068</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `e4906eac2820dba87444ce4b32d531e54a7f7986f0b2ab742138f9db7191eeb8` |
| MD5 | _未记录_ |
| 大小 | 6,343,680 字节（6.0 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `c9e05320d7ddae92216dcb10fabe53a8` |
| TLSH | `T1C156CBDDA73E167EF3972823343192D380B05E033B9CE23125C88D05B59D76E9697A9E` |
| 编译时间 | 2026-12-01 06:08:43 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.31（`.rdata`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. 伪造 secur32 代理

`T1574.001` · 置信度 **高** · 静态

DLL 导出 203 个与 secur32/SSPI 同名的函数（AcceptSecurityContext、AcquireCredentialsHandle*、Lsa* 等），内部以 SecGen_/SSPICLI. 前缀实现转发，把真实调用指向被改名的 orig\secur32_orig_real.dll，用于 DLL 侧载/劫持宿主安全调用。

> **证据**：pe_parse 显示 203 个导出；.rdata 0x149680 处 UTF-16 字符串 orig\secur32_orig_real.dll；导出桩位于 .text 0x2550 起
> 
> **来源**：`ref:ff6c7a85c9` · `ref:0e496589a1` · `ref:5f2817c1e5`

### 2. 劫持退出流程触发

`T1546` · 置信度 **高** · 静态

DllMain 在 DLL_PROCESS_ATTACH 遍历宿主导入表，匹配 KERNEL32.dll!ExitProcess 的 IAT 指针，VirtualProtect 改写为内部函数 0x1960；宿主退出时该钩子解析 winhttp.dll 相关导出并执行内置载荷，然后调用原始 ExitProcess。

> **证据**：rva 0x1a50 DllMain：0x1af0 比较 KERNEL32.dll、0x1b28 比较 ExitProcess、0x1b93 写入 0x1960；0x1960 钩子调用 0x13e0
> 
> **来源**：`ref:00320d91ef` · `ref:82b01d2947` · `ref:df39245b1c`

### 3. 解密内置载荷

`T1140` · 置信度 **高** · 静态

运行期由 0x129110 校验 GEK1 头，使用 .rdata 三张表按 key[i]=A^B^C^((i*0x2f+0x3d)&0xff) 派生 16 字节密钥，以 12 字节 nonce 执行 20 轮 ChaCha 变体解密；解出 4 个 PE 与 1 个 KLT1 配置块。

> **证据**：0x129110 校验 47 45 4b 31/32/33；0x129220 起密钥派生；0x1292b7 调用 0x125620（ChaCha 块函数 0x1258f0，0x125911 设 10 次双轮）
> 
> **来源**：`ref:5968497b3c` · `ref:a95f95bd70` · `ev-000022`

### 4. 内存加载注入模块

`T1055.012` · 置信度 **高** · 静态

解密出的 x64/x86 DLL 导出 LabClrRunPeFromMemory 与 LabClrTripDllMainProxy，具备从内存加载 PE 并代理 DllMain 的能力，属 RunPE/进程注入组件（文件名线索 LabClrTripHost64.dll / LabClrTripHost32.dll）。

> **证据**：dec/rdata_16b5f0.bin 导出 LabClrRunPeFromMemory/LabClrTripDllMainProxy；dec/rdata_14cfe0.bin 另有 stdcall 别名；两文件字符串含 LabClrTripHost64/32.dll
> 
> **来源**：`ref:6a58df5a75` · `ev-000022`

### 5. 投递 BYOVD 驱动

`T1068` · 置信度 **高** · 静态

解密出内嵌 x64 内核驱动（PDB LibWasys.pdb，设备 \Device\Wasys / \DosDevices\WasysControl），其 Authenticode 签名链为 OPSWAT, Inc.（DigiCert EV）；导入 PsLookupProcessByProcessId、ZwAssignProcessToJobObject、ZwTerminateJobObject、ZwSetInformationFile、ZwDeviceIoControlFile 等，具备按 PID 结束进程与文件操作能力，属 BYOVD 结束安全软件。

> **证据**：dec/rsrc_store.bin：导入 ntoskrnl 52 个函数；0x14f0 \DosDevices\WasysControl，0x1530 \Device\Wasys；签名主体 OPSWAT, Inc.，时间戳 2022
> 
> **来源**：`ref:c76c71318b` · `ref:1fb071ae90` · `ref:cf4ded5f2b` · `ref:a1eec8fa08`

### 6. 预置杀软进程名单

`T1562.001` · 置信度 **高** · 静态

KLT1 配置含 562 条安全产品进程名（360、Acronis、Windows Defender、Avast/AVG、Kaspersky、CrowdStrike、SentinelOne、Elastic、McAfee、Sophos、Symantec 等），与内核驱动配合用于结束/规避安全软件。

> **证据**：LOCALE_BASE.MANIFEST 解密后 magic KLT1，条目数 0x232=562；示例 360AdvToolExecutor.exe、acronisagent.exe、MsMpEng.exe、avp.exe、CSFalconService.exe
> 
> **来源**：`ref:d44b80f1b9` · `ev-000023`

### 7. 窃取浏览器邮件口令

`T1555.003` · 置信度 **高** · 静态

.NET 组件枚举 Chromium/Gecko 系浏览器与 FTP/邮件/VPN 客户端，读取 Login Data、Cookies、signons3.txt、FileZilla recentservers.xml、WinSCP 会话、Outlook/Thunderbird/Eudora/IncrediMail/PocoMail 配置及 OpenVPN/NordVPN/Private Internet Access 配置，恢复账号口令。

> **证据**：dec/rsrc_cache.bin UTF-16 字符串：ChromiumBrowserList、MozillaBrowserList、Login Data、\FileZilla\recentservers.xml、Software\Martin Prikryl\WinSCP 2\Sessions、Accounts_、Recovered!
> 
> **来源**：`ref:1eaf92c3d4` · `ref:8de96069e6` · `ref:6f6e88612c`

### 8. 读取 Windows 凭据库

`T1555.004` · 置信度 **高** · 静态

.NET 组件通过 vaultcli.dll 的 VaultEnumerateVaults / VaultOpenVault / VaultEnumerateItems / VaultGetItem(_WIN8) 读取 Windows 凭据管理器（Web/域/证书凭据），并访问 %APPDATA%\Microsoft\Credentials 与 Protect 目录。

> **证据**：dec/rsrc_cache.bin 字符串：VaultEnumerateVaults、VaultGetItem_WIN8、passwordVaultPtr、vaultcli.dll、\Microsoft\Credentials\、Windows Web Password Credential
> 
> **来源**：`ref:8de96069e6` · `ref:620cd51d93`

### 9. 键盘记录与定时截屏

`T1056.001` · 置信度 **高** · 静态

组件配置含 KeyloggerInterval、ScreenInterval、KeylogText，并使用 {ENTER}/{TAB}/{CAPSLOCK}/{ALT+F4} 等键名标记，具备键盘记录与定时屏幕捕获能力；同时读取剪贴板（Clipboard/Copied Text）。

> **证据**：dec/rsrc_cache.bin：KeyloggerInterval、ScreenInterval、KeylogText、Clipboard、{CAPSLOCK}、{KEYDOWN}、<br><hr>Copied Text:
> 
> **来源**：`ref:8de96069e6` · `ref:dc11b407e1`

### 10. Telegram 外传数据

`T1567.002` · 置信度 **高** · 静态

窃密组件以硬编码 hxxps://api[.]telegram[.]org/bot<token>/ 与 chat_id 7993986459 作为回传通道，使用伪装为 Firefox 99 的 User-Agent 与 multipart/form-data 上传日志（含系统信息、凭据、键盘记录与截屏）。

> **证据**：dec/rsrc_cache.bin 偏移 211232（UTF-16）：hxxps://api[.]telegram[.]org/bot8844161022:AAHz.../；偏移 211053 User-Agent；另有 7993986459 与 Content-Disposition: form-data
> 
> **来源**：`ev-000021` · `ref:1eaf92c3d4` · `ref:8de96069e6`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| telegram | `hxxps://api[.]telegram[.]org/bot8844161022:AAHz…/` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%SystemRoot%\System32\sSystem.dll（由 "%s\%sSystem.dll" + GetSystemDirectory 拼接的伴随模块路径）`（高置信）
- `orig\secur32_orig_real.dll（真实 secur32 被改名后的转发目标路径）`（高置信）
- `%TEMP%\<随机>.tmp（GetTempPathA + GetTempFileNameA 生成的临时载荷文件，运行后删除）`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]telegram[.]org` | 是 | 静态 |
| `telegram_bot_token` | `8844161022:AAHz…` | 是 | 静态 |
| `telegram_chat_id` | `7993986459` | 是 | 静态 |
| `encryption_algo` | `ChaCha20（20 轮）变体；16 字节派生密钥 + 12 字节 nonce；容器 magic GEK1` | 是 | 静态 |
| `kill_list_count` | `562` | 否 | 静态 |
| `driver_device` | `\Device\Wasys / \DosDevices\WasysControl` | 否 | 静态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:99.0) Gecko/20100101 Firefox/99.0` | 否 | 静态 |
| `proxy_target` | `orig\secur32_orig_real.dll` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://api[.]telegram[.]org/bot8844161022:AAHz…/`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%SystemRoot%\System32\sSystem.dll（由 "%s\%sSystem.dll" + GetSystemDirectory 拼接的伴随模块路径）`、`orig\secur32_orig_real.dll（真实 secur32 被改名后的转发目标路径）`、`%TEMP%\<随机>.tmp（GetTempPathA + GetTempFileNameA 生成的临时载荷文件，运行后删除）` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能因为 KLT1 名单里出现 anti_ransomware.exe 等字样就判定为勒索/擦除软件；样本未观察到文件加密或磁盘破坏行为，该字符串只是被针对的进程名。
- 不能声称已成功外联 Telegram：本次为纯静态/指令级仿真，未取得任何请求/响应或网络会话，C2 仅静态恢复。
- 不能把 203 个 secur32 导出当作实现了 SSPI/LSA 功能；它们是转发代理，且未见注入 lsass 的证据。
- 不能断言内核驱动已在目标系统加载并结束进程：驱动仅被静态提取与解析，未做运行验证。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 是（stage2 `64b097badac76d7e348c2bb1ed71e3e0039db9433be0b78b2d5c5b44913478e2`） |

**未复现原因**：缺少伴随文件或运行依赖。

**局限与待验证**

1. 未运行样本主流程，未取得文件、注册表、服务或网络等运行时行为。
2. 依赖 sSystem.dll 缺失（companion_missing），宿主侧加载链无法在本次环境完成。
3. Telegram C2 与 chat_id 为静态提取，无成功会话，pending_dynamic_verify=true。
4. 内嵌驱动的签名证书链存在（OPSWAT EV），但未验证其在目标系统上的加载与签名策略结果。
5. 家族归属仅基于内嵌 .NET 组件的窃密特征，外层加载器/驱动与窃密组件不同源，family.uncertain=true。
6. KLT1 名单为静态解析，未能确认驱动实际按名单结束进程。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=e4906eac...；md5=467f2cd3fae0664e030d94041c7555b8 |
| `ev-000004` | scan.entropy | .text 熵 5.965；.rdata 熵 7.305（内嵌加密载荷） |
| `ev-000021` | 字符串提取 | dec/rsrc_cache.bin 提取到 Telegram bot URL、User-Agent 与大量凭据目标路径 |
| `ev-000022` | evidence.record | ChaCha20 变体解密结果与各阶段 PE 哈希/导出 |
| `ev-000023` | evidence.record | KLT1 562 条安全产品进程名单解析 |
| `ref:ff6c7a85c9` | PE 结构解析 | x64 DLL，203 个导出，EP 0x12d904，7 个节 |
| `ref:ec717684e4` | 导入表解析 | KERNEL32/WINHTTP/SHELL32/ADVAPI32 等 163 个导入，含 CreatePipe/GetTempFileNameA |
| `ref:00320d91ef` | disasm.function | DllMain 0x1a50 遍历导入表并定位 KERNEL32!ExitProcess |
| `ref:c76c71318b` | 导入表解析 | 内嵌驱动导入 PsLookupProcessByProcessId/ZwTerminateJobObject 等 52 个 ntoskrnl 函数 |
| `ref:d44b80f1b9` | bash/script | KLT1 配置 562 条安全产品进程名 |
| `ref:a1eec8fa08` | bash/script | 驱动 Authenticode 签名主体 OPSWAT, Inc.（DigiCert EV） |
| `dynamic_plan:e4906eac` | PE 结构解析 | 纯字节预检类型 pe_dll，建议档位 static_only |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
