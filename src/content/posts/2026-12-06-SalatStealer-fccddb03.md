---
title: "恶意样本分析：SalatStealer（PE · exe · fccddb03）"
listTitle: "SalatStealer · fccddb03"
published: 2026-12-06
draft: false
description: "恶意（置信度高）：SalatStealer · stealer/rat · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["SalatStealer", "stealer", "rat", "PE"]
family: "SalatStealer"
behaviors: ["stealer", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SalatStealer** · 置信度 **高**
> 
> 别名：Salat、Salat Stealer、salat
> 
> 该样本是 Go 1.24 编译的 SalatStealer 0.28.2（x86）。静态符号/反汇编显示其具备 AES-GCM 配置解密、浏览器与加密钱包凭据窃取、键盘记录、屏幕与摄像头采集、远程命令、SOCKS5 代理和计划任务持久化能力；真实动态沙箱中观测到其启动后持续向 sa1atik[.]cn 发送 88 字节心跳，并通过 TON DNS 与 DoH 解析 C2，行为与窃密木马一致。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SalatStealer** · 别名 Salat、Salat Stealer、salat |
| 置信度 | **高** |
| 行为类 | stealer · rat |
| 难度 | medium |
| 首次出现 | 2026-12-05 16:05:22 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb/) |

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
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">回连sa1atik.cn</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">经TON DNS取C2</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">DoH隐蔽解析</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器凭据</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb` |
| MD5 | _未记录_ |
| 大小 | 12,570,112 字节（12.0 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `1aae8bf580c846f39c71c05898e57e88` |
| TLSH | `T12FC65C11FACB54F6F9036831416BB27F23315D048B28DB9BEB583B6BF877691186A305` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.64（`.reloc`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据；其中 **9** 条静态可得、**3** 条经动态分析取得。

### 1. 解密内置配置

`T1140` · 置信度 **高** · 静态

启动时以 MD5 派生密钥，通过 AES-GCM 解密内置配置块，并在 0xFADE48 处组装 3 个候选 C2 端点。

> **证据**：main.dec@0x4D3070 调用 crypto/aes.NewCipher@0x6215F0 与 crypto/cipher.NewGCM@0x53D580；main.main@0x4D5310 写入 0xFADE48/0xFADE4C/0xFADE50。
> 
> **来源**：`ev-000036` · `ref:2e279dcbd4` · `ref:599f2f0fe3`

### 2. 回连sa1atik.cn

`T1071.001` · 置信度 **高** · 动态

运行后每约 15 秒解析并访问 sa1atik[.]cn:443，发送 GET /sa1at/，请求体 88 字节，Content-Type 为 application/octet-stream，User-Agent 为 Go-http-client/1.1。

> **证据**：动态沙箱 网络监控 日志与 监控组件 DNS 记录：PID 4632 自 01:16:21 起持续请求 sa1atik[.]cn，GET /sa1at/，Content-Length: 88。
> 
> **来源**：`ev-000037` · `ref:83d535059d`

### 3. 经TON DNS取C2

`T1102` · 置信度 **高** · 动态

通过 tonapi[.]io 解析 remoteadministratortool[.]ton，并向 TON API 的 dnsresolve 方法提交 webratxaye1 记录，使用 TON 域名作为 C2 发现/更新通道。

> **证据**：动态请求 GET hxxps://tonapi[.]io/v2/dns/remoteadministratortool[.]ton/resolve 及 POST ton[.]access[.]orbs[.]network/.../runGetMethod，stack 解码为 ton\0webratxaye1。
> 
> **来源**：`ev-000037` · `ref:83d535059d`

### 4. DoH隐蔽解析

`T1071.004` · 置信度 **高** · 动态

向 dns[.]google、cloudflare-dns[.]com 和 1.1.1[.]1 的 443 端口发起 DoH/HTTP3 查询，绕过本地 DNS 日志与劫持。

> **证据**：网络监控 记录 PID 4632 对 dns[.]google、cloudflare-dns[.]com、1.1.1[.]1:443 的持续 UDP/TCP 请求；二进制内嵌三条 DoH 查询模板。
> 
> **来源**：`ev-000037` · `ev-000036`

### 5. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

枚举 Chrome/Edge/Brave/Firefox/Yandex 等浏览器，读取 Login Data、Cookies、Web Data，调用 IElevator/App-Bound 解密与 DPAPI 解主密钥后导出账号、Cookie 和自动填充数据。

> **证据**：函数 main.getChromeLogins@0x4F2CE0、main.getChromeCookies@0x4F3470、main.getGeckoLogins@0x4EAB20、main.getChromeAutofils@0x4EC040、main.GetAppBoundKey@0x4FCB50；字符串 Login Data、Local State、key4.db、nssPrivate。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057` · `ref:5e7492eeb5`

### 6. 冒充SYSTEM读DPAPI

`T1134.001` · 置信度 **高** · 静态

查找 lsass.exe，复制并模拟 SYSTEM 令牌，用于解密浏览器与系统的 DPAPI 保护数据。

> **证据**：函数 main.findLsassProcess@0x4F8D00、main.getSystemToken@0x4F9220、main.impersonateSystem@0x4F9580、main.DPAPI@0x4F96D0；字符串 failed to find LSASS process / failed to impersonate SYSTEM。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 7. 窃取钱包与Steam

`T1005` · 置信度 **高** · 静态

收集 Exodus、AtomicWallet、MetaMask、Trust Wallet、TonKeeper 等多款加密钱包数据，并解析 Steam 的 loginusers.vdf/ssfn 与 Discord、Telegram 会话文件。

> **证据**：main.getBC@0x4DE1A0、main.getSteams@0x4EF0D0、main.parseVdf@0x4EEDA0、main.getDiscord@0x4EB770；字符串 SteamTokens.txt、DiscordTokens.txt、TelegramDesktop\tdata、Jaxx/Exodus/AtomicWallet/TonKeeper。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 8. 全局键盘记录

`T1056.001` · 置信度 **高** · 静态

通过 SetWinEventHook 注册全局窗口事件钩子，记录普通键、功能键与特殊键，并结合前台窗口标题与剪贴板内容形成按键日志。

> **证据**：main.startKeylogger@0x4CA9E0、main.runKeylogger@0x4D1D30、main.keyPressCallback@0x4D16E0、main.SetWinEventHook@0x4D1430、main.specialKeyName@0x4D0BA0；字符串 [AFK] 与特殊键名表。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 9. 屏幕与摄像头采集

`T1113` · 置信度 **高** · 静态

枚举多显示器并持续截屏/推送屏幕流，同时下载 %TEMP%\ffmpeg.exe 用于摄像头和麦克风采集。

> **证据**：main.getScreen@0x4D2150、main.sendScreen@0x4D2310、main.screenStream@0x4CACF0、main.getWebcams@0x4CBB50、main.getMics@0x4CBE00；字符串 ${TEMP}\ffmpeg.exe。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 10. 远程命令与取文件

`T1059.003` · 置信度 **高** · 静态

通过 WebSocket 会话接受远程指令，执行 cmd.exe 命令、启动交互式 shell，并下载/上传文件、打包目录回传。

> **证据**：main.(*wsSess).shellCommand@0x4C9DD0、startShell@0x4CA110、execCommand@0x4C7630、main.downloadFile@0x4CAED0、main.zipFiles@0x4CCD40；字符串 cmd.exe、/PID、taskkill。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 11. 建立SOCKS5代理

`T1090` · 置信度 **高** · 静态

内置 SOCKS5 服务端与 p2p/proxy 转发逻辑，将受害主机变为可远程使用的代理节点。

> **证据**：main.p2pSocks@0x4CD7F0、main.proxySocks@0x4CDA50、main.(*socks5Conn).Serve@0x4CE340、main.(*wsSess).p2p@0x4CF4C0。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`

### 12. 计划任务持久化

`T1053.005` · 置信度 **中** · 静态

将自身复制到 %APPDATA% 下的随机目录并以 bibawinv.exe 驻留，通过 taskmaster 创建随机名计划任务，同时写入 HKCU Run 注册表实现自启动。

> **证据**：main.staticinstall@0x4DA4F0、main.newTask@0x4DB4A0、main.getRandomFolders@0x4DB1F0；字符串 bibawinv.exe、CurrentVersion\Run、Software\Microsoft\Windows\CurrentVersion。
> 
> **来源**：`ev-000036` · `ref:3d2efa9057`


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
| http | `hxxps://sa1atik[.]cn/sa1at/` | 443 | c2 | 动态 | 已观测 |
| other | `remoteadministratortool[.]ton` | 443 | c2 | 静态 | ⏳ 未观测 |
| other | `webratxaye1[.]ton` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `Global\version`（高置信）

**落地路径**

- `%APPDATA%\bibawinv.exe`（上下文）
- `%TEMP%\ffmpeg.exe`（高置信）
- `%TEMP%\chunk`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `sa1atik[.]cn` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/sa1at/` | 是 | 动态 |
| `c2_resolver` | `remoteadministratortool[.]ton; webratxaye1 记录（TON DNS）` | 否 | 静态 |
| `encryption_algo` | `AES-GCM（配置解密）；DPAPI/App-Bound Encryption（浏览器密钥）` | 否 | 静态 |
| `mutex` | `Global\version` | 否 | 静态 |
| `install_path` | `%APPDATA%\bibawinv.exe` | 否 | 静态 |
| `build_version` | `0.28.2 (x86)` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://sa1atik[.]cn/sa1at/`、`remoteadministratortool[.]ton`、`webratxaye1[.]ton`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\ffmpeg.exe`、`%TEMP%\chunk` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `Global\version` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要断言本次运行已完成浏览器凭据、钱包或会话数据的成功窃取与外传；动态只证实了 C2 心跳、DoH 与 TON DNS 解析。
- 不要将样本归类为勒索软件、挖矿程序或纯下载器；未发现文件加密、挖矿或独立 payload 投递行为。
- 不要把沙箱预置的 Defender 实时保护关闭状态归因于样本；该状态出现在运行前基线中。
- 不要断言 C2 域名或 TON 记录的真实归属与地理位置；域名解析结果来自受控沙箱的伪造 DNS。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 配置以 AES-GCM 加密，离线未还原完整明文配置；C2 与 TON 记录来自真实运行观测，静态文件中不存在 sa1atik[.]cn 明文。
2. 沙箱窗口内未观测到浏览器/钱包窃取或数据外传落地，相关能力由函数名、导入与字符串静态证据支持。
3. 未捕获完整 HTTP 响应体；C2 判定基于 网络监控 捕获的完整请求行/头部与 监控组件 DNS 解析记录。
4. host_iocs 中 %APPDATA%\bibawinv.exe 与 Global\version 为静态字符串/函数推导的候选，需人工复核。
5. 沙箱运行期间 Defender 实时保护等状态为预置基线，不能归因于样本；未观测到注册表/计划任务创建事件。

## 证据索引

<details>
<summary>展开 10 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb |
| `ref:64533050ca` | PE 结构解析 | PE32 i386，入口 RVA 0x79370，6 个节，无异常 |
| `ref:5e7492eeb5` | 导入表解析 | 仅导入 KERNEL32.DLL 44 个符号，符合 Go 静态链接特征 |
| `ref:3d2efa9057` | 字符串提取 | flag 误报实为 QUIC/HTTP3 常量；发现浏览器/钱包/Steam/Telegram 路径与 DoH 模板 |
| `ev-000036` | evidence.record | Go pclntab 函数表与内嵌字符串静态分析，确认 salat 模块与关键函数 |
| `ref:83d535059d` | 动态分析平台 | 真实沙箱引爆 PID 4632，时间线与转储产物（无子进程、0 suspicious） |
| `ev-000037` | evidence.record | 网络监控/遥测解析：sa1atik[.]cn GET /sa1at/ 心跳、TON DNS 与 DoH 解析 |
| `c2_evidence:fccddb03` | 连接证据提取 | 动态网络监控记录到 12 次到 sa1atik[.]cn:443 的连接尝试；未捕获完整会话 |
| `telemetry:fccddb03` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 235 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:fccddb03:4632` | 进程事件监控 | 短命进程事件：fccddb035e9d1d61fab8298d384da68a4e29705eaf19cbf1d2d3fd8524fe14bb.exe（pid 4632；MD5=FBD1E3B2DB5DEDF2507E06C7DEB6D57F,SHA256=FCCDDB035E9D1D61FAB8298D384DA68A4E29705EAF19CBF1D2D3FD8524FE14BB,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
