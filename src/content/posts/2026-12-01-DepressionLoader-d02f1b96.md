---
title: "恶意样本分析：DepressionLoader（PE · exe · d02f1b96）"
published: 2026-12-01
draft: false
description: "恶意（置信度中）：DepressionLoader · stealer/loader/implant · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["DepressionLoader","stealer","loader","implant","PE"]
family: "DepressionLoader"
behaviors: ["stealer","loader","implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **DepressionLoader** · 置信度 **中**
> 
> 别名：FabricGuard、DepressionDLC、SkyAntiLeak
> 
> 反编译确认样本会读取 %APPDATA%\discord\Local Storage\leveldb 并用正则提取 Discord 令牌，还会全屏截图后回传至 v1[.]critworld[.]pw:25505；动态沙箱中进程启动后主动连接该地址轮询 /fg.txt、/bans 并 POST /hb，同时通过 Telegram Bot API 上报主机名、用户名、HWID、CPU、GPU。具备凭据窃取、主机指纹采集与远程受控特征，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **DepressionLoader** · 别名 FabricGuard、DepressionDLC、SkyAntiLeak |
| 置信度 | **中** |
| 行为类 | stealer · loader · implant |
| 难度 | medium |
| 首次出现 | 2026-12-01 13:39:10 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">回连C2并心跳报到</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">上报主机指纹与硬件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">窃取Discord令牌</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">截屏并上传C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">解密Telegram会话数据</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a` |
| MD5 | _未记录_ |
| 大小 | 2,608,128 字节（2.5 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 回连C2并心跳报到

`T1071.001` · 置信度 **高** · 动态

进程启动后解析并连接 v1[.]critworld[.]pw:25505，先 GET /bans 获取封禁/授权列表，再以 3–4 秒间隔轮询 /fg.txt 接收远端指令，并 POST /hb 上报 {hwid,pc,user,start}。

> **证据**：动态：启动后约 6 秒 DNS 查询 v1[.]critworld[.]pw、TCP 25505；网络日志含 GET /bans、GET /fg.txt、POST /hb（体 hwid=77d8…、pc/username 为运行账户信息、start=1796146475）
> 
> **来源**：`ref:bb5035cab5` · `ref:1260051dd9`

### 2. 上报主机指纹与硬件

`T1082` · 置信度 **高** · 动态

采集计算机名、用户名、MachineGuid 派生 HWID、CPU ProcessorNameString、GPU DriverDesc，经 api[.]ipify[.]org / icanhazip[.]com / ipwho[.]is 获取出口 IP 与归属地后，拼接成文本通过 Telegram Bot API sendMessage 外发。

> **证据**：动态：网络日志 GET /bot8968264833:AAG…/sendMessage?chat_id=8495929916&text=…，正文含 Pc-name/Pc-user/HWID/CPU/GPU/Date；静态字符串 0x238fb1–0x238fe9（GPU/CPU/LOCATION/IP/HWID）、0x239108（SOFTWARE\DepressionLoader）
> 
> **来源**：`ref:bb5035cab5` · `ref:1260051dd9`

### 3. 窃取Discord令牌

`T1539` · 置信度 **高** · 静态

遍历 %APPDATA%\discord\Local Storage\leveldb 下 .log 文件，用 ([a-zA-Z0-9_-]{23,28}\.[a-zA-Z0-9_-]{6,7}\.[a-zA-Z0-9_-]{25,110}) 与 mfa\.[a-zA-Z0-9_-]{20,} 两个正则提取 Discord 会话令牌，并解析 id/username/avatar 存入本地多账号库。

> **证据**：FUN_1400251d0 @0x1400251d0：SHGetFolderPathW(CSIDL_APPDATA)→拼接 \discord\Local Storage\leveldb→按 .log 遍历读取→两个 token 正则；字符串 0x2395a0/0x2395e8、0x2396e0 MultiAccountStore
> 
> **来源**：`ref:62dab911bd` · `ref:1260051dd9`

### 4. 截屏并上传C2

`T1113` · 置信度 **高** · 静态

用 GetDC/BitBlt 抓取全屏，经 GDI+ 以 JPEG 编码保存为 %TEMP%\.temp\.cache\.local\.fabric\.fabricguard\Loader\screen.jpg，再 InternetConnectW 到 v1[.]critworld[.]pw:25505 发起 POST /screenshot，附带 X-USER、X-AUTH、X-PC、X-HWID 头。

> **证据**：FUN_14001b450 @0x14001b450：BitBlt→GdipSaveImageToFile(L"screen.jpg")→InternetConnectW(L"v1[.]critworld[.]pw",0x63a1)→HttpOpenRequestW(L"POST",L"/screenshot")→拼 X-USER/X-AUTH/X-PC 头
> 
> **来源**：`ref:bfd084061c`

### 5. 解密Telegram会话数据

`T1555.003` · 置信度 **中** · 静态

读取 %USERPROFILE%\Telegram Desktop\tdata 下的 key_data 与加密会话文件，使用 BCrypt PBKDF2 派生密钥、AES-CBC 解密出账号信息（keydec/infodec/infocnt 等中间态），并将账号写入 FGTG* 状态。

> **证据**：字符串 0x239af0（\Telegram Desktop\tdata）、0x239b58 keydec/infodec/infocnt、0x237560 ChainingModeCBC；导入 BCryptDeriveKeyPBKDF2/BCryptGenerateSymmetricKey/BCryptDecrypt
> 
> **来源**：`ref:1260051dd9` · `ref:9f2ea30c11`

### 6. 窃取YouTube账号信息

`T1539` · 置信度 **中** · 静态

以 --remote-debugging-port=9222 启动浏览器并注入 JS，读取 location[.]host、ytcfg.get('INNERTUBE_CONTEXT').user、canonical 链接与页面标题，提取 YouTube 用户名/头像，并可在 accounts[.]google[.]com 登录页继续取号。

> **证据**：字符串 0x239df2–0x23ac68（注入脚本 ytcfg/INNERTUBE_CONTEXT/accounts[.]google）、0x23ba10（--remote-debugging-port=9222）、0x23abc8 FGYTUSER
> 
> **来源**：`ref:1260051dd9`

### 7. 部署Minecraft加载器

`T1105` · 置信度 **高** · 静态

从远端下载 jre.zip、minecraft.zip、mods.zip 后解压安装，生成 Fabric 1.21.4 版本配置并以 javaw 启动 KnotClient，命令行带 --username、--accessToken、--uuid 等参数复用登录会话。

> **证据**：字符串 0x2384b0–0x2385f8（Downloading Java/Minecraft/mods、mods.zip）、0x237bf0 KnotClient、0x2381b0 -DFabricMcEmu、0x238320 --accessToken；动态观测到对云端 /scl/fo/… 的下载请求
> 
> **来源**：`ref:1260051dd9` · `ref:bb5035cab5`

### 8. PowerShell解压载荷

`T1059.001` · 置信度 **高** · 静态

调用 powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath ... -DestinationPath ... -Force" 解压下载包，规避 .NET 解压实现。

> **证据**：字符串 0x237940（powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive …"）、0x2378f0/0x237908（-Force / -DestinationPath）
> 
> **来源**：`ref:1260051dd9`

### 9. 注册表留存主机状态

`T1112` · 置信度 **中** · 静态

通过 RegCreateKeyExW/RegSetValueExW 在 HKCU\SOFTWARE\DepressionLoader 下写入 FGHOST、FGTILL、FGBANHWID、FGBANIP、FGBANNICK、FGPUSER/FGPUID/FGPAVA、FGDCUSER/FGDCID/FGDCAVA、FGTGUSER/FGTGID/FGTGAVA、FGYTUSER/FGYTAVA 等键值，保存封禁、授权与账号状态。

> **证据**：字符串 0x239108（SOFTWARE\DepressionLoader）、0x239148–0x239530（FGBANHWID/FGBANIP/FGBANNICK/FGHOST/FGTILL 等）、0x239858–0x2399d8（FGP*/FGDC*/FGTG*/FGYT*）；导入 RegCreateKeyExW/RegSetValueExW
> 
> **来源**：`ref:1260051dd9` · `ref:9f2ea30c11`

### 10. 启动后自删除

`T1070.004` · 置信度 **中** · 静态

以 cmd.exe /c ping -n 4 127.0.0[.]1 >nul & del /f /q "<自身路径>" 延迟删除样本文件，弱化现场留存。

> **证据**：字符串 0x2390a0（cmd.exe /c ping -n 4 127.0.0[.]1 >nul & del /f /q）
> 
> **来源**：`ref:1260051dd9`


## IOC（已去武器化）

### 网络

:::note
**已动态观测到连接**：样本实际向该目标发起 TCP 连接（短时间内多次重试）。
:::

:::caution
**真实服务器侧仍未验证**：上述连接/握手是与本地受控仿真服务完成的，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://v1[.]critworld[.]pw:25505/` | 25505 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxp://v1[.]critworld[.]pw:25505/screenshot` | 25505 | exfil | 静态 | ⏳ 未观测 |
| telegram | `hxxps://api[.]telegram[.]org/bot8968264833:AAGvJrSY…/sendMessage?chat_id=8495929916` | 443 | exfil | 动态 | 已观测 |
| http | `hxxps://api[.]ipify[.]org/` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://ipwho[.]is/` | 443 | c2 | 动态 | 已观测 |

### 主机

**落地路径**

- `%APPDATA%\discord\Local Storage\leveldb`
- `%USERPROFILE%\Telegram Desktop\tdata`
- `%TEMP%\.temp\.cache\.local\.fabric\.fabricguard\Loader\screen.jpg`
- `C:\FabricGuard\Clients\Depression`
- `C:\Users\Public`
- `%APPDATA%\.minecraft\mods`
- `%APPDATA%\.minecraft\versions\Fabric 1.21.4`
- `C:\SkyAntiLeak\loader\cache\config.dat`

**注册表**

- `HKCU\SOFTWARE\DepressionLoader`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `v1[.]critworld[.]pw` | 是 | 动态 |
| `c2_port` | `25505` | 是 | 静态 |
| `c2_uri_poll` | `/fg.txt,/bans` | 是 | 动态 |
| `c2_uri_heartbeat` | `/hb` | 是 | 动态 |
| `screenshot_uri` | `/screenshot` | 否 | 静态 |
| `telegram_bot` | `8968264833:AAGvJrSY…` | 是 | 动态 |
| `telegram_chat_id` | `8495929916` | 是 | 动态 |
| `user_agent` | `DepressionLoader/1.0` | 是 | 动态 |
| `install_path` | `C:\FabricGuard\Clients\Depression` | 是 | 静态 |
| `minecraft_version` | `Fabric 1.21.4` | 是 | 静态 |
| `encryption_algo` | `AES-CBC (BCrypt) + PBKDF2（用于 Telegram tdata / 本地配置）` | 否 | 静态 |
| `storage_files` | `config.dat, logins.dat, stats.dat, changelog.dat, tg.log` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其定性为勒索软件：未发现文件加密、勒索信或扩展名改写行为。
- 不要声称窃取了全部浏览器/系统凭据：代码与字符串显示目标是 Discord 令牌、Telegram tdata 和 YouTube 账号信息，未见通用浏览器密码库遍历。
- 不要声称已建立服务或计划任务持久化：本次未观测到服务/计划任务创建，仅有注册表状态键的静态证据。
- 不要在无客户端环境的数据上断言窃密成功：本次运行环境未安装 Discord/Telegram 客户端，令牌与 tdata 窃取仅由反编译证实。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态环境未安装 Discord/Telegram/已登录浏览器，令牌、tdata 与 YouTube 账号窃取仅由反编译和字符串证据支持，未观测到相应外发。
2. /screenshot 上传未在观测窗口内触发（可能需远端指令或安装完成后触发），仅有静态调用链证据。
3. 本次未取得注册表写入与文件落盘的遥测事件，持久化与本地文件落点仅为静态导入/字符串证据。
4. Java/Minecraft/mods 包通过云存储链接下载，网络监控未保存完整响应体，未能提取并分析 stage2 安装包。
5. 加密细节（AES-CBC/PBKDF2 的具体用途与密钥派生参数）为静态推断，未做运行时验证。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:bf8a1cd8af` | static.triage | 哈希/imphash/section 熵/加壳评分 |
| `ref:77191f3f14` | static.pe_parse | PE 结构与入口点、资源目录 |
| `ref:9f2ea30c11` | static.imports | WININET/WS2_32/BCrypt/GDI+/注册表导入 |
| `ref:1260051dd9` | static.strings | C2、Telegram、路径、正则、命令行等字符串 |
| `ref:5e7a126095` | static.symbols | 函数清单与地址范围 |
| `ref:62dab911bd` | static.decompile | FUN_1400251d0 读取 Discord leveldb 并提取令牌 |
| `ref:bfd084061c` | static.decompile | FUN_14001b450 截屏、写 screen.jpg 并 POST /screenshot |
| `ref:bb5035cab5` | dynamic.sandbox | 真实运行：C2 心跳、Telegram 外发、进程与内存扫描结果 |
| `c2_evidence:d02f1b96` | 连接证据提取 | 动态网络监控记录到 9 次到 api[.]ipify[.]org:443, api[.]telegram[.]org:443, ipwho[.]is:443 的连接尝试；未捕获完整会话 |
| `telemetry:d02f1b96` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 107 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:d02f1b96:4216` | 进程事件监控 | 短命进程事件：d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a.exe（pid 4216；MD5=571A9B1D05709DD5E3C4BA20FBED43F5,SHA256=D02F1B968F20A2A19B76C46BB6B8BD7CFA42EBF7A285D356A71FB8769425993A,IMPHASH=7F98BDA3552AC680200501FC76DBA05D） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
