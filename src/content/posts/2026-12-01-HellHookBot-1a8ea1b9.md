---
title: "恶意样本分析：HellHookBot（PE · exe · 1a8ea1b9）"
published: 2026-12-01
draft: false
description: "恶意（置信度中）：HellHookBot · dropper/rat/stealer · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["HellHookBot","dropper","rat","stealer","PE"]
family: "HellHookBot"
behaviors: ["dropper","rat","stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **HellHookBot** · 置信度 **中**
> 
> 别名：HellHook、HellHook Bot
> 
> 主样本是 32 位自解压式投放器：动态沙箱中它从自身覆盖数据中释放 x64 的 LuciferSniff.exe 与伪装成系统组件的 WmiPrvSE.exe，并先后启动两者。WmiPrvSE.exe 随即自我复制到 %APPDATA%\Microsoft\Network、创建 WmiPrvSE_Update 计划任务与 HKCU Run 自启动项，并反复回连 176.100.39[.]86:443、向 176.100.39[.]86:8080 请求 version.txt。其字符串与代码还显示浏览器/钱包/Discord/Steam 数据窃取以及终端、截屏、摄像头、关机/蓝屏等远控能力，构成明确的恶意投放+RAT+窃密行为。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **HellHookBot** · 别名 HellHook、HellHook Bot |
| 置信度 | **中** |
| 行为类 | dropper · rat · stealer |
| 难度 | medium |
| 首次出现 | 2026-12-01 13:39:09 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">释放双载荷并启动</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">伪装系统进程名</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">创建计划任务持久化</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">写入自启动注册表</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">回连硬编码C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a` |
| MD5 | _未记录_ |
| 大小 | 6,461,740 字节（6.2 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **5** 条静态可得、**6** 条经动态分析取得。

### 1. 释放双载荷并启动

`T1027.009` · 置信度 **高** · 动态

32 位投放器读取自身文件，定位 PAYLOAD_MAGIC 头，按其中偏移/长度把 3,869,696 字节的 LuciferSniff.exe 与 444,543 字节的 WmiPrvSE.exe 释放到 %TEMP%\<随机>.tmp，随后隐藏启动 WmiPrvSE.exe，再启动 LuciferSniff.exe 作为伪装界面。

> **证据**：extractNamed @ 0x401ef0（rva 0x1ef0）；_WinMain @ 0x4022e0 解析头部；载荷头位于文件偏移 0x5bd005（off1=0x20c405/size=0x3b0c00，off2=0x5bd0ad/size=0x6c87f，文件名 LuciferSniff.exe/WmiPrvSE.exe）；运行时观测到两个子进程与文件落地。
> 
> **来源**：`ref:e445499910` · `ref:df8a35c260` · `ref:2d18108fe1` · `ref:146c3d6632`

### 2. 伪装系统进程名

`T1036.005` · 置信度 **高** · 动态

把 x64 RAT 命名为 WmiPrvSE.exe，并伪造 Microsoft 版本资源（FileDescription=WMI Provider Host、OriginalFilename=WmiPrvSE.exe），安装到 %APPDATA%\Microsoft\Network 目录以混入系统进程。

> **证据**：stage2 版本资源 CompanyName=Microsoft Corporation / ProductName=Microsoft® Windows® Operating System；动态观测进程路径 C:\Users\analyst\AppData\Roaming\Microsoft\Network\WmiPrvSE.exe，创建者为临时目录中的同名文件。
> 
> **来源**：`ref:db4b20558b` · `ref:146c3d6632` · `ref:3b50840332`

### 3. 创建计划任务持久化

`T1053.005` · 置信度 **高** · 动态

先删除同名旧任务，再用 schtasks /create /tn "WmiPrvSE_Update" 创建指向 %APPDATA%\Microsoft\Network\WmiPrvSE.exe 的计划任务；运行时在 C:\Windows\System32\Tasks\WmiPrvSE_Update 生成任务文件。

> **证据**：进程遥测记录 cmd /c schtasks /delete /tn "WmiPrvSE_Update" /f 与 schtasks /create /tn "WmiPrvSE_Update" /tr "C:\Users\analyst\AppData\Roaming\Microsoft\Network\Wmi...；并记录 Task Scheduler 生成 Tasks\WmiPrvSE_Update。
> 
> **来源**：`ref:b5fffcce7f` · `ref:3b50840332`

### 4. 写入自启动注册表

`T1547.001` · 置信度 **高** · 动态

向 HKCU\Software\Microsoft\Windows\CurrentVersion\Run 写入值名 WmiPrvSE，数据为 "C:\Users\analyst\AppData\Roaming\Microsoft\Network\WmiPrvSE.exe"，实现用户登录自启动。

> **证据**：注册表遥测：ProcessId 4252 / Image ...\WmiPrvSE.exe / TargetObject ...\CurrentVersion\Run\WmiPrvSE；采集状态中 Run 键出现 WmiPrvSE 值。
> 
> **来源**：`ref:cfad35712a`

### 5. 回连硬编码C2

`T1095` · 置信度 **高** · 动态

使用原始 TCP 套接字反复连接 176.100.39[.]86:443，发送 HELLHOOK_BOT 握手并维持心跳/命令通道。

> **证据**：网络监控在分析窗口内多次记录 WmiPrvSE.exe(4252) → TCP 176.100.39[.]86:443；IP:port 解析函数在 rva 0x1a9d0，非法输入分支把默认端口置 0x1bb(443)（rva 0x1aaab）；字符串 HELLHOOK_BOT。
> 
> **来源**：`ref:6aa71bbda5` · `ref:2c4fdd90a4` · `ref:78b5f7b222` · `ref:60a071a43b`

### 6. 轮询更新并下载载荷

`T1105` · 置信度 **高** · 动态

定时（启动后首次约 40 秒、其后按分钟）请求 hxxp://176.100.39[.]86:8080/version.txt，与本地版本比较；若远端版本更高则下载 /WmiPrvSE.exe，生成 BAT 覆盖自身并重启。

> **证据**：网络监控记录 HTTP GET /version.txt，User-Agent Mozilla/5.0，Host: 176.100.39[.]86:8080；静态字符串含 version.txt、/WmiPrvSE.exe、windowsupdate_new.exe、executeUpdateAndReplace 与 BAT 覆盖逻辑。
> 
> **来源**：`ref:95779eea92` · `ref:0337b58ab0` · `ref:60a071a43b`

### 7. 窃取浏览器与钱包

`T1555.003` · 置信度 **高** · 静态

枚举 Chrome/Edge/Brave/Opera/Firefox 的 Login Data、Cookies、Web Data、History、Bookmarks、Local State 与扩展 Local Extension Settings，收集 Exodus、Electrum(-LTC)、Atomic、Jaxx、Coinomi、Bitcoin/Litecoin/Dogecoin、Ethereum 等桌面钱包及 MetaMask、Coinbase、Binance、Phantom 等扩展数据，打包为 steal_<时间戳>.zip 上传。

> **证据**：字符串表含 %s\browsers\chrome/edge/brave/opera/firefox、\wallets\browser_extensions、\wallets\desktop_wallets、steal_%lu.zip、Compress-Archive；扩展 ID nkbihfbeogaeaoehlefnkodbefgpgknn 等。
> 
> **来源**：`ref:60a071a43b` · `ref:cd48f31bd5` · `ref:bf4d9fe95d`

### 8. 收集Discord与Steam凭据

`T1528` · 置信度 **高** · 静态

复制 Discord / DiscordCanary / DiscordPTB 的 Local Storage leveldb，Steam 的 ssfn* 与登录配置，以及 Epic Games、Battle.net 配置目录，归入 games\discord/steam/epic/battlenet 后回传。

> **证据**：字符串 AppData\Roaming\discord\Local Storage\leveldb、discordcanary、discordptb、%s\ssfn*、loginusers.vdf、\games\discord、\games\steam、\games\epic、\games\battlenet。
> 
> **来源**：`ref:60a071a43b` · `ref:cd48f31bd5`

### 9. 远程控制与破坏

`T1059.003/T1113/T1125/T1529` · 置信度 **高** · 静态

内置远控指令：cmd.exe 交互终端、文件列举/上传/下载/隐藏/删除/改名、GDI 截屏、DirectShow 摄像头推流、黑屏/冻结/锁屏/重启/关机/蓝屏（RtlRaiseHardError）与自毁。

> **证据**：字符串 REMOTE_TERM/REMOTE_FILE_*/REMOTE_SCREENSHOT/REMOTE_WEBCAM_START/REMOTE_BLACKOUT/REMOTE_FREEZE/REMOTE_LOCK/REMOTE_BSOD/REMOTE_SHUTDOWN/SELFDESTRUCT，以及 ntdll!RtlAdjustPrivilege/RtlRaiseHardError 导入名与 taskkill /f /im csrss.exe。
> 
> **来源**：`ref:60a071a43b` · `ref:cd48f31bd5`

### 10. 检测虚拟机环境

`T1497.001` · 置信度 **中** · 静态

启动时枚举 vmtoolsd.exe、vboxservice.exe、vboxtray.exe、xenservice.exe、qemu-ga.exe 等进程，并读取系统版本；命中虚拟化环境时改变运行路径。代码中也导入 IsDebuggerPresent。

> **证据**：字符串 vmtoolsd.exe/vboxservice.exe/vboxtray.exe/xenservice.exe/qemu-ga.exe 与 === 3. ANTI-VM OK ===；导入表含 IsDebuggerPresent。
> 
> **来源**：`ref:60a071a43b` · `ref:c6bf1457db`

### 11. 互斥体防止多开

`T1480` · 置信度 **高** · 静态

创建全局互斥体 Global\HellHookBot_SingleInstance_Mutex；已存在则退出，保证单实例并留下主机痕迹。

> **证据**：字符串 Global\HellHookBot_SingleInstance_Mutex、CleanupMutex、g_Mutex；导入 CreateMutexA/OpenMutexA。
> 
> **来源**：`ref:c6bf1457db` · `ref:cd48f31bd5`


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
| tcp | `176[.]100[.]39[.]86:443` | 443 | c2 | 动态 | 已观测 |
| http | `hxxp://176[.]100[.]39[.]86:8080/version.txt` | 8080 | download | 动态 | 已观测 |
| http | `hxxp://176[.]100[.]39[.]86:8080/WmiPrvSE[.]exe` | 8080 | download | 动态 | 已观测 |

### 主机

**互斥体**

- `Global\HellHookBot_SingleInstance_Mutex`

**落地路径**

- `%APPDATA%\Microsoft\Network\WmiPrvSE.exe`
- `%TEMP%\<随机>.tmp\WmiPrvSE.exe`
- `%TEMP%\<随机>.tmp\LuciferSniff.exe`
- `C:\Users\Public\update_debug[.]log`
- `C:\Users\Public\steal_debug[.]log`
- `C:\Users\Public\screenshot_debug[.]log`
- `C:\Users\Public\webcam_debug[.]log`
- `C:\Users\Public\file_debug[.]log`
- `C:\Users\Public\blackout_debug[.]log`
- `%TEMP%\selfdestruct[.]bat`
- `%TEMP%\update_clean[.]bat`

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE`
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE`

**服务**

- `winsvc.exe`
- `WindowsUpdateSvc.exe`

**计划任务**

- `WmiPrvSE_Update`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `176.100.39[.]86` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `update_url` | `hxxp://176[.]100[.]39[.]86:8080/version.txt` | 是 | 静态 |
| `mutex` | `Global\HellHookBot_SingleInstance_Mutex` | 是 | 静态 |
| `install_path` | `%APPDATA%\Microsoft\Network\WmiPrvSE.exe` | 是 | 动态 |
| `persistence_task` | `WmiPrvSE_Update` | 是 | 动态 |
| `persistence_run_key` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WmiPrvSE` | 是 | 动态 |
| `encryption_algo` | `AES（encrypted_ping/encrypted_pong；含 AES S-box 与逆 S-box，另有 CRC32/TEA 常量）` | 否 | 静态 |
| `protocol_handshake` | `HELLHOOK_BOT` | 是 | 静态 |
| `campaign_id` | `-` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为样本包含 AES S-box、CRC32/TEA 常量就判定其为勒索软件：静态与动态均未发现文件加密、扩展名改写或勒索信，其加密常量服务于配置/网络报文。
- 不要把 176.100.39[.]86:443 说成“已建立可用 C2 会话”：分析窗口内只观测到多次 TCP 连接尝试，未取得握手响应、指令交互或成功认证的证据。
- 不要把 LuciferSniff.exe 当成完全无关的干净工具：它与 RAT 由同一投放器释放、同批执行；但其自身是否会真实抓取并外传 Wi-Fi/网络凭据，本次未取得实证（界面含“Fictional connection record”字样）。
- 不要声称计划任务或注册表自启动已在重启后验证生效：仅观测到创建/写入动作，未做重启回归。
- 不要仅凭版本资源中的 Microsoft 标识把 WmiPrvSE.exe 当作合法系统组件：其哈希、落点与行为均与系统 WMI 服务不符。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `6dd3ee89f1b6d9569d6869798d7a10d74eec1f9057afb01bd53a84ddb2fe5a57`） |

**局限与待验证**

1. 动态观测窗口约 2 分钟且无真实外网：443 端口仅见连接尝试，未获得 C2 响应/指令，故 c2 项按静态保留并标记待动态确认；8080 仅见 version.txt 的 HTTP GET，未验证响应内容及后续下载执行。
2. 客体中未布置浏览器、钱包、Discord 或 Steam 数据，窃密模块未实际触发验证；其能力依据字符串表、路径清单与打包/上传逻辑判定。
3. 远程控制能力（终端、截屏、摄像头、黑屏、蓝屏、关机）来自静态指令表与 API 字符串，未逐项下发验证。
4. 配置中的 encrypted_ip/encrypted_port 等加密字段未解出；C2 主机来自明文默认字符串与运行时连接，端口 443 来自运行时连接及代码默认值 0x1bb。
5. 家族归属基于样本自命名字符串（HELLHOOK_BOT / 互斥体 / 日志前缀），无外部厂商命名交叉验证，故置信度为中。
6. 32 位投放器的版本资源伪装为 LuciferSniff 1.0.0[.]0（产品版本 5.6.1），与真实功能不符，不能据此判定产品来源。

## 证据索引

<details>
<summary>展开 24 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 主样本 sha256/md5/sha1 与大小 |
| `ev-000002` | scan.imphash | 主样本 imphash=80bb3ce6c9b32664c91ff9bbbdc2b96e |
| `ev-000021` | 字符串提取 | 字符串抽取（flag 候选命中与本样本无关） |
| `ev-000028` | 密码学常量识别 | AES S-box / 逆 S-box、CRC32、TEA 常量命中 |
| `ev-000033` | decompile.ghidra | 反编译 extractNamed @0x401ef0，确认按偏移/长度写文件 |
| `ev-000035` | decompile.ghidra | 反编译 _WinMain@16 @0x4022e0，确认读取自身、定位 PAYLOAD_MAGIC、释放并运行两个载荷 |
| `ref:3c887cf93d` | PE 结构解析 | 主样本 PE 结构：18 节、GUI、x86、.rsrc 版本信息、overlay 远大于镜像 |
| `ref:de012520d2` | 导入表解析 | 主样本仅导入 KERNEL32/msvcrt，符合纯投放器特征 |
| `ref:df8a35c260` | hexdump/parse | 定位覆盖区载荷头：PAYLOAD_MAGIC + 两个载荷的偏移/长度/文件名 |
| `ref:e2912e9831` | PE 结构解析 | stage2 LuciferSniff.exe（x64，3.87MB）结构 |
| `ref:354fcd06c2` | PE 结构解析 | stage2 WmiPrvSE.exe（x64）结构 |
| `ref:db4b20558b` | pefile | WmiPrvSE.exe 版本资源伪造为 Microsoft WMI Provider Host；LuciferSniff.exe 版本为 5.6.1 |
| `ref:60a071a43b` | scan/strings | RAT 行为字符串：C2、互斥体、持久化、窃密、远控、反虚拟机 |
| `ref:95779eea92` | network monitor | 运行时 HTTP GET /version.txt，Host 176.100.39[.]86:8080 |
| `ref:6aa71bbda5` | network monitor | 运行时 WmiPrvSE.exe 多次连接 176.100.39[.]86:443 与 8080 |
| `ref:146c3d6632` | dynamic process telemetry | 进程树：样本(7376)→临时目录 WmiPrvSE.exe(4556)→AppData WmiPrvSE.exe(4252) 与 LuciferSniff.exe(2208) |
| `ref:cfad35712a` | registry telemetry | HKCU Run\WmiPrvSE 写入自身路径 |
| `ref:b5fffcce7f` | process/registry telemetry | schtasks 创建/删除 WmiPrvSE_Update 及 Tasks 文件生成 |
| `c2_evidence:1a8ea1b9` | 连接证据提取 | 动态网络监控记录到 11 次到 176.100.39[.]86:443, 176.100.39[.]86:8080 的连接尝试；未捕获完整会话 |
| `telemetry:1a8ea1b9` | 动态遥测 | 动态遥测记录到：Run 键新增 1、修改 0；监控组件 注册表事件 1 条；监控组件 进程/文件事件 131 条；ETW 短命进程事件 4 条；已过滤工具/系统噪声 22 条 |
| `etw:1a8ea1b9:7376` | 进程事件监控 | 短命进程事件：1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a.exe（pid 7376；MD5=CC0A85264A7FF146CE12BBBDE622E2A0,SHA256=1A8EA1B940FF4B9F4A7AC1B45E386CAECBC8BCC48FD7296FEE0B54CC2E62279A,IMPHASH=80BB3CE6C9B32664C91FF9BBBDC2B96E） |
| `etw:1a8ea1b9:4556` | 进程事件监控 | 短命进程事件：WmiPrvSE.exe（pid 4556；MD5=4098FE8998EB3DA4C7EDFBAC026C95C8,SHA256=6DD3EE89F1B6D9569D6869798D7A10D74EEC1F9057AFB01BD53A84DDB2FE5A57,IMPHASH=AE6B72C088747D8966687089937B1C81） |
| `etw:1a8ea1b9:2208` | 进程事件监控 | 短命进程事件：LuciferSniff.exe（pid 2208；MD5=82BEE77BEA03D0E36F2D3E03F85D3C72,SHA256=B1D383E9DAFB9D0D8D19CFCBFDC98DB92F8914AD26AC9E9A4E509110F84FC48E,IMPHASH=0B627C0F30180BC1CE59D797127F8C3F） |
| `etw:1a8ea1b9:4252` | 进程事件监控 | 短命进程事件：WmiPrvSE.exe（pid 4252；MD5=4098FE8998EB3DA4C7EDFBAC026C95C8,SHA256=6DD3EE89F1B6D9569D6869798D7A10D74EEC1F9057AFB01BD53A84DDB2FE5A57,IMPHASH=AE6B72C088747D8966687089937B1C81） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
