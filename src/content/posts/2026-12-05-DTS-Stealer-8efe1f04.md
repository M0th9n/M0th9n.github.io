---
title: "恶意样本分析：DTS Stealer（PE · exe · 8efe1f04）"
listTitle: "DTS Stealer · 8efe1f04"
published: 2026-12-05
draft: false
description: "恶意（置信度低）：DTS Stealer · stealer/rat/downloader · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["DTS Stealer", "stealer", "rat", "downloader", "PE"]
family: "DTS Stealer"
behaviors: ["stealer", "rat", "downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **DTS Stealer**（存疑） · 置信度 **低**
> 
> 别名：DTS、Discord Token Stealer
> 
> 静态证据显示该样本带有一个单字节 XOR 加密的内嵌 PE，解密后用于 App-Bound Encryption 密钥提取与浏览器凭据窃取，并包含 syscall 级远程进程注入；动态运行中观测到样本自派生 --miner-bootstrap 子进程、写入 HKCU 的 Run 自启项、通过 DoH 解析 C2 域名 av[.]bombay[.]st 并以 HTTPS POST /<随机路径>?action=init 上报完整主机指纹。窃密与远程控制意图明确，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **DTS Stealer** · 别名 DTS、Discord Token Stealer · _存疑_ |
| 置信度 | **低** |
| 行为类 | stealer · rat · downloader |
| 难度 | hard |
| 首次出现 | 2026-12-05 13:23:30 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密资源载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">syscall远程注入</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器数据</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">提取Chrome ABE密钥</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">写入开机自启</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405` |
| MD5 | _未记录_ |
| 大小 | 3,832,320 字节（3.7 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `83ec2854f0fedbef5d926efe60a21b4e` |
| TLSH | _未采集_ |
| 编译时间 | 2024-08-19 07:59:47 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.53（`99eSNYW`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **7** 条静态可得、**4** 条经动态分析取得。

### 1. 解密资源载荷

`T1027` · 置信度 **高** · 静态

启动后读取资源目录 RCDATA 项 #10（236544 字节），以单字节 0x5A XOR 解密出内嵌 AMD64 PE，并解析其中的 Bootstrap 入口偏移。

> **证据**：资源 RVA 0x3820a0；解码后偏移 160 处为 MZ，PE 时间戳 0x6B14ADE1；产物 sha256 c97e82e6be001b3cb4c89c743de90873d59eb302d3863688077278cc7f7124ef
> 
> **来源**：`ev-000021`

### 2. syscall远程注入

`T1055` · 置信度 **高** · 静态

在目标进程中按 syscall 方式分配内存、写入解密后的载荷与参数，改为 PAGE_EXECUTE_READ，并以 syscall 创建远程线程执行（日志：Allocating memory in target process via syscall / Creating remote thread via syscall）。

> **证据**：0x14022cca0（RVA 0x22cca0）反编译可见 NtAllocate/NtWrite/NtProtect/NtCreateThread 序列；日志串位于 RVA 0x2f16e0 与 0x2f1800
> 
> **来源**：`ev-000020` · `ev-000022`

### 3. 窃取浏览器数据

`T1555.003` · 置信度 **高** · 静态

内置 SQLite 与 nlohmann::json，按 COOKIES/PASSWORDS/CARDS/IBANS/TOKENS 分类收集 Chrome、Edge、Brave 的 Cookie、保存口令、银行卡与 IBAN。

> **证据**：字符串 COOKIES:/PASSWORDS:/CARDS:/IBANS:/TOKENS: 位于 RVA 0x2F1A08 起；SQLite 核心串位于 RVA 0x2A9BE0 附近
> 
> **来源**：`ev-000017`

### 4. 提取Chrome ABE密钥

`T1555.003` · 置信度 **高** · 静态

内嵌组件读取 Chrome/Edge/Brave 用户目录 Local State 中的 app_bound_encrypted_key，并按 chromelevator 方式注入 chrome.exe 调用解密接口，另有 Copilot App-Bound Encryption 变体。

> **证据**：内嵌 PE 字符串 app_bound_encrypted_key、\Google\Chrome\User Data\Local State、\BraveSoftware\Brave-Browser\User Data\Local State；主程序 RVA 0x2F18A0 App-Bound Encryption Key、0x2F1CD8 chromelevator 提示
> 
> **来源**：`ev-000021` · `ev-000017`

### 5. 抓取Discord令牌

`T1528` · 置信度 **高** · 静态

使用伪造的 Discord 客户端 UA 访问 /users/@me、billing、guilds、relationships、connections 等接口，收集令牌账号、Nitro 类型、账单（PayPal、卡尾号）、服务器与好友关系，并以 DTS_DISCORD_MAX_ACCOUNTS 限制抓取数量。

> **证据**：字符串 /users/@me 位于 RVA 0x28AEF0、billing 与 premium_type 紧随其后、DTS_DISCORD_MAX_ACCOUNTS 位于 RVA 0x28AC98；伪造 Discord UA 位于 0x28A930
> 
> **来源**：`ev-000017`

### 6. 屏幕流式外传

`T1113` · 置信度 **中** · 静态

通过 Media Foundation/DXGI 采集桌面，按 h264_init/h264_frame 的 JSON 消息（含关键帧标志、时间戳、帧大小、AVC 配置）向控制端推送画面，失败时回退 GDI 截屏。

> **证据**：RVA 0x29B570 {"type":"h264_init"...}、0x29B5D0 h264_frame、0x29B620 screen_error；动态内存模块列表中出现 mf.dll/mfplat.dll/d3d11.dll/dxgi.dll
> 
> **来源**：`ev-000017` · `call:call_43446735282c455694961930`

### 7. 写入开机自启

`T1547.001` · 置信度 **高** · 动态

运行中写入 HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery，值为 "%APPDATA%\Local\WindowsRecovery\Update.exe"，以系统恢复之名保留开机自启。

> **证据**：动态注册表监控：PID 3968（样本本体）SetValue Run\WindowsRecovery；运行前基线中不存在该值，运行后存在；样本静态亦含 Software\Microsoft\Windows\CurrentVersion\Run 与 RunOnce 字符串
> 
> **来源**：`call:call_43446735282c455694961930`

### 8. 回连C2上报指纹

`T1071.001` · 置信度 **高** · 动态

以 HTTPS POST /<6位随机串>?action=init 回连 av[.]bombay[.]st，携带 X-License-Key 与 stub_version=1.3.9，上报计算机名、用户名、OS、卷序列号、CPU/GPU/磁盘/BIOS/SMBIOS/SID/MAC 等主机指纹。

> **证据**：动态 HTTP 捕获：POST /bYvvt8?action=init，Host: av[.]bombay[.]st，Content-Type: application/x-www-form-urlencoded，Content-Length: 1235；请求体以 computer_name= 与 hwid_ 字段开头
> 
> **来源**：`call:call_43446735282c455694961930`

### 9. DoH解析C2域名

`T1071.001` · 置信度 **高** · 动态

绕过本地 DNS，向 1.1.1[.]1、1.0.0[.]1、8.8.8[.]8 发起 DoH（/dns-query 与 /resolve）解析 av[.]bombay[.]st 与 irm.sthmiy5ucbcuk3.exe，再直连解析结果。

> **证据**：动态网络日志：GET /dns-query?name=av[.]bombay[.]st&type=A（Host 1.1.1[.]1）；GET /resolve?name=irm.sthmiy5ucbcuk3.exe&type=A（Host 8.8.8[.]8）；随后 TCP 直连 443
> 
> **来源**：`call:call_43446735282c455694961930`

### 10. 自派生引导子进程

`T1036` · 置信度 **高** · 动态

启动约 2 秒后以命令行 --miner-bootstrap 重新执行自身副本（父进程 3968 → 子进程 1160），子进程随后进行 DoH 解析并请求 irm.sthmiy5ucbcuk3.exe 主机。

> **证据**：进程创建事件：CommandLine "...8efe1f04...exe" --miner-bootstrap，ParentPid=3968，CurrentDirectory=C:\Windows\system32；静态仅存 --com / --spawn-system 等模式串
> 
> **来源**：`call:call_43446735282c455694961930`

### 11. 采集指纹与反分析

`T1497.001` · 置信度 **高** · 静态

读取 cpu_brand、mac_address、gpu_name、disk_serial、cpu_signature、gpu_pnp_id、SMBIOS 与 Windows ID 等硬件指纹，并用 cpuid、rdtsc、PEB 访问、IsDebuggerPresent 做虚拟机/调试器探测。

> **证据**：字符串 cpu_brand/mac_address/gpu_name/disk_serial 位于 RVA 0x289D90 起；反调试代码 rdtsc @RVA 0x20D198、cpuid @0x760C6、PEB gs:[0x60] @0x682A5、int 2Dh @0x7BB50
> 
> **来源**：`ev-000017` · `call:call_26976f1540cd43a29eee8c8d`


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
| http | `hxxps://av[.]bombay[.]st/` | 443 | c2 | 动态 | 已观测 |
| dns | `irm[.]sthmiy5ucbcuk3[.]exe` | 443 | download | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%APPDATA%\Local\WindowsRecovery\Update.exe`（上下文）
- `C:\ProgramData\dts_abe_`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`（高置信）
- `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `av[.]bombay[.]st` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/<6位随机串>?action=init` | 是 | 动态 |
| `license_key` | `E011-C7FE-6217-01C7` | 是 | 动态 |
| `stub_version` | `1.3.9` | 是 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0[.]0 Safari/537.36` | 否 | 动态 |
| `hwid_fields` | `computer_name,username,os_version,volume_serial,cpu_id,total_ram,disk_serial,bios_serial,baseboard,gpu_name,mac_address,windows_id,user_sid,screen_res,smbios_hash,smbios_uuid,system_manufacturer,system_model,cpu_signature,gpu_pnp_id,machine_guid` | 否 | 动态 |
| `install_path` | `%APPDATA%\Local\WindowsRecovery\Update.exe` | 否 | 动态 |
| `staging_dir` | `C:\ProgramData\dts_abe_` | 否 | 静态 |
| `payload_encoding` | `single-byte XOR 0x5A（资源 RCDATA #10）` | 是 | 静态 |
| `embedded_payload_sha256` | `c97e82e6be001b3cb4c89c743de90873d59eb302d3863688077278cc7f7124ef` | 否 | 静态 |
| `discord_account_limit_env` | `DTS_DISCORD_MAX_ACCOUNTS` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://av[.]bombay[.]st/`、`irm[.]sthmiy5ucbcuk3[.]exe`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\ProgramData\dts_abe_` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`、`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsRecovery`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭 --miner-bootstrap 参数判定为挖矿木马：本次未观测到矿池连接、算力进程或矿工程序。
- 不要因其静态链接 SQLite 与 nlohmann::json 就判为普通数据库/工具软件：二者用于解析浏览器数据库与构造 C2 消息。
- 不要声称本次已实际窃取到凭据或屏幕画面：沙箱内无浏览器登录态，且未观测到凭据/帧数据回传。
- 不要归类为勒索软件：未发现文件加密、扩展名篡改或勒索说明。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 未取得 C2 响应报文；config 中的 license_key、stub_version 与 URI 模式均取自请求体，服务端下发的指令集未观测。
2. 沙箱未安装或登录 Chrome，chrome.exe 注入与 App-Bound 密钥的实际提取未发生，仅由反编译代码与内嵌组件字符串证实。
3. H264 屏幕流依赖媒体栈与交互式桌面，本次只观测到相关模块加载与协议字符串，未见帧数据外传。
4. 反虚拟机逻辑在硬件伪装过的沙箱中返回 vm_detected=0；真实虚拟机/分析环境下的分支行为未观测。
5. 关键配置键名与命令名使用编译期字符串加密，未能全部静态还原，键名以动态请求体为准。
6. 未观测到与 --miner-bootstrap 名称相符的挖矿进程或矿池流量；其真实用途未能确认。
7. 未观测到凭据、Cookie 或屏幕帧被成功外传，也未取得 WindowsRecovery\Update.exe 落盘文件本身（仅见自启注册表写入）。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希计算 | sha256=8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405，md5=b8edd79ca225251682a8da3b3e04ec3d |
| `ev-000002` | 导入表解析 | imphash=83ec2854f0fedbef5d926efe60a21b4e；6 个 DLL、228 个导入，无 wininet/ws2_32 静态导入 |
| `ev-000003` | 分诊与节表 | 6 个随机命名节，熵 3.6-6.5，packing score 0，无结构异常 |
| `ev-000017` | 字符串扫描 | ASCII 12812 条/UTF16LE 287 条；含 COOKIES/PASSWORDS/CARDS/IBANS/TOKENS、h264_init/h264_frame、DTS_DISCORD_MAX_ACCOUNTS、chromelevator 等 |
| `ev-000020` | 反编译 | FUN_14022cca0 反编译：解密 Payload、解析 Bootstrap 入口、syscall 分配/写入/PAGE_EXECUTE_READ/创建远程线程 |
| `ev-000021` | 脚本分析 | 资源 RCDATA #10 XOR 0x5A 解出 236544 字节 PE64，sha256 c97e82e6…，含 app_bound_encrypted_key 与 Local State 路径 |
| `ev-000022` | 脚本分析 | Capstone 交叉引用定位注入函数 0x14022cca0 与 syscall 注入日志串 RVA 0x2f16e0/0x2f1800 |
| `call:call_43446735282c455694961930` | 动态沙箱（网络捕获 + 进程/注册表监控） | 进程 3968 自派生 --miner-bootstrap 子进程 1160；写入 HKCU Run\WindowsRecovery；DoH 解析 av[.]bombay[.]st 并 POST /bYvvt8?action=init 上报 HWID |
| `call:call_26976f1540cd43a29eee8c8d` | 反调试静态识别 | IsDebuggerPresent、OutputDebugString、rdtsc、int 2Dh、PEB gs:[0x60]、cpuid 共 7 项 |
| `c2_evidence:8efe1f04` | 连接证据提取 | 动态网络监控记录到 5 次到 av[.]bombay[.]st:443, irm[.]sthmiy5ucbcuk3[.]exe:443 的连接尝试；未捕获完整会话 |
| `telemetry:8efe1f04` | 动态遥测 | 动态遥测记录到：Run 键新增 1、修改 0；监控组件 进程/文件事件 115 条；ETW 短命进程事件 2 条；已过滤工具/系统噪声 23 条 |
| `etw:8efe1f04:3968` | 进程事件监控 | 短命进程事件：8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405.exe（pid 3968；MD5=B8EDD79CA225251682A8DA3B3E04EC3D,SHA256=8EFE1F04BCEB5E0ABE63740C19C9AF3F5F7615B4E577590215D35AB01381F405,IMPHASH=83EC2854F0FEDBEF5D926EFE60A21B4E） |
| `etw:8efe1f04:1160` | 进程事件监控 | 短命进程事件：8efe1f04bceb5e0abe63740c19c9af3f5f7615b4e577590215d35ab01381f405.exe（pid 1160；MD5=B8EDD79CA225251682A8DA3B3E04EC3D,SHA256=8EFE1F04BCEB5E0ABE63740C19C9AF3F5F7615B4E577590215D35AB01381F405,IMPHASH=83EC2854F0FEDBEF5D926EFE60A21B4E） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
