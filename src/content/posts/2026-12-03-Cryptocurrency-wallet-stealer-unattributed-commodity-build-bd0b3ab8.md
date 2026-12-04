---
title: "恶意样本分析：Cryptocurrency wallet stealer （unattributed commodity build） · （PE · exe · bd0b3ab8）"
listTitle: "Cryptocurrency wallet stealer (unattributed commodity build) · bd0b3ab8"
published: 2026-12-03
draft: false
description: "恶意（置信度中）：Cryptocurrency wallet stealer (unattributed commodity build) · stealer · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Cryptocurrency wallet stealer (unattributed commodity build)", "stealer", "PE"]
family: "Cryptocurrency wallet stealer (unattributed commodity build)"
behaviors: ["stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Cryptocurrency wallet stealer (unattributed commodity build)**（存疑） · 置信度 **中**
> 
> 别名：wallet stealer、crypto wallet stealer、browser-extension wallet stealer
> 
> 样本在隔离的动态分析环境中完整执行：把自身复制到 %LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe 并启动，注册名为 Search Font Task 的计划任务指向该副本，随后子进程向 feed[.]blend-season23[.]today 发起 DNS 解析并经 443/80 发送 HTTP 请求；运行时内存镜像中可见 Atomic/Coinomi/Exodus/Guarda/Ledger/Monero/Trezor/Electrum 等钱包目录、50 余种浏览器扩展钱包数据路径、主机指纹字段与反分析代码。其对外伪装为 Vector Backup Hub 备份软件，实际功能为加密货币钱包窃取与数据回传。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Cryptocurrency wallet stealer (unattributed commodity build)** · 别名 wallet stealer、crypto wallet stealer、browser-extension wallet stealer · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer |
| 难度 | hard |
| 首次出现 | 2026-12-01 08:44:30 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装备份软件</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">自复制释放子体</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">创建计划任务持久化</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">遍历钱包数据目录</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">窃取扩展钱包数据</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9` |
| MD5 | _未记录_ |
| 大小 | 13,184,512 字节（12.6 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `546cb1a7a31e31581451e9f86f643699` |
| TLSH | `T113D623EC64D162F4C4D34600318B53AA7191616D82FD0C2A3ED73D412B6ADFB664EEBB` |
| 编译时间 | 2021-07-21 11:27:56 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.84（`.rsrc`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **6** 条静态可得、**4** 条经动态分析取得。

### 1. 伪装备份软件

`T1036.005` · 置信度 **高** · 动态

PE 版本资源声明 Product=Vector Backup Hub、Company=Vector Group、OriginalFilename=VectorBackupHub.exe，并带 6 个 PNG 图标与应用程序清单，对外伪装成正规备份软件；子进程却被命名为 WordIconHelper.exe 并放在 Realtek\Windows\Temp 目录。

> **证据**：sandbox 进程遥测: Image=C:\Users\analyst\AppData\Local\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe, FileVersion=1.4, Description=Vector Backup Hub workstation edition, OriginalFileName=VectorBackupHub.exe; 内存镜像 RVA 0x1431800 处清单文本
> 
> **来源**：`ev-000028` · `ref:63363a6922` · `ref:d15f5fd1ae`

### 2. 自复制释放子体

`T1036.005` · 置信度 **高** · 动态

主进程把自身写入 %LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe（新建文件事件），随后启动该副本形成子进程（PID 7792、7912），子进程命令行即该副本路径。

> **证据**：动态时间线: 20:47:54.126 文件创建 TargetFilename=...A03D86C4\WordIconHelper.exe (PID7212); 20:47:54.425 Process Create PID7792 Image=...WordIconHelper.exe; 20:48:01.363 Process Create PID7912
> 
> **来源**：`ev-000028` · `ref:715ec4f40a`

### 3. 创建计划任务持久化

`T1053.005` · 置信度 **高** · 动态

调用 schtasks /create /tn "Search Font Task"，任务动作指向自复制副本；任务计划服务随之创建 C:\Windows\System32\Tasks\Search Font Task，实现登录/计划触发持久化。

> **证据**：schtasks.exe PID8176 CommandLine=schtasks /create /tn "Search Font Task" /tr "C:\Users\analyst\AppData\Local\Realtek\Windows\Temp\A03..."; Task Scheduler 文件创建 C:\Windows\System32\Tasks\Search Font Task (RuleName=T1053)
> 
> **来源**：`ev-000028` · `ref:715ec4f40a`

### 4. 遍历钱包数据目录

`T1083` · 置信度 **高** · 静态

内置多款桌面钱包的安装与数据路径（Atomic、Coinomi、Exodus、Guarda、Ledger Live、Ledger Wallet、Monero、Trezor、BitBox、Electrum、Electrum-LTC），运行期以 FindFirstFileW/FindNextFileW 遍历其 Local Storage、leveldb、IndexedDB、wallets 等目录收集钱包文件。

> **证据**：运行时内存镜像 RVA 0x30430 '%APPDATA%\atomic\Local Storage\leveldb\*.*'、0x30670 '%APPDATA%\Exodus\exodus.wallet\*.*'、0x308b0 '%APPDATA%\Ledger Live\IndexedDB\*.*'、0x30b40 '%USERPROFILE%\Documents\Monero\wallets\*.keys'; 解析出的导入表含 FindFirstFileW/FindNextFileW/FindClose
> 
> **来源**：`ev-000028` · `ev-000014` · `ref:d15f5fd1ae`

### 5. 窃取扩展钱包数据

`T1555.003` · 置信度 **高** · 静态

枚举 Chrome/Edge/Opera/Brave 的多个用户配置，并针对 50 余个浏览器扩展钱包 ID 的 Local Extension Settings 目录收集数据（MetaMask、Phantom、Trust Wallet、Coinbase、Binance、Tron、Keplr、Ronin 等）。

> **证据**：运行时内存镜像 RVA 0x310f50-0x333f0: 浏览器 User Data 路径与扩展 ID 目录（如 nkbihfbeogaeaoehlefnkodbefgpgknn = MetaMask, bfnaelmomeimhlpmgjnjophhpkkoljpa = Phantom）
> 
> **来源**：`ev-000028` · `ref:d15f5fd1ae`

### 6. 检索钱包口令字段

`T1555` · 置信度 **中** · 静态

内置 password / passphrase / passwd 关键字，用于从钱包配置、window-state 与 extension 存储中检索口令短语类数据。

> **证据**：运行时内存镜像 RVA 0x35800-0x35840: 'password','passphrase','passwd'
> 
> **来源**：`ev-000028` · `ref:d15f5fd1ae`

### 7. 收集主机指纹

`T1082` · 置信度 **高** · 静态

读取注册表 SOFTWARE\Microsoft\Windows NT\CurrentVersion 的版本号，并通过 WMI 查询 ROOT\SecurityCenter2 的 AntiVirusProduct 获取杀软信息；同时组装 guid/system/bits/localeName/iCountry/antivirus/computername/username/userDomain/buildId 等字段。

> **证据**：运行时内存镜像 RVA 0x35440 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'、0x356e8 'ROOT\SecurityCenter2'、0x35720 'SELECT * FROM AntiVirusProduct'、0x346d0-0x347e0 JSON 字段名
> 
> **来源**：`ev-000028` · `ref:d15f5fd1ae`

### 8. HTTPS 回连 C2

`T1071.001` · 置信度 **高** · 动态

子进程解析 feed[.]blend-season23[.]today 后向该域名的 443 与 80 端口发出 HTTP 请求，先 GET /health，再 GET 一条长编码路径，User-Agent 伪装为 Chrome 139。

> **证据**：网络监控日志: DNS feed[.]blend-season23[.]today -> 192.0.2[.]123; WordIconHelper.exe(7792) TCP 443/80; HTTPListener 记录 GET /health 与长路径, Host: feed[.]blend-season23[.]today, UA Chrome/139
> 
> **来源**：`ev-000028` · `ref:715ec4f40a`

### 9. AES 加密与校验

`T1573` · 置信度 **高** · 静态

运行时内存镜像中包含完整的 AES 正/逆 S-box 与 CRC32 查表常量，表明样本使用 AES 加密与 CRC32 校验处理配置或外传数据。

> **证据**：内存镜像扫描: AES S-box @ off 0x368e0, AES inverse S-box @ off 0x369e0, CRC32 poly 0xEDB88320 @ off 0x2774a
> 
> **来源**：`ev-000024` · `ev-000025` · `ev-000026` · `ref:1fdd2643cc`

### 10. 反虚拟化/反调试

`T1497.001` · 置信度 **高** · 静态

代码中静态可见 rdtsc 时间差检测、int 2Dh 反调试与 cpuid 虚拟机/调试器探测；在纯仿真环境下触发 'Initialization error 3' 消息框并以 0xdeadc0de 退出，而真实环境继续执行。

> **证据**：反分析识别: rdtc 时间差 RVA 0x7a5f38, int 2Dh RVA 0x7aa158, cpuid RVA 0x7cae9c; 仿真行为 MessageBoxW('Initialization error 3') + ExitProcess(0xdeadc0de)
> 
> **来源**：`ref:331b17cea9` · `ref:d25d0971d4`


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
| http | `hxxps://feed[.]blend-season23[.]today/health` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://feed[.]blend-season23[.]today/<encoded-path>` | 443 | exfil | 动态 | 已观测 |
| http | `hxxp://feed[.]blend-season23[.]today/` | 80 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `Global\4943D67F60FAE738`（高置信）

**落地路径**

- `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe`（上下文）
- `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.cfg`（上下文）
- `%APPDATA%\atomic\Local Storage\leveldb\*.*`（上下文）
- `%APPDATA%\Exodus\exodus.wallet\*.*`（高置信）
- `%APPDATA%\Ledger Live\IndexedDB\*.*`（上下文）
- `%USERPROFILE%\Documents\Monero\wallets\*.keys`（高置信）
- `%APPDATA%\@trezor\suite-desktop\IndexedDB\*.*`（上下文）
- `%LOCALAPPDATA%\Google\Chrome\User Data`（上下文）
- `C:\Windows\System32\Tasks\Search Font Task`（高置信）

**服务**

- `MicroUpdateService`（高置信）

**计划任务**

- `Search Font Task`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `feed.blend-season23[.]today` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_uri` | `/health` | 是 | 静态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0[.]0 Safari/537.36` | 否 | 静态 |
| `mutex` | `Global\4943D67F60FAE738` | 是 | 静态 |
| `install_path` | `%LOCALAPPDATA%\Realtek\Windows\Temp\A03D86C4\WordIconHelper.exe` | 是 | 静态 |
| `config_file_name` | `WordIconHelper.cfg` | 否 | 静态 |
| `scheduled_task` | `Search Font Task` | 是 | 静态 |
| `service_name` | `MicroUpdateService` | 否 | 静态 |
| `encryption_algo` | `AES (forward/inverse S-box present); CRC32 checksum` | 否 | 静态 |
| `telemetry_fields` | `action,guid,system,bits,localeName,iCountry,antivirus,computername,username,userDomain,buildId,thread` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://feed[.]blend-season23[.]today/health`、`hxxps://feed[.]blend-season23[.]today/<encoded-path>`、`hxxp://feed[.]blend-season23[.]today/`（端口 443, 80）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%APPDATA%\Exodus\exodus.wallet\*.*`、`%USERPROFILE%\Documents\Monero\wallets\*.keys`、`C:\Windows\System32\Tasks\Search Font Task` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 服务 `MicroUpdateService`；计划任务 `Search Font Task`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `Global\4943D67F60FAE738` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其判定为勒索软件：未观察到文件加密/删除/勒索信，AES 常量用于配置或外传数据处理，不能据此推断勒索行为。
- 不要声称已实际窃取真实钱包或浏览器凭据：沙箱内不存在真实钱包/浏览器资料，仅观察到目标路径与检索关键字。
- 不要把 Vector Group / Vector Backup Hub 当作真实厂商归属或合法软件：该身份与 WordIconHelper.exe 伪装及窃密行为相矛盾，属于伪装。
- 不要声称已创建 MicroUpdateService 服务：该字符串仅出现在内存镜像中，注册表与服务遥测未记录对应服务安装。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `e9298464ca428834d8a1c10d971c2fc62cae3c9325be0825bf59900a14ba60d9`） |

**局限与待验证**

1. 原始文件的 .text/.rdata/.data/.8_j 在磁盘上 SizeOfRawData=0，载荷被加密到 .roi；常规静态反编译与 OEP 仿真均失败（仿真在 invalid_mem 处跑飞），功能与配置以运行时内存镜像和动态遥测为准。
2. C2 仅观测到 DNS 解析与 HTTP 请求，未见服务器响应与回传内容，故 c2/config 中相关项标记 static 且 pending_dynamic_verify=true。
3. 沙箱内没有真实钱包与浏览器数据，未观测到实际数据打包/外传结果，'窃取' 能力依据目标路径与检索逻辑判定。
4. MicroUpdateService 仅在内存镜像字符串中出现，未观测到服务安装；注册表遥测仅记录分析工具自身行为。
5. 家族命名缺少厂商引擎/YARA 交叉印证，按功能归为加密货币钱包窃取器并标记 uncertain=true。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希计算 | sha256=bd0b3ab8...b2c9, md5=b6e2bc4849bec481a3e1af8b81da6513 |
| `ev-000002` | 导入表哈希 | imphash=546cb1a7a31e31581451e9f86f643699 |
| `ev-000008` | 段熵分析 | .roi 熵 7.805（高），加壳/加密疑似 |
| `ev-000011` | 分诊 | 加壳可能性 25%，导入符号仅 3 个 |
| `ev-000014` | 字符串扫描 | 原始文件 ASCII 13643 / UTF16 24 条，载荷区多为随机密文 |
| `ev-000024` | 密码学常量扫描 | 内存镜像含 AES S-box @0x368e0 |
| `ev-000025` | 密码学常量扫描 | 内存镜像含 AES 逆 S-box @0x369e0 |
| `ev-000026` | 密码学常量扫描 | 内存镜像含 CRC32 多项式常量 |
| `ev-000028` | 动态产物解读 | 沙箱时间线/进程遥测/网络日志/内存镜像的钱包窃取与持久化证据（自述） |
| `c2_evidence:bd0b3ab8` | 连接证据提取 | 动态网络监控记录到 2 次到 feed[.]blend-season23[.]today:443 的连接尝试；未捕获完整会话 |
| `telemetry:bd0b3ab8` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 137 条；ETW 短命进程事件 3 条；已过滤工具/系统噪声 22 条 |
| `etw:bd0b3ab8:7212` | 进程事件监控 | 短命进程事件：bd0b3ab8e7c44cbae8d3059487d05f29d7a66f4990b8180f8d40d475ededb2c9.exe（pid 7212；MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699） |
| `etw:bd0b3ab8:7792` | 进程事件监控 | 短命进程事件：WordIconHelper.exe（pid 7792；MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699） |
| `etw:bd0b3ab8:7912` | 进程事件监控 | 短命进程事件：WordIconHelper.exe（pid 7912；MD5=B6E2BC4849BEC481A3E1AF8B81DA6513,SHA256=BD0B3AB8E7C44CBAE8D3059487D05F29D7A66F4990B8180F8D40D475EDEDB2C9,IMPHASH=546CB1A7A31E31581451E9F86F643699） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
