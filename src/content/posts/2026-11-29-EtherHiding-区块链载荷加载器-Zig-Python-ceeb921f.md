---
title: "恶意样本分析：EtherHiding 区块链载荷加载器 — Zig/Python（PE · exe · ceeb921f）"
published: 2026-11-29
draft: false
description: "恶意（置信度中）：EtherHiding 区块链载荷加载器（Zig/Python） · loader/downloader · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["EtherHiding","loader","downloader","PE"]
family: "EtherHiding"
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **EtherHiding 区块链载荷加载器（Zig/Python）**（存疑） · 置信度 **中**
> 
> 别名：Polygon-RPC dead-drop loader、sltnnt[.]ru Python stager、Zig EtherHiding loader
> 
> 反编译直接还原出一条完整加载链：滚动异或隐藏字符串、读取 CPU/内存/磁盘特征做虚拟机判定、经 Polygon 公链合约 eth_call 取回加密配置、从 sltnnt[.]ru 下载并 AES 解密载荷、在 %LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex 投放 Python 3.12.7 运行时、安装 pip 与依赖，并以隐藏窗口 CreateProcessW 执行。该链路用于在受害机部署后续 Python 载荷，属于恶意加载器；但最终载荷未在本环境取得。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **EtherHiding 区块链载荷加载器（Zig/Python）** · 别名 Polygon-RPC dead-drop loader、sltnnt[.]ru Python stager、Zig EtherHiding loader · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · downloader |
| 难度 | hard |
| 首次出现 | 2026-11-28 21:21:10 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置字符串表</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">探测虚拟机特征</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">经Polygon取配置</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">轮换公共RPC端点</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">沙箱内静默中止</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8` |
| MD5 | _未记录_ |
| 大小 | 1,139,712 字节（1.1 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **9** 条静态可得、**2** 条经动态分析取得。

### 1. 解密内置字符串表

`T1027` · 置信度 **高** · 静态

以“数据块 + 紧随其后的 16 字节滚动异或密钥”方式在栈上还原全部敏感字符串（注册表路径、合约地址、域名、下载 URL），静态文件中不出现明文。

> **证据**：0x4012A9 / 0x40154E 等循环：mov r8b,[r8+rdx]; xor r8b,[rax+rcx]；数据/密钥表位于 0x49EBA8、0x477A78 等（文件偏移 0x9D3A8 起）
> 
> **来源**：`ev-000026` · `ev-000021` · `ev-000027`

### 2. 探测虚拟机特征

`T1497.001` · 置信度 **高** · 静态

读取 HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 的 ProcessorNameString，并与内置串“Intel Core Processor (Broadwell)”比对；同时结合开机时长、物理内存、系统盘可用空间等阈值判定分析环境，命中后执行 ud2 直接崩溃退出。

> **证据**：0x401191 RegOpenKeyExA + 0x40233C RegQueryValueExA；0x4011DA GetTickCount64；0x401211 GlobalMemoryStatusEx + GetSystemInfo；0x4023E1 ud2
> 
> **来源**：`ev-000021` · `ev-000026` · `ev-000027`

### 3. 经Polygon取配置

`T1102` · 置信度 **高** · 静态

通过 HTTPS 向 Polygon 链上合约发起 JSON-RPC eth_call（to=0x9c0a5073…，data=0xce6d41de），把公链当作配置/指令死信箱，从返回的 "result":"0x…" 中取回十六进制密文再解密。

> **证据**：0x4018FD-0x401F50 组装 eth_call 模板并解析 "result":"0x；调 0x40B452（HTTPS 客户端，0xB602 CertOpenSystemStoreW）
> 
> **来源**：`ev-000021` · `ev-000023` · `ev-000026`

### 4. 轮换公共RPC端点

`T1008` · 置信度 **高** · 静态

内置 8 个 Polygon 公共 RPC 端点，按顺序逐个尝试，失败即切换下一个，增加单点封禁难度。

> **证据**：0x4018FD 起循环 cmp rax,8；端点表 0x514230（8×{ptr,len}）
> 
> **来源**：`ev-000021` · `ev-000026`

### 5. 投放Python运行时

`T1105` · 置信度 **高** · 静态

从 python[.]org 下载 CPython 3.12.7 embed 包并保存为 python.zip（先写 .downloading 再用 MoveFileW 改名），解压后修改 python312._pth 去掉 site 注释以启用 site-packages。

> **证据**：0x4024B8-0x402Axx 解密 URL；0x40486F MoveFileW；字符串 'python312._pth'、'#import site'/'import site'、'.downloading'
> 
> **来源**：`ev-000024` · `ev-000026` · `ev-000027`

### 6. 安装pip与依赖

`T1059.006` · 置信度 **高** · 静态

下载 get-pip.py 引导 pip，再从 hxxps://sltnnt[.]ru/cdn/5ef451455923 拉取 requirements.txt 并调用 Scripts\pip.exe 安装依赖，为后续 Python 载荷准备环境。

> **证据**：字符串 'get-pip.py'、'Scripts\pip.exe'、'requirements.txt'、'/cdn/5ef451455923'；安装逻辑位于 0x402494-0x406162
> 
> **来源**：`ev-000024` · `ev-000026`

### 7. 从CDN取加密载荷

`T1105` · 置信度 **高** · 静态

从 sltnnt[.]ru 的两个路径 /cdn/e/42a522313d92、/cdn/e/36f2c0035ef9 下载加密载荷；请求带 Chrome UA 与 x-cdn-origin-verify: trusted-upstream 头，响应经 base64 与 AES-256 解密后落盘。

> **证据**：0x407A78 下载→读文件→base64 解码→AES 密钥扩展（S-box 0x508180）→解密；密钥常量 0x4D01AC（44 字符 base64）
> 
> **来源**：`ev-000022` · `ev-000024` · `ev-000026` · `ev-000011` · `ev-000012`

### 8. 伪装目录落地

`T1036` · 置信度 **高** · 静态

所有运行时与载荷写入 %LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex，用看似系统组件的目录名降低人工排查概率。

> **证据**：解密串 'LOCALAPPDATA' + 'Microsoft\Windows\NtProfileIndex'（0x477C88/0x477CA4）
> 
> **来源**：`ev-000024` · `ev-000026`

### 9. 隐藏窗口起子进程

`T1059` · 置信度 **高** · 静态

用 CreateProcessW 启动解释器/载荷，创建标志 0x08000208（CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP|DETACHED_PROCESS），并在 STARTUPINFO 中隐藏窗口，命令行由多段参数以空格拼接。

> **证据**：0x405E2D call CreateProcessW；0x405DF2 mov dword [rsp+0x300],0x68；0x405E15 mov dword [rsp+0x28],0x8000208
> 
> **来源**：`ev-000027` · `ev-000024`

### 10. 沙箱内静默中止

`T1497.001` · 置信度 **中** · 动态

样本在隔离虚拟机中启动后仅存在自身单一进程，未产生子进程、未解析 sltnnt[.]ru/Polygon 域名、未建立连接，内存中未见注入或替换；与内置反虚拟机判定后崩溃退出的路径相符。

> **证据**：动态时间线：PID 6772 单进程；网络监控无样本相关 DNS/HTTP；内存扫描 13 个模块 0 可疑；ETW 仅 1 条进程创建事件
> 
> **来源**：`ref:4880d24b8a` · `ref:80cba8aa79` · `ev-000021`

### 11. 未见持久化变更

`T1547` · 置信度 **中** · 动态

运行动态窗口内，登录自启动 Run 键与服务清单与基线完全一致，未发现新增计划任务或服务，说明本阶段未落地持久化（持久化可能由未取回的第二阶段完成）。

> **证据**：动态遥测：采集前后 HKCU/HKLM Run 键仅系统基线自带项，服务表无新增
> 
> **来源**：`ref:4880d24b8a`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://sltnnt[.]ru` | 443 | download | 静态 | ⏳ 未观测 |
| http | `hxxps://polygon-rpc[.]com` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://rpc-mainnet.matic.quiknode[.]pro` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://polygon-public.nodies[.]app` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://1rpc[.]io/matic` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://polygon-bor-rpc.publicnode[.]com` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://api.zan[.]top/polygon-mainnet` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://polygon.rpc.subquery[.]network/public` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://endpoints.omniatech[.]io/v1/matic/mainnet/public` | 443 | c2 | 静态 | ⏳ 未观测 |
| other | `Polygon eth_call -> 0x9c0a507300fd902787bb193d80fca5ce6e1bff9a (selector 0xce6d41de)` | - | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python.zip`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python.exe`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\python312._pth`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\get-pip.py`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\Scripts\pip.exe`
- `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex\requirements.txt`

**注册表**

- `HARDWARE\DESCRIPTION\System\CentralProcessor\0（仅读取 ProcessorNameString）`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `sltnnt[.]ru` | 是 | 静态 |
| `rpc_endpoints` | `8 个 Polygon 公共 JSON-RPC 端点（hxxps://polygon-rpc[.]com、hxxps://1rpc[.]io/matic 等）` | 是 | 静态 |
| `contract_address` | `0x9c0a507300fd902787bb193d80fca5ce6e1bff9a` | 是 | 静态 |
| `contract_selector` | `0xce6d41de` | 是 | 静态 |
| `campaign_id` | `86a6fb53-1f5f-4f16-90a1-a45de0c96c3d` | 是 | 静态 |
| `install_path` | `%LOCALAPPDATA%\Microsoft\Windows\NtProfileIndex` | 是 | 静态 |
| `payload_urls` | `hxxps://sltnnt[.]ru/cdn/e/42a522313d92 ; hxxps://sltnnt[.]ru/cdn/e/36f2c0035ef9` | 是 | 静态 |
| `requirements_url` | `hxxps://sltnnt[.]ru/cdn/5ef451455923` | 是 | 静态 |
| `python_runtime_url` | `hxxps://www.python[.]org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip` | 是 | 静态 |
| `pip_bootstrap_url` | `hxxps://bootstrap[.]pypa[.]io/get-pip.py` | 是 | 静态 |
| `encryption_algo` | `AES-256（硬编码 base64 密钥）+ TLS 1.3` | 是 | 静态 |
| `http_headers` | `User-Agent: Chrome/120 x64；x-cdn-origin-verify: trusted-upstream` | 否 | 静态 |
| `env_var` | `PYTHONDONTWRITEBYTECODE` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭 AES/SHA/ChaCha 等密码学常量就判定为勒索软件或窃密程序；本样本静态逻辑是加载器，最终载荷未取回。
- 不要把 Polygon 公共 RPC 端点当作攻击者自有 C2 服务器；它们只是公链 JSON-RPC 服务，被用来承载 eth_call 死信箱查询。
- 不要声称样本已在分析环境中完成 Python 安装、依赖安装或第二阶段执行；动态窗口内未观测到任何外联与子进程。
- 不要认定存在注册表 Run 项、服务或计划任务持久化；动态遥测差分未发现新增项。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 未能取得 eth_call 返回的加密配置与 sltnnt[.]ru 上的第二阶段文件，最终载荷的功能（窃密/远控/勒索等）无法确认。
2. 反虚拟机检查（CPU 型号、开机时长、物理内存、系统盘容量）在分析环境命中，动态窗口内未观测到下载、子进程或持久化；动态结论仅覆盖“启动后静默”这一事实。
3. 网络监控仅记录到系统背景流量，没有样本相关 DNS/HTTP 请求，无法验证 C2 可用性或请求/响应格式。
4. AES 解密的具体模式与 IV 未完全还原，硬编码密钥仅确认以 base64 形式内嵌。
5. 无厂商引擎/YARA/公开沙箱命名可用于家族归属，family 为基于行为链的候选名。

## 证据索引

<details>
<summary>展开 25 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 |
| `ev-000002` | scan.imphash | imphash 73f461c771aef77ec43d53a0c54f0c8d |
| `ev-000010` | 字符串提取 | 明文/UTF16 字符串抽取，未命中 flag |
| `ev-000011` | 密码学常量识别 | AES S-box @0x106980 |
| `ev-000012` | 密码学常量识别 | AES 逆 S-box @0xD0A40 |
| `ev-000013` | 密码学常量识别 | SHA-256 初始常量 |
| `ev-000014` | 密码学常量识别 | SHA-1 初始常量 |
| `ev-000015` | 密码学常量识别 | MD5 常量 |
| `ev-000016` | 密码学常量识别 | CRC32 多项式 |
| `ev-000017` | 密码学常量识别 | CRC32 查表常量 |
| `ev-000018` | 密码学常量识别 | 标准 base64 字母表 |
| `ev-000019` | 密码学常量识别 | URL-safe base64 字母表 |
| `ev-000020` | decompile.function | entry 0x401000 反编译 |
| `ev-000021` | decompile.function | 主函数 0x401011 反编译：VM 检查、eth_call 组装、字符串解密 |
| `ev-000022` | decompile.function | 0x407A78 下载+AES 解密函数 |
| `ev-000023` | decompile.function | 0x40B452 HTTPS 客户端 |
| `ev-000024` | decompile.function | 0x402494 安装器：Python 运行时/pip/requirements/CDN 路径 |
| `ev-000025` | decompile.function | 0x4079ED 字符串比较/查找例程 |
| `ev-000026` | evidence.record | 离线滚动异或解密全部内置字符串（自述证据） |
| `ev-000027` | evidence.record | PE 解析 + IAT 调用点定位（自述证据） |
| `ref:4880d24b8a` | 动态分析平台 | 真实动态时间线：PID 6772 单进程，3 个内存转储，无子进程 |
| `ref:80cba8aa79` | dyn.run | CPU 仿真未产生 API/文件/网络行为 |
| `ref:6370c18a43` | unpack.antidebug | 静态反调试特征为 0 |
| `telemetry:ceeb921f` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 26 条 |
| `etw:ceeb921f:6772` | 进程事件监控 | 短命进程事件：ceeb921fdd7a1ef858274b6e96abadbeb87f150247e9816203f329c42648a7b8.exe（pid 6772；MD5=E878F09C1C2422B22BEBEC77EFB30D06,SHA256=CEEB921FDD7A1EF858274B6E96ABADBEB87F150247E9816203F329C42648A7B8,IMPHASH=73F461C771AEF77EC43D53A0C54F0C8D） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
