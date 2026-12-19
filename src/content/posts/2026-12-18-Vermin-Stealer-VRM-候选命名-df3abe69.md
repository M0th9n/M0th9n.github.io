---
title: "恶意样本分析：Vermin Stealer（VRM，候选命名） · （PE · exe · df3abe69）"
listTitle: "Vermin Stealer（VRM，候选命名） · df3abe69"
published: 2026-12-18
draft: false
description: "恶意（置信度低）：Vermin Stealer（VRM，候选命名） · stealer/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Vermin Stealer（VRM，候选命名）", "stealer", "injector", "PE"]
family: "Vermin Stealer（VRM，候选命名）"
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Vermin Stealer（VRM，候选命名）**（存疑） · 置信度 **低**
> 
> 别名：VRM、VRM Stealer
> 
> 样本为多层加壳的信息窃取器：外层保护壳在 xzaxyod 节内以交错存储 + AES-256-CBC + XPRESS_HUFF 压缩保存内层载荷，运行时在私有可执行内存中展开 2.85MB 的内层 PE 并二次异或解密 .text；内层载荷具备浏览器 Cookie/凭据、Telegram tdata、Steam 会话、加密钱包助记词/私钥、剪贴板监听等窃密能力。动态沙箱中样本实际运行并派生 msedge.exe 进程，用自身映像替换其内存映像后继续运行，随后持续向两个轮换域名 45mousestripdog[.]net 与 45dogcatmouse[.]net 的 443 端口发送 HTTPS POST /sync 请求（分析窗口内 30 次，请求体为 EK: 开头的加密数据，带 X-Auth-Token 与 X-Campaign-ID: main 头）。恶意性与窃密/C2 行为均有静态解包与动态行为双重证据。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Vermin Stealer（VRM，候选命名）** · 别名 VRM、VRM Stealer · _存疑_ |
| 置信度 | **低** |
| 行为类 | stealer · injector |
| 难度 | hard |
| 首次出现 | 2026-12-16 07:50:07 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置加密载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内存中映射内层PE</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">替换msedge进程映像</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">轮换域名外联C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器Cookie</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5` |
| MD5 | _未记录_ |
| 大小 | 5,945,856 字节（5.7 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `efb4b0135f69d21698fc0eb5cd843dcb` |
| TLSH | `T149563369B5A401F6C07B50758A621C2BE7B234268BB1A2EF43B503726E33DD14D7FB15` |
| 编译时间 | 2022-02-08 23:14:38 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.47（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **7** 条静态可得、**3** 条经动态分析取得。

### 1. 解密内置加密载荷

`T1140` · 置信度 **高** · 静态

外层保护壳在 xzaxyod 节中按 0x90/0xb0 交错方式提取 0x27a110 字节密文；用 xorshift32(0x47adeece) 生成密钥流并与节头 +0x8/+0x28 字节异或得到 32 字节 AES-256 key 与 16 字节 IV，经 AES-256-CBC 解密后调用 XPRESS_HUFF 解压为 0x2ae837 字节容器，再由容器头与 7 个节描述重建内层 PE。

> **证据**：0x1400024e0 定位魔数 0x3b8ed4ef545b8683 的 xzaxyod 节；0x140003e90 调用 0x140003830（BCryptDecrypt/AES-CBC）与 ntdll!RtlDecompressBufferEx；0x140003cd0/0x140004310 生成 xorshift32 密钥流；解包脚本结果 ev-000053
> 
> **来源**：`ev-000017` · `ev-000019` · `ev-000022` · `ev-000023` · `ev-000053`

### 2. 内存中映射内层PE

`T1620` · 置信度 **高** · 动态

将解压后的容器在私有可执行内存中按 PE 头重建 7 个节、修复重定位与导入，并跳转内层 OEP 执行；内层映像不在模块链中且磁盘无落地文件。

> **证据**：0x140004e20 复制节区、处理重定位与导入并创建线程；动态内存取证在 0x140000000 发现 0x2bd000 私有 PE（7 节，非已加载模块，保护属性 0x40）
> 
> **来源**：`ev-000021` · `call:call_5ad1873afe4d42a88ffde1d0` · `call:call_3834633310154a2a891563a3`

### 3. 替换msedge进程映像

`T1055.012` · 置信度 **高** · 动态

派生 msedge.exe（命令行 --browser=edge --no-first-run --no-default-browser-check --no-startup-window），用样本自身外层 PE 映像（8 节，含 xzaxyod/.retplne，入口 0x6390）替换其内存映像，并在该进程内运行解密后的窃密载荷继续 C2 通信。

> **证据**：进程创建记录出现 msedge.exe PID 1792；内存取证显示模块 0x2d791720000 的 PE 头/节表被替换且入口为 0x6390；该进程 minidump 含 VRM- 元数据模板与 X-Auth-Token/X-Campaign-ID 头字符串；后续 /sync 请求来自 msedge.exe (1792)
> 
> **来源**：`call:call_bda97dec511843a2b1793379` · `call:call_5ad1873afe4d42a88ffde1d0` · `call:call_8182c464339240e1ac3a34d8` · `call:call_68ff8fef85404f46a798c94b`

### 4. 轮换域名外联C2

`T1071.001` · 置信度 **高** · 动态

向 45mousestripdog[.]net 与 45dogcatmouse[.]net 的 443 端口发送 HTTPS POST /sync，请求头包含 X-Auth-Token（VRM- 前缀）、X-Ts 与 X-Campaign-ID: main，UA 在多个 Chrome/Edge/Opera 版本间轮换，请求体为 133 字节的 EK:04 十六进制密文；分析窗口内共观测到 30 次请求（18 次+12 次）。

> **证据**：网络监控日志多次记录 POST /sync HTTP/1.1、Host: 45mousestripdog[.]net/45dogcatmouse[.]net、X-Campaign-ID: main、Content-Length: 133 与 EK:04 密文体；进程审计显示 DNS 解析来自样本进程 PID 4436 与替换后的 msedge.exe PID 1792
> 
> **来源**：`call:call_bad18a6b028e4f54a05c132c` · `call:call_417c4b3c8c7c494ba933099d` · `call:call_c3554c2c2771441db1287894` · `call:call_5ad1873afe4d42a88ffde1d0`

### 5. 窃取浏览器Cookie

`T1539` · 置信度 **高** · 静态

枚举 Chrome/Edge/Brave/Opera/Opera GX 的用户数据目录，读取 \Local State 与 Cookies/登录数据库及 LevelDB 日志文件，解密 Chromium 加密密钥并提取会话 Cookie。

> **证据**：解密后字符串含 Chrome、Edge、Brave、Opera、Opera GX、\Local State、.log/.ldb/LOG、ReadCookie/SetCookie、[DPAPI failed]、[AES-GCM failed]、[no AES key]；内层导入 bcrypt.dll 的 BCryptOpenAlgorithmProvider/BCryptDecrypt/BCryptDeriveKey/BCryptImportKeyPair 等
> 
> **来源**：`ev-000053` · `call:call_f8bb4e6b34ba423084e86836` · `call:call_ae306b2f2ae746b6b67e3db6`

### 6. 提取Telegram会话

`T1555` · 置信度 **高** · 静态

递归遍历 Telegram Desktop 的 tdata 目录（tdata、cache、mediaCache、emoji_cache、user_data、stickers、dumps、temp 等）并提取会话与密钥材料。

> **证据**：字符串 "tdata\\" 与 UTF-16 路径项 tdata/cache/emoji_cache/mediaCache/user_data/stickers/dumps/temp；配合 DPAPI/AES-GCM 解密代码路径
> 
> **来源**：`call:call_f8bb4e6b34ba423084e86836` · `call:call_f1ce3ec3fe6d4fdc8386f3f8` · `ev-000053`

### 7. 解析Steam账户令牌

`T1555` · 置信度 **高** · 静态

读取 Steam loginusers.vdf 与本地 ConnectCache，解析 steamid、account、web_secure 与 token 字段以窃取 Steam 账户会话凭据。

> **证据**：字符串 "# diag: loginusers"、"steamid: "、"account: "、"web_secure: "、"token: "、"ConnectCache"、"# diag: account_no_token: "
> 
> **来源**：`call:call_f8bb4e6b34ba423084e86836` · `call:call_f1ce3ec3fe6d4fdc8386f3f8`

### 8. 提取加密钱包助记词

`T1555` · 置信度 **高** · 静态

收集浏览器扩展与本地存储中的钱包种子/私钥（Phantom vault seed、vault/vaultMap、vaultV2），以 SEED_PHRASE|0x / PRIVATE_KEY|0x 标记整理，并构造余额、质押与奖励查询路径。

> **证据**：字符串 ".phantom-labs.vault.seed."、"vault/vaultMap"、"vaultV2"、"SEED_PHRASE|0x"、"PRIVATE_KEY|0x"、"/balances/"、"/delegations/"、"/accounts/"、"/unbonding_delegations/"、"/rewards/"
> 
> **来源**：`call:call_f8bb4e6b34ba423084e86836` · `ev-000053`

### 9. 注册剪贴板监听窗口

`T1115` · 置信度 **中** · 静态

创建窗口并调用 AddClipboardFormatListener 注册剪贴板变更监听，通过 GetMessageW 消息循环持续获取剪贴板更新。

> **证据**：USER32 导入 AddClipboardFormatListener/RemoveClipboardFormatListener/CreateWindowExW/GetMessageW/DispatchMessageW
> 
> **来源**：`call:call_ae306b2f2ae746b6b67e3db6` · `ev-000038`

### 10. 哈希解析系统API

`T1027` · 置信度 **高** · 静态

遍历 PEB 已加载模块链表，以 hash=0x1505*0x21^c^0x99002e10 计算导出名哈希，按需定位 kernel32/ntdll/kernelbase/bcrypt 及所需 API（LoadLibraryA/W、GetProcAddress、BCrypt*、RtlDecompressBufferEx 等），并动态加载 winhttp.dll，规避静态导入线索。

> **证据**：0x140001490/0x1400014c0 计算导出名哈希；0x140001280 解析与转发 api-/ext- 模块；0x140001440 按哈希取模块；动态内存取证显示 winhttp.dll 被延迟加载
> 
> **来源**：`ev-000028` · `ev-000029` · `ev-000025` · `ev-000024` · `ev-000030` · `call:call_3834633310154a2a891563a3`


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
| http | `hxxps://45mousestripdog[.]net/sync` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://45dogcatmouse[.]net/sync` | 443 | c2 | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%LOCALAPPDATA%\Google\Chrome\User Data`（上下文）
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State`（上下文）
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data`（上下文）
- `%APPDATA%\Opera Software\Opera Stable`（上下文）
- `%APPDATA%\Telegram Desktop\tdata`（上下文）
- `%APPDATA%\Steam\config\loginusers.vdf`（上下文）
- `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`（上下文）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `45mousestripdog[.]net; 45dogcatmouse[.]net` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/sync` | 是 | 动态 |
| `campaign_id` | `main` | 是 | 动态 |
| `auth_token` | `VRM-x9k4p2Q8…（前缀保留，截断）` | 是 | 动态 |
| `user_agent_rotation` | `Chrome 134/135/136、Edge 135、Opera 120 等多个浏览器 UA 轮换` | 否 | 动态 |
| `request_body_format` | `POST 体 133 字节："EK:04" + 64 字节十六进制密文（每次请求长度一致）` | 否 | 动态 |
| `loader_encryption` | `AES-256-CBC + XPRESS_HUFF 容器；key/IV 由 xorshift32(0x47adeece) 与节头字节异或派生；.text 由 xorshift32 流二次异或解密` | 否 | 静态 |
| `browser_crypto` | `DPAPI + AES-GCM（Chromium Local State/密钥与本地存储 vault 解密）` | 否 | 静态 |
| `exfil_metadata` | `VRM-%04d%02d%02d 目录/元数据模板，_meta.json 含 file_count/timestamp/competition_id/build_id/hwid/module 字段` | 否 | 静态 |
| `target_browsers` | `Chrome, Edge, Brave, Opera, Opera GX` | 否 | 静态 |
| `target_apps` | `Telegram Desktop tdata、Steam loginusers/ConnectCache、Phantom 等浏览器钱包 vault` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://45mousestripdog[.]net/sync`、`hxxps://45dogcatmouse[.]net/sync`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：`%LOCALAPPDATA%\Google\Chrome\User Data`、`%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State`、`%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` 属受影响/环境路径，仅作排查上下文；结合文件时间与进程树确认是否被利用。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭版本资源中的 Shure Incorporated / MOTIV App / SHUREMotiv.exe 字符串认定样本是合法软件；该资源信息可被伪造或冒用。
- 本次未观察到勒索加密、擦除、蠕虫传播或大规模横向移动，不应标记为 ransomware/wiper/botnet。
- 分析窗口中每次 C2 请求体都是 133 字节的 EK: 加密数据，且测试环境为干净环境，不能据此宣称已观测到具体浏览器/钱包数据的成功外传规模。
- 未观察到注册表 Run 键、服务、计划任务或磁盘落地文件，不应声称样本已实现持久化。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `036e1b2043916e424a7bba1825953f1a8119e4e4a69df93928d4305af2e13054`） |

**局限与待验证**

1. 动态沙箱为干净环境，未预置浏览器、Telegram、Steam 或钱包数据，因此窃取目标与解密能力主要由静态字符串、导入表和代码路径证实，未观测到实际批量敏感数据外传内容。
2. C2 请求体统一为 133 字节的 EK: 密文，未取得可解密的明文内容或面板业务响应体；仅确认真实沙箱中样本与替换后的 msedge 进程完成了对两个 C2 域名的 HTTPS POST /sync 请求。
3. 包内 .text 由运行时 xorshift 流二次解密，本次完整还原了映像与关键字符串，但未逐一反编译全部 4642 个函数，部分细节（如具体上传打包逻辑）按证据强度降级。
4. 未观察到注册表持久化、服务、计划任务或磁盘落地文件；在非沙箱环境是否触发其他阶段无法由本次观测排除。
5. 进程审计中 msedge.exe(1792) 的父进程字段被截断，将其判定为样本派生并替换映像，依据是时间线、映像内容（8 节且入口 0x6390 与样本一致）及后续 C2 通信来源。

## 证据索引

<details>
<summary>展开 34 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 sha256=df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5，大小 5945856 |
| `ev-000002` | scan.imphash | 外层 imphash=efb4b0135f69d21698fc0eb5cd843dcb |
| `ev-000015` | decompile.ghidra | __scrt_common_main_seh 反编译，定位用户主函数 FUN_140002a30 |
| `ev-000016` | decompile.ghidra | 主函数 FUN_140002a30 反编译：解析 xzaxyod 节并调用解包/解密函数 |
| `ev-000017` | decompile.ghidra | FUN_1400024e0 按魔数 0x3b8ed4ef545b8683 定位 xzaxyod 节 |
| `ev-000019` | decompile.ghidra | FUN_140003e90 调 AES-CBC 解密与 RtlDecompressBufferEx 并解析容器 |
| `ev-000022` | decompile.ghidra | FUN_140003cd0 xorshift32 密钥流异或生成长 32 字节密钥 |
| `ev-000023` | decompile.ghidra | FUN_140003830 解析 bcrypt.dll API 执行 AES-CBC（BCryptDecrypt） |
| `ev-000021` | decompile.ghidra | FUN_140004e20 内存重建内层 PE、修复导入/重定位并跳转执行 |
| `ev-000028` | decompile.ghidra | FUN_140001490 导出名哈希函数：0x1505*0x21^c^0x99002e10 |
| `ev-000029` | decompile.ghidra | FUN_1400014c0 UTF-16 导出名哈希函数 |
| `ev-000025` | decompile.ghidra | FUN_140001280 按哈希解析模块导出并支持 api-/ext- 转发 |
| `ev-000024` | decompile.ghidra | FUN_140001440 按哈希取模块句柄/调用导出 |
| `ev-000030` | decompile.ghidra | FUN_140001080 修正模块名并计算模块哈希 |
| `ev-000031` | decompile.ghidra | FUN_1400056c0 经 ntdll/kernelbase 解析函数（含 RtlUserThreadStart、NtContinue 等） |
| `ev-000052` | decompile.ghidra | 内层映像入口 WinMainCRTStartup @ 0x14020b0a4（rva 0x20b0a4） |
| `ev-000053` | evidence.record | Python 复现解包链并得到 stage2/stage3/stage4 映像哈希及窃密字符串集合 |
| `call:call_ae306b2f2ae746b6b67e3db6` | 导入表解析 | 内层重建 PE 导入表：KERNEL32/USER32/ADVAPI32/SHELL32/ole32/OLEAUT32/bcrypt，含剪贴板监听与 BCrypt 非对称/对称 API |
| `call:call_f1ce3ec3fe6d4fdc8386f3f8` | 字符串提取 | 内层 .rdata 明文字符串：tdata、Phantom vault、Steam loginusers 等窃密特征 |
| `call:call_f8bb4e6b34ba423084e86836` | bash | 解密后字符串扫描：Chrome/Edge/Brave/Opera、Local State、tdata、vault、SEED_PHRASE\|0x 等 |
| `call:call_5ad1873afe4d42a88ffde1d0` | 动态分析平台 | 动态沙箱执行：候选进程 PID 4436，内存取证在 0x140000000 发现内层 PE，后续捕获 DNS/进程/内存转储产物 |
| `call:call_b2fea041352d4adb8b5db908` | bash | 读取动态沙箱产物清单与时间线（zip 内含内存转储、网络日志、遥测） |
| `call:call_3834633310154a2a891563a3` | bash | 内存扫描报告与模块列表：0x140000000 私有 PE 7 节植入、winhttp.dll 按需加载 |
| `call:call_bad18a6b028e4f54a05c132c` | bash | 网络监控日志解析：捕获样本进程发起的 HTTPS POST /sync 与 X-Auth-Token/X-Campaign-ID 头 |
| `call:call_c3554c2c2771441db1287894` | bash | 网络日志汇总：45mousestripdog[.]net 18 次、45dogcatmouse[.]net 12 次请求 |
| `call:call_417c4b3c8c7c494ba933099d` | bash | 逐请求核对：30 次 POST /sync，Content-Length 均为 133，体为 EK:04 + 64 字节十六进制密文 |
| `call:call_08e56aa4eaee4211819d03ea` | bash | 系统遥测与 DNS 事件解析：样本进程 4436 与 msedge.exe 1792 解析两个 C2 域名 |
| `call:call_bda97dec511843a2b1793379` | bash | 进程创建事件：msedge.exe PID 1792 于 00:38:13 以 --no-startup-window 启动 |
| `call:call_8182c464339240e1ac3a34d8` | bash | msedge 进程 minidump 中出现 X-Campaign-ID、X-Auth-Token 与 VRM- 元数据模板，证实载荷在该进程内运行 |
| `call:call_68ff8fef85404f46a798c94b` | bash | msedge 进程模块转储为样本外层映像（8 节含 xzaxyod/.retplne，入口 0x6390） |
| `dynamic_plan:df3abe69` | PE 结构解析 | 纯字节预检类型 pe_exe，建议档位 windows_sandbox，反调试分级 crt_runtime_boilerplate |
| `c2_evidence:df3abe69` | 连接证据提取 | 动态网络监控记录到 30 次到 45dogcatmouse[.]net:443, 45mousestripdog[.]net:443 的连接尝试；未捕获完整会话 |
| `telemetry:df3abe69` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 154 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:df3abe69:4436` | 进程事件监控 | 短命进程事件：df3abe694eb4987e116fa495cc0498397f58f8a6f21375223571fcd8162e3cf5.exe（pid 4436；MD5=5CE96790BB359D31027327FFD1DE6758,SHA256=DF3ABE694EB4987E116FA495CC0498397F58F8A6F21375223571FCD8162E3CF5,IMPHASH=EFB4B0135F69D21698FC0EB5CD843DCB） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
