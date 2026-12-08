---
title: "恶意样本分析：VRM Stealer（PE · exe · c39e14bb）"
listTitle: "VRM Stealer · c39e14bb"
published: 2026-12-07
draft: false
description: "恶意（置信度中）：VRM Stealer · stealer/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["VRM Stealer", "stealer", "injector", "PE"]
family: "VRM Stealer"
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **VRM Stealer**（存疑） · 置信度 **中**
> 
> 别名：VRM、vrm new
> 
> 真实沙箱中样本解密自身代码段后，向 95wormbiggan[.]net 与 95catsharkboss[.]net 的 443/sync 发送携带样本专属鉴权头的 POST；随后将自身 PE 植入/替换 msedge.exe 并继续外联。静态同时确认浏览器凭据、钱包种子、Steam/Telegram 会话采集能力，判定为恶意窃密程序。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **VRM Stealer** · 别名 VRM、vrm new · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer · injector |
| 难度 | hard |
| 首次出现 | 2026-12-06 20:03:37 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密自身代码段</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">还原内置C2配置</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">外联主C2上报</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">切换备用C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">替换msedge进程</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c` |
| MD5 | _未记录_ |
| 大小 | 2,812,928 字节（2.7 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `5c90d3359635ed3a6d93f2f3aa40a270` |
| TLSH | `T1C7D52376E90B49C2E46285BCB91307524F01F9C20BD46B4D2B90DB0E7F9644B8F7AA6D` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 8.00（`.text`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **5** 条静态可得、**4** 条经动态分析取得。

### 1. 解密自身代码段

`T1027` · 置信度 **高** · 静态

入口 .init stub 使用滚动 XOR 算法解密整个 .text（初始 key 0xa031d56b，迭代乘 0x3cbaaf05、减 0x24a0795d，取高字节异或），解密后熵由 8.00 降至 6.59 并跳转 OEP 0x20A044。

> **证据**：entry rva 0x2BA000；XOR 循环位于 0x2BA0DC–0x2BA11E；OEP rva 0x20A044；.text 熵 8.00→6.59
> 
> **来源**：`ev-000003` · `ev-000028` · `ref:1fd6751927`

### 2. 还原内置C2配置

`T1027` · 置信度 **高** · 静态

FUN_1400ee350 用常量种子 0xE9D35325 驱动 PRNG，对 .rdata 中的 16 位表做异或，还原出宽字符主机、443 端口以及 /sync、/data 两个 URI；主流程另还原备用主机 95catsharkboss[.]net。

> **证据**：FUN_1400ee350 @ 0x1400ee350；种子 rva 0x296e48；主机表 rva 0x267010/0x267440；端口 0x1bb
> 
> **来源**：`ev-000022` · `ev-000028`

### 3. 外联主C2上报

`T1071.001` · 置信度 **高** · 动态

解析主 C2 后向 95wormbiggan[.]net:443/sync 发送 POST，Content-Type 为 text/plain，携带 X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1、X-Ts 时间戳、X-Campaign-ID: main；请求体以 EK:04 开头的十六进制公钥块提交。

> **证据**：动态网络监控：01:47:41 DNS 95wormbiggan[.]net，01:47:50 POST /sync，Host: 95wormbiggan[.]net，X-Auth-Token: VRM-…，X-Campaign-ID: main
> 
> **来源**：`ref:2881062d28` · `ev-000028`

### 4. 切换备用C2

`T1071.001` · 置信度 **高** · 动态

主 C2 会话后样本改用 95catsharkboss[.]net:443/sync，重复相同的 POST 与鉴权头，说明配置内置主/备 C2 容灾。

> **证据**：动态网络监控：01:49:19 起 DNS 95catsharkboss[.]net，随后多次 POST /sync，Host 与 X-Auth-Token 同上
> 
> **来源**：`ref:2881062d28` · `ev-000028`

### 5. 替换msedge进程

`T1055.012` · 置信度 **高** · 动态

内存取证在 msedge.exe（pid 5272）主模块发现 implanted_pe=1、is_pe_replaced=1，PE 头与节表均被改写；此后 C2 POST 由 msedge 进程发出，表明样本将自身映像植入/替换浏览器进程并借其外联。

> **证据**：内存取证 scan_report：implanted_pe=1、is_pe_replaced=1、ep_modified=1、sec_hdr_modified=1；网络监控显示 msedge.exe(5272) 向 95wormbiggan[.]net 发送同款 POST
> 
> **来源**：`ref:2881062d28`

### 6. 窃取浏览器数据

`T1555.003` · 置信度 **中** · 静态

代码枚举 Chrome/Edge/Brave/Opera 用户目录，读取 Local State、Cookies、Login Data、Web Data 等文件；通过 DPAPI 解出浏览器主密钥，再用 BCrypt AES-GCM 解密凭据与 Cookie。

> **证据**：字符串：\Local State、Chrome、Edge、Brave、Opera/Opera GX、sqlite；导入：BCryptOpenAlgorithmProvider/BCryptDecrypt/RegGetValueW/SHGetKnownFolderPath/FindFirstFileW
> 
> **来源**：`ref:f81480e406` · `ev-000018` · `ev-000028`

### 7. 提取Phantom种子

`T1555.003` · 置信度 **高** · 静态

扫描浏览器扩展存储中的 .phantom-labs.vault.seed.、vault/vaultV2 与 keyRing 结构，按 JSON 中的 salt/nonce/iterations/digest/kdf 字段解密，输出 SEED_PHRASE|0x 与 PRIVATE_KEY|0x 标记的助记词/私钥。

> **证据**：字符串 .phantom-labs.vault.seed.、SEED_PHRASE|0x、PRIVATE_KEY|0x；FUN_140191cd0 @ 0x140191cd0 对 Phantom 种子做 memcmp；FUN_140190c00 组装 encrypted/nonce/salt/iterations/digest/kdf JSON
> 
> **来源**：`ev-000025` · `ev-000026` · `ev-000028`

### 8. 收集Steam与Telegram

`T1539` · 置信度 **中** · 静态

枚举 Steam 的 loginusers.vdf、ConnectCache、ssfn 与 Telegram tdata，提取 account/token/steamid/web_secure 等会话字段，作为窃密结果的一部分上报。

> **证据**：字符串：tdata\、steamid:、token:、web_secure:、ConnectCache、loginusers、# diag: cookies/accounts
> 
> **来源**：`ev-000018` · `ev-000028`

### 9. 伪装浏览器UA

`T1036.005` · 置信度 **高** · 动态

每次 /sync 请求从 Firefox、Chrome、Edge、Opera 的多个版本 User-Agent 中随机选择，使 C2 流量混入正常浏览器请求。

> **证据**：动态网络监控：多次 POST /sync 的 User-Agent 在 Firefox/137.0、Chrome/134–136、Edge/136、OPR/120 之间切换，Host 与鉴权头不变
> 
> **来源**：`ref:2881062d28`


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
| http | `hxxps://95wormbiggan[.]net/sync` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://95wormbiggan[.]net/data` | 443 | exfil | 动态 | 已观测 |
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://95catsharkboss[.]net/data` | 443 | exfil | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%LOCALAPPDATA%\Google\Chrome\User Data`（上下文）
- `%LOCALAPPDATA%\Microsoft\Edge\User Data`（上下文）
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data`（上下文）
- `%APPDATA%\Opera Software\Opera Stable`（上下文）
- `%APPDATA%\Telegram Desktop\tdata`（上下文）
- `%APPDATA%\Steam`（上下文）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net;95catsharkboss[.]net` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri_sync` | `/sync` | 是 | 动态 |
| `c2_uri_data` | `/data` | 是 | 静态 |
| `http_auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | 是 | 动态 |
| `campaign_id` | `main` | 是 | 动态 |
| `api_key` | `X-API-Key: JmenoXkPunQs1Aui5k9Og` | 否 | 静态 |
| `encryption_algo` | `ECDH-P256 key exchange; AES-GCM payload encryption; PBKDF2/HMAC-SHA256; DPAPI for browser master keys` | 是 | 静态 |
| `user_agent` | `每次请求从 Firefox/Chrome/Edge/Opera 的浏览器 UA 中随机选取` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://95wormbiggan[.]net/sync`、`hxxps://95wormbiggan[.]net/data`、`hxxps://95catsharkboss[.]net/sync`、`hxxps://95catsharkboss[.]net/data`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：`%LOCALAPPDATA%\Google\Chrome\User Data`、`%LOCALAPPDATA%\Microsoft\Edge\User Data`、`%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` 属受影响/环境路径，仅作排查上下文；结合文件时间与进程树确认是否被利用。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 BCrypt/AES-GCM 与文件遍历就判定为勒索软件；本次未观测到文件加密、扩展名改写或勒索信。
- 不能把 msedge 的 C2 请求解释为浏览器自身更新或遥测；请求携带样本专属 X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1 与 X-Campaign-ID: main，且内存取证显示 msedge 主模块被替换。
- 不能把 95catsharkboss[.]net 的短时无响应视为失陷失败；样本具备主/备 C2 切换与重试逻辑。
- 不能把遥测中出现的 WinDivert 服务安装归因于样本；该项属于分析环境基础设施。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是 |

**局限与待验证**

1. 静态解密后的 .text 镜像仅用于反编译，未回填入口点与重建节表，因此未作为独立可执行文件再次运行。
2. /data 端点与 X-API-Key 头未在本次网络监控会话中出现，按静态解密结果记录并将 /data 标为待动态确认。
3. 未观测到服务、计划任务、Run 键等持久化行为，也未观察到载荷落地文件，因此 host_iocs 的持久化项留空。
4. 浏览器凭据、Steam/Telegram 采集与剪贴板监听主要由字符串、导入和反编译路径支持，未能逐项取得运行时文件读取事件。
5. 家族命名依据 PDB 项目名 vrm new 与动态请求头 VRM- 前缀，公开家族库无同名条目互证，保留不确定性。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | SHA-256/MD5/SHA-1 与文件大小 2,812,928 字节 |
| `ev-000003` | scan.entropy | .text 熵 8.00，提示代码段被加密/压缩 |
| `ev-000012` | 样本分诊 | 加壳可能性 20%，存在可写可执行 .text |
| `ev-000018` | 字符串提取 | 抽取 ASCII 12,862 条、UTF-16LE 580 条字符串 |
| `ev-000021` | decompile | 主函数 FUN_1400eec60 包含配置加载、重试、C2 客户端与请求组装 |
| `ev-000022` | decompile | FUN_1400ee350 解密宽字符 C2 主机、端口与 /sync、/data |
| `ev-000025` | decompile | FUN_140190c00 组装 encrypted/nonce/salt/iterations/digest/kdf JSON |
| `ev-000026` | decompile | FUN_140191cd0 匹配 .phantom-labs.vault.seed. 钱包种子 |
| `ev-000028` | evidence.record | 自写脚本还原 .text 解密、C2 配置与关键字符串 |
| `ref:1fd6751927` | disasm.function | 入口 .init stub 的 PE 校验与滚动 XOR 解密循环 |
| `ref:f81480e406` | 导入表解析 | BCrypt、DPAPI、RegGetValueW、剪贴板与文件遍历导入面 |
| `ref:2881062d28` | 动态分析平台 | 真实沙箱引爆时间线、双 C2 POST /sync 网络记录、msedge.exe 内存取证与注入证据 |
| `c2_evidence:c39e14bb` | 连接证据提取 | 动态网络监控记录到 30 次到 95catsharkboss[.]net:443, 95wormbiggan[.]net:443 的连接尝试；未捕获完整会话 |
| `telemetry:c39e14bb` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 149 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:c39e14bb:7440` | 进程事件监控 | 短命进程事件：c39e14bbc7212839981464487396fb6a92030f53a0991db9d775fec5992fdc3c.exe（pid 7440；MD5=EF94464983398766DCFFF2412AF167F0,SHA256=C39E14BBC7212839981464487396FB6A92030F53A0991DB9D775FEC5992FDC3C,IMPHASH=5C90D3359635ED3A6D93F2F3AA40A270） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
