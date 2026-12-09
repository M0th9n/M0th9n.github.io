---
title: "恶意样本分析：UnknownReflectiveLoader-HTTPS-Implant（PE · exe · c878f69a）"
listTitle: "implant/rat/loader · c878f69a"
published: 2026-12-08
draft: false
description: "恶意（置信度中）：UnknownReflectiveLoader-HTTPS-Implant · implant/rat/loader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["implant", "rat", "loader", "PE"]
behaviors: ["implant", "rat", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **UnknownReflectiveLoader-HTTPS-Implant**（存疑） · 置信度 **中**
> 
> 别名：VRM-token HTTPS beacon、自定义反射式 PE 加载器
> 
> 静态反编译显示这是一个自定义反射式 PE 加载器：在自身 tudkipt 节中按魔数 0x814BCEC3F684A76E 定位加密载荷，按 240 字节数据/240 字节间隔抽取密文，再用运行期解出的 BCrypt AES-256-CBC 与 XPRESS-Huffman 解出内部镜像，并手工完成内存映射、重定位、按哈希解析导入、改保护、建线程与入口调用，随后擦除密文。真实动态分析中，同一进程内出现 2.89 MB、8 个节、位于 0x140000000 的未登记 MEM_PRIVATE PE 并执行；该进程随后持续以 443 端口向 95wormbiggan[.]net 与 95catsharkboss[.]net 的 /sync 发送带固定令牌与 campaign 标识的加密心跳。加载器 + 内存植入 + 远程心跳组合，判定为恶意远程控制植入体，置信度高。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **UnknownReflectiveLoader-HTTPS-Implant** · 别名 VRM-token HTTPS beacon、自定义反射式 PE 加载器 · _存疑_ |
| 置信度 | **中** |
| 行为类 | implant · rat · loader |
| 难度 | medium |
| 首次出现 | 2026-12-06 20:03:30 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">定位内嵌加密载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">错位抽取密文</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">动态解密API名</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">派生密钥解密镜像</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">内存植入未登记PE</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91` |
| MD5 | _未记录_ |
| 大小 | 5,367,296 字节（5.1 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `fd6b7ebcad0acc799a0aabb505b81c37` |
| TLSH | `T1A8462382B7D125E8E5B3913907424255E7BAF4288B24EFEF06904B75BF277D51C3AB02` |
| 编译时间 | 2020-08-21 15:59:35 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.51（`.pdata`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **7** 条静态可得、**4** 条经动态分析取得。

### 1. 定位内嵌加密载荷

`T1027` · 置信度 **高** · 静态

遍历自身节表，取原始大小大于 0x4F 且节起始 8 字节等于 0x814BCEC3F684A76E 的节（样本中为 tudkipt，文件偏移 174592）作为加密装载体。

> **证据**：0x140002D10 节扫描；tudkipt 起始魔数 0x814BCEC3F684A76E
> 
> **来源**：`ev-000017` · `ev-000001`

### 2. 错位抽取密文

`T1027` · 置信度 **高** · 静态

按每 0xF0 字节数据后跳过 0xF0 字节的规则，从载荷区抽出 0x279B20 字节密文，增加直接提取难度。

> **证据**：0x140003000 循环：memcpy(min(size-dst,0xF0)) 后 src += 0xF0*2
> 
> **来源**：`ev-000015` · `ev-000033`

### 3. 动态解密API名

`T1027` · 置信度 **高** · 静态

以 UTF-16 逐字 XOR 还原 bcrypt.dll、AES、ChainingModeCBC 等字符串，运行期再解析所需加密 API，避免明文导入。

> **证据**：0x140003880：DAT_14001C530^0x29 → bcrypt.dll；DAT_14001C550^0xF1 → ChainingModeCBC
> 
> **来源**：`ev-000019` · `ev-000024`

### 4. 派生密钥解密镜像

`T1140` · 置信度 **高** · 静态

用 xorshift32(seed=0x8F64369F) 对载荷头 32 字节与 16 字节材料逐块异或，派生 AES-256 密钥与 IV，BCryptDecrypt 以 PKCS7 解出 0x279B1F 字节压缩数据。

> **证据**：0x140003FE0 派生 32 字节密钥；0x140003E10 派生 16 字节 IV；BCryptGenerateSymmetricKey/BCryptDecrypt
> 
> **来源**：`ev-000020` · `ev-000019` · `ev-000033`

### 5. 解压序列化镜像

`T1140` · 置信度 **高** · 静态

通过模块名哈希 0xB8D35B10 找到 kernel32，再按哈希取 RtlGetCompressionWorkSpaceSize 与 RtlDecompressBufferEx（格式 4，XPRESS-Huffman），把解密数据还原为带配置魔数的镜像结构。

> **证据**：0x140004220 调用 FUN_140001000(0xB8D35B10) 后调用 RtlDecompressBufferEx 风格函数（fmt=4）
> 
> **来源**：`ev-000018` · `ev-000016`

### 6. 手工映射并执行PE

`T1620` · 置信度 **高** · 静态

解析配置头（魔数 0x3E8F4A71C62B9D05、ImageBase 0x140000000、8 个节），分配 RWX 内存、应用重定位、按哈希解析导入、设置节保护、创建线程并直接调用映像入口。

> **证据**：0x140004C50：VirtualAlloc → 重定位 → 导入哈希解析 → VirtualProtect → CreateThread → call entry
> 
> **来源**：`ev-000023` · `ev-000021` · `ev-000025`

### 7. 擦除内嵌载荷

`T1070` · 置信度 **高** · 静态

加载完成后把 tudkipt 节改为可写、清零其内容并恢复只读保护，抹去密文与解密痕迹。

> **证据**：0x1400059B0：VirtualProtect(blob,size,4) → 清零 → VirtualProtect(blob,size,1)
> 
> **来源**：`ev-000022`

### 8. 内存植入未登记PE

`T1620` · 置信度 **高** · 动态

动态沙箱中同一进程内出现 2,890,160 字节、8 个节的 x64 PE，基址 0x140000000，映射类型 MEM_PRIVATE，且不在已加载模块列表中，内存取证判定为植入 PE 并成功转储。

> **证据**：动态沙箱：pid 8032 转储模块 140000000，module_size=0x2BE000，MEM_PRIVATE，is_listed_module=0，implanted_pe=1
> 
> **来源**：`863aeb4b9c`

### 9. HTTPS心跳回连C2

`T1071.001` · 置信度 **高** · 动态

进程 8032 通过 443 端口向 95wormbiggan[.]net 发送 POST /sync，头部固定 X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1、X-Campaign-ID: main、X-Ts，正文为 133 字节 EK: 前缀十六进制数据，并周期性重复。

> **证据**：网络监控日志：pid 8032 TCP 192.0.2[.]123:443，POST /sync，Host: 95wormbiggan[.]net，X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1
> 
> **来源**：`863aeb4b9c`

### 10. 切换备用C2域名

`T1008` · 置信度 **高** · 动态

同一进程在运行后段改用 95catsharkboss[.]net，继续以相同的 /sync、令牌与 campaign 标识发送心跳，表现为主备 C2 切换。

> **证据**：网络监控日志 02:24:11 起 pid 8032 POST /sync，Host: 95catsharkboss[.]net，X-Campaign-ID: main
> 
> **来源**：`863aeb4b9c`

### 11. 植入体加密与探测面

`T1573.002` · 置信度 **中** · 动态

内层 PE 导入 BCrypt 密钥对生成、SecretAgreement、DeriveKey、加解密与哈希接口，以及 ImpersonateSelf/RevertToSelf、GetUserNameW、注册表查询、临时文件、文件映射与静态链接的 SQLite，具备会话非对称加密、环境探测与本地数据存储能力。

> **证据**：内存转储导入表：bcrypt.BCryptSecretAgreement/GenerateKeyPair/DeriveKey/Encrypt，advapi32.ImpersonateSelf，SQLite 字符串
> 
> **来源**：`ev-000027` · `863aeb4b9c`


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
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net,95catsharkboss[.]net` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/sync` | 是 | 动态 |
| `http_method` | `POST` | 是 | 动态 |
| `auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | 是 | 动态 |
| `campaign_id` | `main` | 是 | 动态 |
| `beacon_body_prefix` | `EK:` | 否 | 动态 |
| `user_agent` | `轮换的 Chrome/Edge/Firefox UA` | 否 | 动态 |
| `payload_magic` | `0x814BCEC3F684A76E` | 是 | 静态 |
| `config_magic` | `0x3E8F4A71C62B9D05` | 是 | 静态 |
| `loader_encryption` | `AES-256-CBC (BCrypt) + XPRESS-Huffman` | 是 | 静态 |
| `implant_crypto` | `BCrypt ECDH/ECIES (GenerateKeyPair/SecretAgreement/DeriveKey)` | 否 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://95wormbiggan[.]net/sync`、`hxxps://95catsharkboss[.]net/sync`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为勒索软件：未观测到文件加密批量改写、扩展名变更或勒索信，BCrypt 使用场景为会话密钥交换与载荷解密。
- 不能断言存在持久化：遥测中未见该进程创建服务、计划任务或自启动注册表写入；导入的 Reg* 接口仅见查询用途。
- 不能断言家族归属：无厂商命名、数字签名或同源代码比对证据，family 字段为候选。
- 不能断言 C2 的真实 IP 或真实服务端指令集：域名仅在隔离网络中被解析，响应由假网环境生成。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `12b5e02e70f78f09f68f35fe2ac6e9ab879499bd9581ba81bfb9625c9357053a`） |

**局限与待验证**

1. 内嵌载荷的 XPRESS-Huffman 全量解压在本地脚本中未完全跑通（位流边界与长度扩展细节差异），但配置头、魔数、ImageBase 与 8 个节表已成功解出并与静态代码一致；载荷本体由内存取证重建获得，属重对齐镜像，哈希不等同于磁盘上的原始文件。
2. 动态窗口中未观测到持久化（服务/计划任务/自启动注册表）与文件落地；导入表中的注册表与临时文件 API 不能据此断言已发生写入。
3. C2 响应由隔离假网生成，真实服务器指令集、后续模块与真实 IP 未知；域名 IOC 可信，IP 不可信。
4. 运行期间系统更新与浏览器组件产生大量背景网络噪声，IOC 已按样本进程号 8032 过滤后归属。
5. 内层 PE 静态链接 SQLite 等第三方库，字符串噪声较大，未完成家族级代码同源比对。

## 证据索引

<details>
<summary>展开 20 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 5,367,296 |
| `ev-000002` | scan.imphash | imphash=fd6b7ebcad0acc799a0aabb505b81c37 |
| `ev-000010` | scan.entropy | tudkipt 节 5,191,680 字节，熵 4.981（含大量零填充，非整体加密） |
| `ev-000015` | decompile.ghidra | main(0x140003000)：定位节、错位抽取、调用解密/映射 |
| `ev-000016` | decompile.ghidra | 0x140001000：遍历 PEB 模块链表按哈希查找模块 |
| `ev-000017` | decompile.ghidra | 0x140002D10：按 0x814BCEC3F684A76E 魔数扫描节 |
| `ev-000018` | decompile.ghidra | 0x140004220：AES 解密后解压并校验 0x3E8F4A71C62B9D05 |
| `ev-000019` | decompile.ghidra | 0x140003880：BCryptOpenAlgorithmProvider/SetProperty/GenerateSymmetricKey/Decrypt |
| `ev-000020` | decompile.ghidra | 0x140003FE0：xorshift32 派生 32 字节 AES 密钥 |
| `ev-000021` | decompile.ghidra | 0x140005AB0：按哈希批量解析 13 个导出 |
| `ev-000022` | decompile.ghidra | 0x1400059B0：定位载荷节并 VirtualProtect/清零/恢复保护 |
| `ev-000023` | decompile.ghidra | 0x140004C50：VirtualAlloc、重定位、导入解析、VirtualProtect、CreateThread、入口调用 |
| `ev-000024` | decompile.ghidra | 0x140003E10：8 轮预迭代后派生 16 字节 IV |
| `ev-000025` | decompile.ghidra | 0x1400014C0：djb2 变体（×0x21，末异或 0x51C9F641）哈希 |
| `ev-000027` | 字符串提取 | 内层载荷字符串抽取（含 SQLite 特征） |
| `ev-000033` | evidence.record | 自写脚本：错位抽取 + AES-256-CBC 解密 + XPRESS-Huffman 码表解析，得到配置头/ImageBase/8 节表 |
| `863aeb4b9c` | 动态分析平台 | 真实动态：pid 8032 内存植入 0x140000000 的 2.89MB PE；443 端口 POST /sync 至 95wormbiggan[.]net 与 95catsharkboss[.]net，携带固定令牌与 campaign |
| `c2_evidence:c878f69a` | 连接证据提取 | 动态网络监控记录到 21 次到 95catsharkboss[.]net:443, 95wormbiggan[.]net:443 的连接尝试；未捕获完整会话 |
| `telemetry:c878f69a` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 146 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 23 条 |
| `etw:c878f69a:8032` | 进程事件监控 | 短命进程事件：c878f69a52e287fd866dfce75e383e1a22b15213e190e400a001ecb3cc684a91.exe（pid 8032；MD5=0815A5A5263FC0DD3BB6F847FD4083E0,SHA256=C878F69A52E287FD866DFCE75E383E1A22B15213E190E400A001ECB3CC684A91,IMPHASH=FD6B7EBCAD0ACC799A0AABB505B81C37） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
