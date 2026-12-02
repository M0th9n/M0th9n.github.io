---
title: "恶意样本分析：Unattributed Go loader/crypter（PE · exe · 40b7e58a）"
published: 2026-11-30
draft: false
description: "恶意（置信度低）：Unattributed Go loader/crypter · loader/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader","injector","PE"]
behaviors: ["loader","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed Go loader/crypter**（存疑） · 置信度 **低**
> 
> 外层为经符号混淆的 Go 程序，以“轨道空间站模拟”控制台文本作掩护；样本运行期间在私有内存中驻留一枚非模块 PE，该映像具备 BCrypt 对称加解密与 ntdll 线程/内存操作（NtCreateThreadEx、NtWriteVirtualMemory、NtProtectVirtualMemory）导入，并持续向 443 端口发起外连。内存驻留 PE 与注入能力为动态亲眼观测，判定为恶意加载器。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed Go loader/crypter** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · injector |
| 难度 | hard |
| 首次出现 | 2026-11-29 06:54:24 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内存映射内嵌PE</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注入接口执行载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">内置AES加解密</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">枚举本机进程</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">反复外连443端口</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de` |
| MD5 | _未记录_ |
| 大小 | 3,079,520 字节（2.9 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 内存映射内嵌PE

`T1620` · 置信度 **高** · 动态

样本启动后数秒内，进程私有内存中出现一枚未注册为模块的完整 PE 映像（4 个节，.text 约 1 MB），磁盘上无对应落地文件，表明外层程序在内存中解密并映射了内嵌载荷。

> **证据**：动态内存取证：pid 1628 私有内存 MEM_PRIVATE 区含 PE 头/4 节，dump 为 360000000.exe（shasum bc544b78…）；工作目录中无新落地文件
> 
> **来源**：`ref:ba76dce318` · `ref:698c9b0e8e`

### 2. 注入接口执行载荷

`T1055` · 置信度 **高** · 静态

被映射载荷的导入表包含 NtCreateThreadEx、NtWriteVirtualMemory、NtProtectVirtualMemory、NtOpenProcess，具备在进程内分配/写入可执行内存并创建线程执行载荷的能力。

> **证据**：内存转储载荷 IAT：ntdll!NtCreateThreadEx / NtWriteVirtualMemory / NtProtectVirtualMemory / NtOpenProcess
> 
> **来源**：`ref:29dbee8cc6`

### 3. 内置AES加解密

`T1140` · 置信度 **高** · 静态

载荷通过 BCrypt 打开算法提供者并生成对称密钥，调用 BCryptEncrypt/BCryptDecrypt 与 BCryptGenRandom，用于载荷或通信数据加解密。

> **证据**：载荷 IAT：bcrypt!BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptEncrypt/BCryptDecrypt/BCryptGenRandom
> 
> **来源**：`ref:29dbee8cc6`

### 4. 枚举本机进程

`T1057` · 置信度 **中** · 静态

载荷导入 CreateToolhelp32Snapshot、Process32FirstW、Process32NextW，可枚举系统进程以定位目标进程。

> **证据**：载荷 IAT：kernel32!CreateToolhelp32Snapshot/Process32FirstW/Process32NextW
> 
> **来源**：`ref:29dbee8cc6`

### 5. 反复外连443端口

`T1071.001` · 置信度 **高** · 动态

样本运行期间以自身进程身份多次向外部地址的 443 端口发起 TCP 连接（观察窗口内约 10 次，间隔数秒至数十秒），呈现失败重试的 C2 心跳特征。

> **证据**：动态网络监控：pid 1628 于 03:44:06、03:44:08、03:45:21、03:45:33-35、03:46:36/49、03:47:10/11/15 请求 TCP 192.0.2[.]123:443（仿真地址）
> 
> **来源**：`ref:a9eabe8fab` · `ref:b2a65924db`

### 6. 上报主机指纹

`T1082` · 置信度 **中** · 动态

网络监控捕获到向 telegram[.]me 与 steamcommunity[.]com 路径发送的 multipart 请求，字段为 hwid、build_id、format=json，UA 伪装为 Edge 浏览器，符合加载器的授权/心跳上报模式。

> **证据**：POST /r7t3at 与 POST /profiles/76561198674661449：body 含 hwid=EB58BBD087C9E80BDA85-2946089e-c3c4-FBD0FC9、build_id=3dc49d1248fb08ea511975e147136024、format=json
> 
> **来源**：`ref:a9eabe8fab` · `ref:b2a65924db`

### 7. 伪装空间站模拟

`T1027` · 置信度 **高** · 静态

程序内含成体系的“轨道空间站/库存/移动”文本与进度条、Top-5 排序等 UI，运行时以控制台形式输出，用于掩盖载荷加载行为。

> **证据**：字符串 'Orbital Station %s Console'、'Initial inventory %s: %.2f'、'movement rejected: negative stock'；反编译 main.Zsmxhcla 为进度条渲染、main.Aicqdmvbpjnp 为 Top-5 列表格式化
> 
> **来源**：`ev-000011` · `ev-000012` · `ev-000013` · `ev-000014`

### 8. 符号随机化混淆

`T1027` · 置信度 **高** · 静态

Go 符号表被随机化为 vncznczf/grcmqlstgjdszsk 等无意义名称，源码路径为随机目录（NhnOQtr/main.go），典型 garble 类混淆，意图提高逆向成本。

> **证据**：pclntab 解析出 2022 个函数、main 包 22 个函数均为随机名；buildinfo 含 GOEXPERIMENT=cgocheck2、trimpath=true
> 
> **来源**：`ref:d6b9c46446` · `ref:03c480bd4f`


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
| http | `hxxps://telegram[.]me/r7t3at` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://steamcommunity[.]com/profiles/76561198674661449` | 443 | c2 | 动态 | 已观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `telegram[.]me; steamcommunity[.]com` | 是 | 动态 |
| `c2_uri` | `/r7t3at; /profiles/76561198674661449` | 是 | 动态 |
| `checkin_fields` | `hwid, build_id, format=json` | 是 | 动态 |
| `build_id` | `3dc49d1248fb08ea511975e147136024` | 否 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Safari/537.36 Edg/147.0.0[.]0` | 否 | 动态 |
| `embedded_payload_sha256` | `bc544b78b062d4e4f8cc0ca887de490bc4468ee5d81408af332dbe2a7f505ce3` | 是 | 静态 |
| `encryption_algo` | `BCrypt AES（BCryptOpenAlgorithmProvider/BCryptGenerateSymmetricKey/BCryptEncrypt/BCryptDecrypt）` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 BCrypt AES 导入就判定为勒索软件：未观察到文件遍历、加密改写、扩展名变更或勒索说明文件。
- 不能断言 telegram[.]me / steamcommunity[.]com 必为唯一定向 C2：同机浏览器与系统更新流量也经过同一网络监控，域名归属仍需进一步验证。
- 不能断言存在持久化：未观察到服务创建、计划任务、Run 键写入或自启动副本。
- 不能断言已窃取凭据：未见对浏览器数据库、钱包或凭据文件的访问证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `bc544b78b062d4e4f8cc0ca887de490bc4468ee5d81408af332dbe2a7f505ce3`） |

**局限与待验证**

1. 静态字符串中无明文 URL/域名，C2 与配置疑似运行时解密或由内嵌载荷持有，未能静态提取。
2. 网络监控记录到样本进程反复外连 443，但同窗口存在浏览器/系统更新流量，主机名归属需进一步验证，C2 标记为待动态复核。
3. 内嵌载荷字符串极少（疑似运行时构造或加密），无法据字符串做家族归属，family 只能给出未归因候选。
4. 未观察到文件落地、注册表写入、服务/计划任务等持久化行为，相关字段留空。
5. 受限于观察时长与虚拟环境，未取得载荷的完整指令交互与二次下载样本。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:b61ec551a9` | 样本分诊 | 哈希/imphash/节熵/加壳评分/异常统计 |
| `ev-000001` | 哈希与指纹 | sha256=40b7e58a… |
| `ev-000011` | 字符串提取 | 字符串抽取与 flag 命中（0） |
| `ev-000012` | decompile.function | 反编译 main.main（Go 源码 NhnOQtr/main.go:4305） |
| `ref:cbb240ac52` | cfg.function | main.main 近似 CFG 与调用目标（fmt/sort/strings 等） |
| `ref:ba76dce318` | 动态分析平台 | 真实动态观测：pid 1628 进程生命周期、内存转储清单与时间线 |
| `ref:698c9b0e8e` | bash | 从动态产物归档提取植入 PE，计算 sha256 并解析节表 |
| `ref:29dbee8cc6` | bash | 读取内存转储扫描报告与植入 PE 的导入表 |
| `ref:a9eabe8fab` | bash | 网络监控日志：样本进程 443 外连与 multipart 上报字段 |
| `ref:b2a65924db` | bash | 网络监控日志中按进程名过滤的连接记录 |
| `c2_evidence:40b7e58a` | 连接证据提取 | 动态网络监控记录到 157 次到 steamcommunity[.]com:443, telegram[.]me:443 的连接尝试；未捕获完整会话 |
| `telemetry:40b7e58a` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 123 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:40b7e58a:1628` | 进程事件监控 | 短命进程事件：40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de.exe（pid 1628；MD5=27CF065838C9FED903DE1FADFF2D03B6,SHA256=40B7E58A9904851028105175A8BFB1FA0E483793AEA0F1EB0C2564D1D9D422DE,IMPHASH=D42595B695FC008EF2C56AABD8EFD68E） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
