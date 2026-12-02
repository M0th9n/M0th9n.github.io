---
title: "恶意样本分析：PrivateLoader — 候选（PE · exe · f7949bbb）"
published: 2026-12-01
draft: false
description: "恶意（置信度低）：PrivateLoader (candidate) · loader/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["PrivateLoader","loader","downloader","PE"]
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PrivateLoader (candidate)**（存疑） · 置信度 **低**
> 
> 别名：NSIS PPI loader、Kraken loader
> 
> 该样本是一个 64 位 NSIS 安装器：运行后以自身路径重启子进程，子进程解析 drive[.]google[.]com 并持续请求 /uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP 下载下一阶段；安装包内同时释放约 30.5MB 的单字节填充文件和随机词典词文本、图片作为伪装，并携带随机组织名的自签名证书。动态沙箱中完整观测到 DNS 解析、HTTPS 下载请求与模拟 HTTP 响应，恶意 loader/downloader 行为成立。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PrivateLoader (candidate)** · 别名 NSIS PPI loader、Kraken loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader |
| 难度 | medium |
| 首次出现 | 2026-11-30 06:50:50 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">自我重启子进程</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">请求云端下载载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">加载网络组件</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">释放伪装诱饵文件</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">写入随机注册表项</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4` |
| MD5 | _未记录_ |
| 大小 | 1,686,800 字节（1.6 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 自我重启子进程

`T1106` · 置信度 **高** · 动态

样本 PID 820 启动后以自身路径创建子进程 PID 3644，镜像路径与 SHA256 均与样本一致，由子进程继续执行安装与网络下载逻辑。

> **证据**：动态事件：pid 3644 image=C:\dyn\samples\<sha256>.exe，parent_pid=820，哈希与样本一致；对 pid 3644 完成内存转储
> 
> **来源**：`ref:68c05aff19` · `ref:c61380ef2f`

### 2. 请求云端下载载荷

`T1105` · 置信度 **高** · 动态

子进程解析 drive[.]google[.]com 后向 443 端口发送 GET /uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP，User-Agent 伪装成 Firefox 160；收到 1447 字节 text/html 模拟响应后每约 10 秒重试，直至观测结束。

> **证据**：动态事件：00:01:11 DNS 查询 drive[.]google[.]com；00:01:12 起 HTTP 监听 443 记录完整 GET/UA/Host/Cache-Control；堆内存命中同一请求与响应头 Content-Length: 1447
> 
> **来源**：`ref:68c05aff19` · `ref:a8ea928814`

### 3. 加载网络组件

`T1071.001` · 置信度 **高** · 动态

运行期加载 wininet.dll、winhttp.dll、urlmon.dll、iertutil.dll、schannel.dll、cryptnet.dll 等组件，构建 HTTPS 请求并处理响应。

> **证据**：内存转储模块表含 wininet/winhttp/urlmon/iertutil/mshtml/schannel；堆中命中 WinHTTP global session 与请求/响应缓冲
> 
> **来源**：`ref:c61380ef2f` · `ref:a8ea928814`

### 4. 释放伪装诱饵文件

`T1027` · 置信度 **高** · 静态

安装包包含 18 个组件，其中 4 个共约 30.5MB、99% 为单一填充字节的大文件（cajeputs.del/femdagesugernes.val/psychrometry.tre/usikkerhedernes.tay）及随机词典词文本、真实 JPEG，解压到 %TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\ 以伪装成大型应用。

> **证据**：NSIS 归档解压 18 文件/31,220,654 字节；cajeputs.del 9,136,563 字节中 99.02% 为 0xC7；堆内存命中 %TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\
> 
> **来源**：`ref:8944b5fd6e` · `ref:64a5ed1e93` · `ref:a8ea928814`

### 5. 写入随机注册表项

`T1112` · 置信度 **中** · 静态

NSIS 脚本字符串包含 Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne 与 Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled 等随机命名键，具备写入/读取这些位置的逻辑；本次遥测未记录到对应写入事件。

> **证据**：解压头 UTF-16 字符串 off=12416 'Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne'、off=12758 'Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled'
> 
> **来源**：`ref:8944b5fd6e` · `ref:68c05aff19`

### 6. 伪造代码签名

`T1553.002` · 置信度 **高** · 静态

样本附加 2336 字节 PKCS#7 证书，Subject 与 Issuer 同为 C=DE,O=kitinskallen,OU=Antireflexive Forelsernes,CN=kitinskallen，组织名由随机词典词组成，属自签名伪装而非可信厂商签名。

> **证据**：PE 安全目录 off=0x19B3F0 size=2336；解析 Subject=Issuer=kitinskallen，有效期 2026-10-11 至 2027-10-11
> 
> **来源**：`ref:72d7a89089` · `ref:288ac2b6d4`

### 7. 随机化安装路径

`T1027` · 置信度 **高** · 静态

安装路径与键名由随机词典词拼接（steatogenous\irresilient\frozenness、retroussage\Notopteroid150、Glasses\drowsihead.ini），避免固定字符串特征。

> **证据**：解压头字符串 off=12290 '\steatogenous\irresilient\frozenness'、off=12658 '\retroussage\Notopteroid150'、off=14142 '\Glasses\drowsihead.ini'
> 
> **来源**：`ref:8944b5fd6e`

### 8. 投递编码载荷文件

`T1140` · 置信度 **中** · 静态

释放 Indeksercere137（444,776 字节、熵 7.62，未发现明文 MZ/PE/URL）与 Sygeplejen（38,948 字节十六进制文本，解码后 52.5% 为 0x00）等疑似加密/编码组件，但本次未观测到其被执行。

> **证据**：7-Zip 解出 Indeksercere137 熵 7.62、无 PE 结构；Sygeplejen 十六进制解码 19,474 字节
> 
> **来源**：`ref:64a5ed1e93`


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
| http | `hxxps://drive[.]google[.]com/uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP` | 443 | download | 动态 | 已观测 |

### 主机

**落地路径**

- `%TEMP%\steatogenous\irresilient\frozenness\Minimal\Luceres133\`
- `%ProgramFiles%\steatogenous\irresilient\frozenness`
- `%WINDIR%\Glasses\drowsihead.ini`

**注册表**

- `HKCU\Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Billingsgate\hilled`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `download_url` | `hxxps://drive[.]google[.]com/uc?export=download&id=16DrHLVJKFV9ZfXUxm4fulHFZwnQQSqmP` | 是 | 动态 |
| `download_host` | `drive[.]google[.]com` | 是 | 动态 |
| `http_user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0` | 是 | 动态 |
| `retry_interval_sec` | `10` | 否 | 动态 |
| `install_path` | `%TEMP%\steatogenous\irresilient\frozenness` | 是 | 静态 |
| `registry_key` | `HKCU\Software\Microsoft\Windows\unmaterialized\lastvognsvrkstederne` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要称其为勒索软件或窃密木马：本次未观察到文件加密、凭据或浏览器数据窃取。
- 不要声称已成功下载并执行最终载荷：仅观测到下载请求与模拟网络返回的 1447 字节 HTML，未取得真实文件。
- 不要声称存在 C2 上线或远控会话：只有一次性下载尝试与约 10 秒重试，没有指令回传或心跳。
- 不要断言 Indeksercere137 或 Sygeplejen 已确认为某家族载荷：未能解密或识别其内容。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 下载目标为 Google Drive 死信箱，模拟网络返回固定 HTML 页面，最终载荷类型与用途未知。
2. NSIS 脚本指令块未完整反编译；安装路径与注册表根键来自解包后的字符串，实际写入未在遥测中记录，注册表根键 HKCU 为推断值。
3. 未观察到持久化（Run 键/服务/计划任务）或提权行为；观测结束前后样本进程出现崩溃并由系统错误报告组件记录。
4. 家族判定仅基于行为特征，缺少厂商引擎、YARA 或同源样本佐证。
5. Indeksercere137 与 Sygeplejen 未成功解密，无法确认是否为下一阶段载荷。

## 证据索引

<details>
<summary>展开 10 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=f7949bbb..., md5=9a22d200..., 大小 1,686,800 |
| `ev-000013` | 字符串提取 | 解压后的 NSIS 头字符串：安装路径/注册表/文件名/Nullsoft Install System v3.13.7497.330 |
| `ev-000022` | 字符串提取 | pid 3644 堆区字符串：Google Drive URL、完整 HTTP GET、Firefox UA、模拟响应头、%TEMP% 安装路径 |
| `ev-000023` | evidence.record | NSIS 归档解包与组件清单（18 文件/31.2MB/4 个填充文件/嵌入卸载器） |
| `ev-000024` | evidence.record | 进程内存转储模块表、下载请求/响应与 10 秒重试时间线 |
| `ev-000025` | evidence.record | 自签名代码签名证书 Subject/Issuer 与有效期 |
| `c2_evidence:f7949bbb` | 连接证据提取 | 动态网络监控记录到 12 次到 drive[.]google[.]com:443 的连接尝试；未捕获完整会话 |
| `telemetry:f7949bbb` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 127 条；ETW 短命进程事件 2 条；已过滤工具/系统噪声 26 条 |
| `etw:f7949bbb:820` | 进程事件监控 | 短命进程事件：f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4.exe（pid 820；MD5=9A22D20056526BC4CF2E0B1054850517,SHA256=F7949BBB3CFC02171C17EACB0B6D07A125567037A36ADCE4F175796670A9D7F4,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299） |
| `etw:f7949bbb:3644` | 进程事件监控 | 短命进程事件：f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4.exe（pid 3644；MD5=9A22D20056526BC4CF2E0B1054850517,SHA256=F7949BBB3CFC02171C17EACB0B6D07A125567037A36ADCE4F175796670A9D7F4,IMPHASH=9BE4F90F50C714BC00CC8BEB2E137299） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
