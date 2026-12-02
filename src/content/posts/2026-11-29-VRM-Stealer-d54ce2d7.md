---
title: "恶意样本分析：VRM Stealer（other · msi · d54ce2d7）"
published: 2026-11-29
draft: false
description: "恶意（置信度中）：VRM Stealer · stealer/loader/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["VRM","stealer","loader","injector","MSI"]
listTitle: "VRM Stealer · d54ce2d7"
family: "VRM"
behaviors: ["stealer","loader","injector"]
formats: ["MSI"]
verdict: "恶意"
confidence: "中"
analysisMethod: "安装包动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **VRM Stealer**（存疑） · 置信度 **中**
> 
> 别名：Phantom-Labs VRM Stealer、VRM
> 
> 动态沙箱中 msiexec 按伪装安装包执行自定义动作，释放并运行 C:\Windows\Installer\MSIE61F.tmp（PID 3360）；该进程在运行窗口内反复解析 95wormbiggan[.]net / 95catsharkboss[.]net 并向 /sync 发送携带固定令牌 VRM-x9k4p2Q8rTmL5Ws1、活动标识 main 与 EK: 前缀公钥的 POST；随后 msedge 进程继续查询同一批 C2。MSI 不含真实产品文件，内嵌 5.9MB 无签名 PE，符合加载器加信息窃取载荷的形态。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **VRM Stealer** · 别名 Phantom-Labs VRM Stealer、VRM · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer · loader · injector |
| 难度 | hard |
| 首次出现 | 2026-11-28 20:51:09 |
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/d54ce2d797d20cb33ac751e5b1360853c49bed410f81a392f052833f877f10b1/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装 Poly Lens 安装包</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">自定义动作执行内嵌 EXE</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">释放临时副本并运行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">双域名同步心跳</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">固定令牌标识活动</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `d54ce2d797d20cb33ac751e5b1360853c49bed410f81a392f052833f877f10b1` |
| MD5 | _未记录_ |
| 大小 | 6,017,024 字节（5.7 MB） |
| 类型 | other · `msi` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **3** 条静态可得、**7** 条经动态分析取得。

### 1. 伪装 Poly Lens 安装包

`T1036.005` · 置信度 **高** · 静态

MSI 属性伪装为 Poly Lens Desktop 1.4.2 / Poly Inc.，设置 ARPSYSTEMCOMPONENT=1 从“添加/删除程序”隐藏，且 File 表为空、没有任何真实产品文件，安装成功后仅留下厂商注册表标记。

> **证据**：Property 表 ProductName=Poly Lens Desktop、Manufacturer=Poly Inc.、ARPSYSTEMCOMPONENT=1；File 表 0 行
> 
> **来源**：`call:c09592f7c56142d2ba799ac8` · `call:5364c6a4e1b845da80da72ef`

### 2. 自定义动作执行内嵌 EXE

`T1218.007` · 置信度 **高** · 静态

CustomAction 表存在唯一动作 5kB22tys（Type=2，Source=5XZlsRHL），在 InstallExecuteSequence 序号 710、无 Condition 条件下由 msiexec 直接执行 Binary 表内的 5,945,344 字节 PE。

> **证据**：CustomAction 5kB22tys | 2 | 5XZlsRHL；InstallExecuteSequence 710；Binary.5XZlsRHL 提取为 PE32+ x64
> 
> **来源**：`call:c09592f7c56142d2ba799ac8` · `call:de35eca1db454f989a757aaf`

### 3. 释放临时副本并运行

`T1204.002` · 置信度 **高** · 动态

安装日志显示动作 5kB22tys 于 04:58:10 启动、04:59:58 返回 1；系统遥测在同一时间创建并运行 C:\Windows\Installer\MSIE61F.tmp（PID 3360，High 完整性），说明 MSI 将内嵌 PE 落到 Installer 目录后执行。

> **证据**：msi_install.log: Doing action: 5kB22tys → Action ended ... Return value 1；遥测 Process Create: C:\Windows\Installer\MSIE61F.tmp PID 3360
> 
> **来源**：`call:e5887ae2788b44419d3a2bc3` · `call:5325b88e079c4450b5e24761`

### 4. 双域名同步心跳

`T1071.001` · 置信度 **高** · 动态

MSIE61F.tmp（PID 3360）反复查询 95wormbiggan[.]net 与 95catsharkboss[.]net，并向两域名的 443 端口发送 POST /sync；请求约每 3-5 秒一次，持续到安装动作结束。

> **证据**：网络监控：MSIE61F.tmp (3360) requested TCP 192.0.2[.]123:443，POST /sync，Host: 95wormbiggan[.]net / 95catsharkboss[.]net；遥测 DNS 查询同域名
> 
> **来源**：`call:f0ec35bd56e149ecb6ff5d79` · `call:5325b88e079c4450b5e24761`

### 5. 固定令牌标识活动

`T1071.001` · 置信度 **高** · 动态

每个 /sync 请求携带 X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1、X-Campaign-ID: main 与递增的 X-Ts，形成可追踪的固定活动指纹。

> **证据**：POST /sync 请求头 X-Auth-Token: VRM-x9k4p2Q8rTmL5Ws1；X-Campaign-ID: main；X-Ts: 1795985895/900/905…
> 
> **来源**：`call:f0ec35bd56e149ecb6ff5d79`

### 6. 轮换伪造浏览器 UA

`T1036.005` · 置信度 **高** · 动态

同一 C2 的连续请求在 Chrome/134、Chrome/135、Chrome/136、Edg/135、Edg/136 等 User-Agent 之间轮换，使心跳混入正常浏览器流量。

> **证据**：网络监控日志中 /sync 请求的 User-Agent 在 Chrome/134.0.0[.]0、Chrome/135、Chrome/136、Edg/135、Edg/136 间变化
> 
> **来源**：`call:f0ec35bd56e149ecb6ff5d79`

### 7. 公钥形式心跳体

`T1071.001` · 置信度 **中** · 动态

POST 正文为 133 字节的 EK:04 加 128 位十六进制串，每次不同，形态与临时椭圆曲线公钥一致，用于上线密钥协商而非明文上传。

> **证据**：Content-Length: 133；正文 b' EK:0453ede2…' / EK:04c70e… / EK:04fb78… 多次变化
> 
> **来源**：`call:f0ec35bd56e149ecb6ff5d79`

### 8. 转移通信到 msedge

`T1055` · 置信度 **中** · 动态

载荷在退出前启动 msedge.exe（PID 6044，04:59:56），随后该进程自 05:00 起持续解析 95wormbiggan[.]net 与 95catsharkboss[.]net；内存取证在该进程提取到一个约 5.98MB 的模块转储，提示通信被迁移到浏览器进程。

> **证据**：Process Create msedge.exe PID 6044；随后多条 Dns query 95wormbiggan[.]net / 95catsharkboss[.]net 的 Image=msedge.exe；内存转储 2cd3a790000.msedge.exe 5,980,838 字节
> 
> **来源**：`call:5325b88e079c4450b5e24761` · `call:9aaef3ab82404ddeb96b899e`

### 9. 写入厂商注册表标记

`T1112` · 置信度 **高** · 动态

安装过程写入 HKLM\SOFTWARE\PolyInc 值 v=1，并注册隐藏的 Uninstall 项与 Poly Lens 发布者信息，用于维持伪装。

> **证据**：安装日志 RegOpenKey HKLM\Software\PolyInc + RegAddValue v=1；遥测注册表事件写入 Uninstall\{1A3C686C-…}\URLUpdateInfo，Publisher=Poly Inc.
> 
> **来源**：`call:e5887ae2788b44419d3a2bc3` · `call:5325b88e079c4450b5e24761`

### 10. 内嵌高容量容器节

`T1027.009` · 置信度 **高** · 静态

内嵌 PE 仅 9 个节、无 Authenticode 签名，导入表只有常规 CRT/系统库；5,768,704 字节的 .textbss 节承载容器数据，偏移 0x2941 可见魔数 0x3e8f4a71c62b9d05，关键网络能力不在静态导入表中。

> **证据**：PE32+ x64，9 节，.textbss raw=5,768,704；SHA256 d204ed9c…；偏移 0x2941 命中 05 9d 2b c6 71 4a 8f 3e；导入表无 WinHTTP/WinINet/WS2_32
> 
> **来源**：`call:de35eca1db454f989a757aaf` · `call:5325b88e079c4450b5e24761`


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
| http | `hxxps://95wormbiggan[.]net/sync` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://95catsharkboss[.]net/sync` | 443 | c2 | 动态 | 已观测 |

### 主机

**落地路径**

- `%WINDIR%\Installer\MSIE61F.tmp`

**注册表**

- `HKLM\SOFTWARE\PolyInc`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{1A3C686C-DEB6-478B-8F92-CE5B35A6BAAF}`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `95wormbiggan[.]net; 95catsharkboss[.]net` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/sync` | 是 | 动态 |
| `http_auth_token` | `VRM-x9k4p2Q8rTmL5Ws1` | 是 | 动态 |
| `campaign_id` | `main` | 否 | 动态 |
| `beacon_body_format` | `EK:04<128 位十六进制>（约 3-5 秒一次，133 字节）` | 否 | 动态 |
| `user_agent_pool` | `Chrome/134-136、Edge/135-136 轮换` | 否 | 动态 |
| `install_disguise` | `Poly Lens Desktop 1.4.2 / Poly Inc. / ProductCode {1A3C686C-DEB6-478B-8F92-CE5B35A6BAAF}` | 否 | 静态 |
| `custom_action` | `5kB22tys（Type=2，Source=5XZlsRHL，Sequence=710）` | 是 | 静态 |
| `embedded_payload_sha256` | `d204ed9c87578e35044c65aa9a8c2a4145c4497286b8265267994967f0a50488` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得断言样本已实际窃取浏览器、钱包或即时通信凭据：本次只观测到加密公钥形式的上行心跳，未捕获凭据读取或大规模数据外传。
- 不得将其归为勒索软件或擦除器：运行窗口内没有文件加密、勒索信或破坏性操作。
- 不得因出现 Poly Inc./Poly Lens Desktop 字符串就认定其为合法厂商软件或已签名程序：该 PE 无 Authenticode 签名，MSI 不含真实产品文件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 脱壳 | 是（stage2 `d204ed9c87578e35044c65aa9a8c2a4145c4497286b8265267994967f0a50488`） |

**局限与待验证**

1. 模拟网络只记录到请求，未获得真实 C2 响应，无法确认后续下发的模块或指令。
2. 内嵌 PE 的 .textbss 容器未离线解密，载荷内部凭据采集实现未逐函数核实；stealer 归类依据协议令牌与同族指纹。
3. 未观测到服务、计划任务或 Run 键等持久化创建；msedge 进程出现 C2 解析，但是否为注入仍需进一步内存比对。
4. 沙箱预处理关闭了 Defender 实时防护，样本在该环境未被拦截不代表真实环境同样免杀。
5. 动态窗口内未捕获凭据读取、文件落地（除临时副本）或数据外传内容。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `call:0c28bab595704f28942430e3` | file identification | 确认样本 SHA256 与 Composite Document/MSI 类型 |
| `call:c09592f7c56142d2ba799ac8` | MSI database parser | Property/CustomAction/InstallExecuteSequence/File 表：伪装属性、5kB22tys 动作、无产品文件 |
| `call:de35eca1db454f989a757aaf` | archive extractor | 提取 Binary.5XZlsRHL 为 5,945,344 字节 PE32+，SHA256 d204ed9c… |
| `call:5364c6a4e1b845da80da72ef` | string scanner | MSI 内 Poly Lens Desktop、Poly Inc.、ProductCode/UpgradeCode 字符串 |
| `call:c1f3ee69b0044f0a8f678541` | sandbox watch | 真实引爆 msiexec，产出安装日志、内存转储与网络监控归档 |
| `call:e5887ae2788b44419d3a2bc3` | install log analysis | 动作 5kB22tys 04:58:10-04:59:58 执行并返回 1；写 HKLM\Software\PolyInc v=1 |
| `call:f0ec35bd56e149ecb6ff5d79` | network monitoring | 捕获 /sync POST、双 C2 域名、VRM 令牌、campaign main、UA 轮换与 EK: 正文 |
| `call:5325b88e079c4450b5e24761` | system telemetry | MSIE61F.tmp PID3360 创建与 DNS 查询；msedge PID6044 后续查询；容器魔数与 PE 节信息 |
| `call:9aaef3ab82404ddeb96b899e` | memory forensics | 解析过程内存转储清单与 msedge 模块转储元数据 |
| `c2_evidence:d54ce2d7` | 连接证据提取 | 动态网络监控记录到 30 次到 95catsharkboss[.]net:443, 95wormbiggan[.]net:443 的连接尝试；未捕获完整会话 |
| `telemetry:d54ce2d7` | 动态遥测 | 动态遥测记录到：监控组件 注册表事件 5 条；监控组件 进程/文件事件 141 条；已过滤工具/系统噪声 23 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
