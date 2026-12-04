---
title: "恶意样本分析：NSIS/Firebase Downloader（PE · exe · 4600916c）"
listTitle: "NSIS/Firebase Downloader · 4600916c"
published: 2026-12-03
draft: false
description: "恶意（置信度低）：NSIS/Firebase Downloader · loader/downloader/dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["NSIS/Firebase Downloader", "loader", "downloader", "dropper", "PE"]
family: "NSIS/Firebase Downloader"
behaviors: ["loader", "downloader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **NSIS/Firebase Downloader**（存疑） · 置信度 **低**
> 
> 别名：Firebase dead-drop loader、NSIS downloader、PPI loader (candidate)
> 
> 该文件是 Nullsoft 安装系统 3.06.1 生成的 GUI 安装器，版本信息与文件/目录名使用随机词条伪装；真实运行中，其派生进程持续通过 HTTPS 轮询 Firebase Storage 上的 .bin 下载点并伪装成 Firefox 浏览器，同时在内存中出现 Pictures 与 %TEMP% 下的随机命名载荷/配置暂存路径。上述行为构成典型的下载/加载器活动，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **NSIS/Firebase Downloader** · 别名 Firebase dead-drop loader、NSIS downloader、PPI loader (candidate) · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader · dropper |
| 难度 | medium |
| 首次出现 | 2026-12-02 07:33:44 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">以NSIS安装包启动</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">轮询Firebase下载载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪装Firefox发起HTTPS</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">随机目录暂存载荷</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Temp目录读写INI</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6` |
| MD5 | _未记录_ |
| 大小 | 1,200,264 字节（1.1 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `6e7f9a29f2c85394521a08b9f31f6275` |
| TLSH | `T11C45F143BE848DD7DA36E9354AE65B33562BAC7268B5C2C3E6D47309403189DBF03B52` |
| 编译时间 | 2020-08-01 02:41:11 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.47（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **3** 条静态可得、**4** 条经动态分析取得。

### 1. 以NSIS安装包启动

`T1204.002` · 置信度 **高** · 动态

样本是 Nullsoft 安装系统 3.06.1 生成的 GUI 安装器，进程启动后解包内置安装脚本，并创建多个与自身镜像相同的子进程。

> **证据**：entry 0x4034a2 反编译可见 GetTempPathW/CreateProcessW/ShellExecuteExW；资源清单为 Nullsoft.NSIS.exehead v3.06.1；动态进程时间线 pid 1568 → 7188/4484 → 1688
> 
> **来源**：`ev-000010` · `ev-000009` · `ref:b419c97ec5`

### 2. 轮询Firebase下载载荷

`T1105` · 置信度 **高** · 动态

运行期以约 10 秒间隔向 Firebase Storage 的固定对象路径发起 GET，尝试下载 .bin 第二阶段载荷；分析窗口内至少重复 8 次。

> **证据**：网络监控 01:02:24–01:05:15，pid 4484 请求 /v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39.bin?alt=media&token=…
> 
> **来源**：`ev-000012`

### 3. 伪装Firefox发起HTTPS

`T1071.001` · 置信度 **高** · 动态

下载请求使用 Firefox/160.0 的 User-Agent，并通过 443 端口以 HTTPS 形式发往公共云存储域名，借助合法云服务隐藏下载通道。

> **证据**：网络监控捕获完整请求头：GET /v0/b/… HTTP/1.1、Host: firebasestorage[.]googleapis[.]com、User-Agent: Mozilla/5.0 … Firefox/160.0
> 
> **来源**：`ev-000012`

### 4. 随机目录暂存载荷

`T1074.001` · 置信度 **中** · 静态

进程内存中出现将下载内容写入用户 Pictures 下随机命名目录的路径，文件名为随机词条加 .bin 后缀，用于暂存第二阶段。

> **证据**：内存转储字符串 C:\Users\analyst\Pictures\Collegiality37\arbejdstager.bin
> 
> **来源**：`ev-000013`

### 5. Temp目录读写INI

`T1074.001` · 置信度 **中** · 静态

进程内存中出现 %TEMP% 下随机命名目录内的 .ini 配置路径，配合导入的 GetPrivateProfileStringW/WritePrivateProfileStringW 使用，用于保存或读取运行配置。

> **证据**：内存转储字符串 C:\Users\analyst\AppData\Local\Temp\phenyldiethanolamine\asbestsag.ini；导入表含 GetPrivateProfileStringW/WritePrivateProfileStringW
> 
> **来源**：`ev-000013` · `ev-000009`

### 6. 自我派生同镜像进程

`T1106` · 置信度 **高** · 动态

安装器进程在数秒内派生多个镜像路径和 SHA256 完全相同的子进程，形成自复制的多进程执行链。

> **证据**：进程时间线：pid 1568 于 01:01:48 启动，01:02:14 派生 7188/4484，4484 于 01:02:25 再派生 1688；四者 SHA256 相同
> 
> **来源**：`ev-000014` · `ref:b419c97ec5`

### 7. 随机词条伪装命名

`T1036` · 置信度 **中** · 静态

版本信息、内部文件名与运行期暂存目录均使用随机英文/丹麦语词条与数字拼接，避免固定字符串被静态检测命中。

> **证据**：版本信息 FileDescription=triviallitteraturen ruralization、InternalName=slav mttedes.exe、ProductName=lidia chesset；暂存名 Collegiality37/phenyldiethanolamine/asbestsag/arbejdstager
> 
> **来源**：`ev-000009` · `ev-000013`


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
| http | `hxxps://firebasestorage.googleapis[.]com/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39[.]bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148` | 443 | download | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%USERPROFILE%\Pictures\Collegiality37\arbejdstager.bin`（上下文）
- `%TEMP%\phenyldiethanolamine\asbestsag.ini`（高置信）
- `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Subclerks.lnk`（上下文）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `firebasestorage[.]googleapis[.]com` | 是 | 动态 |
| `c2_uri` | `/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39.bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `campaign_id` | `newseptember-nmbb2` | 否 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0` | 是 | 动态 |
| `poll_interval_seconds` | `10` | 否 | 动态 |
| `staging_path` | `%USERPROFILE%\Pictures\<random-word>\<random-word>.bin` | 否 | 静态 |
| `config_path` | `%TEMP%\<random-word>\<random-word>.ini` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://firebasestorage.googleapis[.]com/v0/b/newseptember-nmbb2/o/gqzIlPbwdddYHYHFe39[.]bin?alt=media&token=fc552225-ecd2-4c53-ad0c-7c7bd1e10148`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\phenyldiethanolamine\asbestsag.ini` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要判定为勒索软件或窃密软件：本次未观察到文件加密、凭据/浏览器数据收集或数据外发行为。
- 不要把网络日志中的 Windows 更新、DigiCert/OCSP、Edge 更新等系统流量归因于样本。
- 不要声称已建立持久化：本次未观察到 Run 键、服务或计划任务发生变化。
- 不要将进程 ntdll 的少量代码补丁直接归因于样本注入，现有证据无法区分样本与运行环境组件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. NSIS 压缩头未能在静态侧解压，安装脚本与内置第二阶段未还原；暂存路径来自进程内存字符串，未取得文件落地的直接证据。
2. 网络监控对 Firebase 请求返回的是仿真响应，未取得真实 .bin 内容，无法分析下一阶段载荷。
3. 未观察到持久化与凭据窃取行为，但不能据此排除后续阶段具备这些能力。
4. 进程 ntdll 补丁的来源无法区分样本与运行环境组件。
5. 网络请求在分析窗口内以约 10 秒间隔重复，未能确认下载成功后的执行链。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 |
| `ev-000004` | scan.entropy | .text 段熵 6.472，其余段熵正常 |
| `ev-000009` | 字符串提取 | 字符串抽取，含 NSIS 清单与随机化版本信息 |
| `ev-000010` | decompile.ghidra | entry 0x4034a2 反编译，确认 NSIS 安装器逻辑 |
| `ev-000011` | 密码学常量识别 | 仅命中 CRC32 常量，无 AES/SHA 等加密算法常量 |
| `ev-000012` | evidence.record | 网络监控捕获的 Firebase GET 请求与伪装 UA |
| `ev-000013` | evidence.record | 内存转储中的随机命名暂存路径 |
| `ev-000014` | evidence.record | 进程时间线与同镜像多进程派生 |
| `ref:b419c97ec5` | 动态分析平台 | 真实沙箱引爆，产出进程时间线、内存转储与网络日志 |
| `c2_evidence:4600916c` | 连接证据提取 | 动态网络监控记录到 17 次到 firebasestorage[.]googleapis[.]com:443 的连接尝试；未捕获完整会话 |
| `telemetry:4600916c` | 动态遥测 | 动态遥测记录到：监控组件 注册表事件 1 条；监控组件 进程/文件事件 132 条；ETW 短命进程事件 4 条；已过滤工具/系统噪声 22 条 |
| `etw:4600916c:1568` | 进程事件监控 | 短命进程事件：4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe（pid 1568；MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275） |
| `etw:4600916c:7188` | 进程事件监控 | 短命进程事件：4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe（pid 7188；MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275） |
| `etw:4600916c:4484` | 进程事件监控 | 短命进程事件：4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe（pid 4484；MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275） |
| `etw:4600916c:1688` | 进程事件监控 | 短命进程事件：4600916cc6fadc52cfda8076a7c0654f9d937da9406c3fb0942cae166e3382d6.exe（pid 1688；MD5=188A6B0A9AFB725F62B1AE40BDA31C81,SHA256=4600916CC6FADC52CFDA8076A7C0654F9D937DA9406C3FB0942CAE166E3382D6,IMPHASH=6E7F9A29F2C85394521A08B9F31F6275） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
