---
title: "恶意样本分析：MixEleven Loader（PE · exe · a07f9b64）"
listTitle: "MixEleven Loader · a07f9b64"
published: 2026-12-17
draft: false
description: "恶意（置信度低）：MixEleven Loader · loader/downloader/dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["MixEleven Loader", "loader", "downloader", "dropper", "PE"]
family: "MixEleven Loader"
behaviors: ["loader", "downloader", "dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **MixEleven Loader**（存疑） · 置信度 **低**
> 
> 样本在动态沙箱中真实启动并向硬编码的 Google Drive 下载地址发起 DNS 解析与完整 HTTP GET 请求；静态反编译证明其使用自定义替换表还原内嵌 C2 配置 185.156.73[.]98/service，并具备从 C2 拉取响应、写入系统临时目录、用随机文件名落地后以 CreateProcessA/ShellExecuteA 执行第二跳、写入 HKCU 注册表的完整下载执行链。动态窗口内未进入第二跳，故整体置信度高但第二阶段行为仍待动态复验。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **MixEleven Loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader · dropper |
| 难度 | medium |
| 首次出现 | 2026-12-17 14:02:16 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内存还原C2地址</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">延时后请求Google下载</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">从C2拉取第二跳载荷</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">临时目录落地可执行文件</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">创建进程执行落地载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350` |
| MD5 | _未记录_ |
| 大小 | 148,480 字节（145.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `19abccfc67f3c5c9ee1339049bce8639` |
| TLSH | `T122E38D1175D3C4B2D1B6093108A4AAA58A7D7C210BA1AEBB37E46B2D0F343D1D973D7B` |
| 编译时间 | 2025-11-26 00:06:41 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.63（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **5** 条静态可得、**2** 条经动态分析取得。

### 1. 内存还原C2地址

`T1027` · 置信度 **高** · 动态

启动阶段通过自定义替换表解码内嵌配置，在堆中生成并多次拷贝 C2 地址 185.156.73[.]98 与路径 /service；该地址在首次外联前即已存在。

> **证据**：内存取证：样本启动后约 24 秒的进程内存转储已出现 185.156.73[.]98/service，早于后续 DNS 请求；静态函数 FUN_000e37ee (0xe37ee) 使用 FNV-1a 查表逐字符替换解码。
> 
> **来源**：`ev-000021` · `call_177e97253c7b4faa89dc3f55`

### 2. 延时后请求Google下载

`T1071.001` · 置信度 **高** · 动态

启动后先随机休眠 1–5 秒，随后通过 WinINet 解析并连接 drive[.]usercontent[.]google[.]com 的 443 端口，发送 GET /download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t 以下载下一阶段内容。

> **证据**：动态沙箱网络监控：进程创建后约 35 秒解析 drive[.]usercontent[.]google[.]com 并建立 TCP 443 连接，随后记录到完整 HTTP GET 请求（Host: drive[.]usercontent[.]google[.]com）；对应静态函数 FUN_000e2575 (0xe2575) 调用 InternetOpenA/InternetConnectA(端口 0x1bb)/HttpOpenRequestA/HttpSendRequestA。
> 
> **来源**：`call_177e97253c7b4faa89dc3f55` · `ev-000018`

### 3. 从C2拉取第二跳载荷

`T1105` · 置信度 **中** · 静态

FUN_000e23c4/FUN_000e2729 将 URL 拆分为主机与路径后，使用 WinINet 向 185.156.73[.]98:80 发起 HTTP GET，并通过 InternetReadFile 循环把响应体读入可增长的内存缓冲区，供上层校验与落地。

> **证据**：FUN_000e23c4 (0xe23c4) 调用 InternetConnectA(port=0x50=80)/HttpOpenRequestA/HttpSendRequestA/InternetReadFile；FUN_000e2049 (0xe2049) 以 1000 字节为单位 InternetReadFile 并动态扩容缓冲区；内存中已还原 185.156.73[.]98/service。
> 
> **来源**：`ev-000015` · `ev-000020`

### 4. 临时目录落地可执行文件

`T1105` · 置信度 **高** · 静态

FUN_000e151b 校验响应长度大于 0x800 字节后，以 GetTempPathA 取系统临时目录，用 9–13 位随机字符构造文件名，经 CreateFileA/WriteFile 写出下载内容，准备执行。

> **证据**：FUN_000e151b (0xe151b) 调用 GetTempPathA (0xe14ee)、FUN_000e1764/185e 按字母表 A6789STD... 生成 9–13 位随机文件名，并以 CreateFileA/WriteFile 写入。
> 
> **来源**：`ev-000014`

### 5. 创建进程执行落地载荷

`T1204.002` · 置信度 **高** · 静态

落地完成后调用 CreateProcessA 直接执行临时文件；若 CreateProcessA 失败则退回 ShellExecuteA("open", ...) 启动同一路径，实现第二跳载荷执行。

> **证据**：FUN_000e151b 在 0xe1704 调用 CreateProcessA、在 0xe172c 调用 ShellExecuteA("open")；执行路径来自随机文件名与 GetTempPathA。
> 
> **来源**：`ev-000014`

### 6. 写入HKCU注册表项

`T1112` · 置信度 **中** · 静态

FUN_000e3742 以 HKEY_CURRENT_USER(0x80000001) 为根调用 RegCreateKeyExA、RegOpenKeyExA、RegSetValueExA 与 RegCloseKey，把字符串值写入注册表；键名与值名由运行期构造，本次未动态观测到写入。

> **证据**：FUN_000e3742 (0xe3742) 反向代码：RegCreateKeyExA(HKEY_CURRENT_USER,...) + RegOpenKeyExA + RegSetValueExA + RegCloseKey；导入表含 ADVAPI32 注册表 API。
> 
> **来源**：`ev-000016`

### 7. 循环重试与时间规避

`T1497.003` · 置信度 **中** · 静态

FUN_000e368a 最多循环 10–15 次、每次 Sleep(2000) 重试外联并按返回值分支，配合启动随机睡眠降低在分析环境中的瞬时命中率。

> **证据**：FUN_000e368a (0xe368a) 循环调用 FUN_000e151b 并 Sleep(2000)，计数阈值 10/15；FUN_000e38f0 起始调用 FUN_000e2c0d(1000,5000)+Sleep，并在轮询路径使用 2000ms 等待。
> 
> **来源**：`ev-000022` · `ev-000017`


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
| http | `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t` | 443 | download | 动态 | 已观测 |
| http | `hxxp://185.156.73[.]98/service` | 80 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\<随机9-13位字符>.exe`（高置信）

**注册表**

- `HKCU\<运行期构造的子键>（RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA，键名与值名待还原）`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `185.156.73[.]98` | 是 | 静态 |
| `c2_port` | `80` | 是 | 静态 |
| `c2_uri` | `/service` | 是 | 静态 |
| `download_url` | `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t` | 是 | 动态 |
| `mode_marker` | `mixeleven` | 否 | 静态 |
| `install_path` | `%TEMP%\<随机9-13位字符>.exe` | 否 | 静态 |
| `string_obfuscation` | `自定义替换表 + FNV-1a 查表` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxp://drive.usercontent[.]google[.]com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t`、`hxxp://185.156.73[.]98/service`（端口 443, 80）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\<随机9-13位字符>.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\<运行期构造的子键>（RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA，键名与值名待还原）`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭当前动态窗口内的单次 Google Drive 请求断言已完成第二跳载荷执行或已建立持久化：本次未观测到对 185.156.73[.]98:80 的连接、临时文件落地或注册表写入。
- 不能将 185.156.73[.]98 的连接标为已动态验证：该地址来自启动阶段内存还原与静态配置，动态沙箱未看到对它的实际请求。
- 不能把该样本当作勒索或窃密软件：静态导入与代码中未见文件加密、浏览器凭据或键盘记录行为。
- 不能将 mixeleven/mixtwelve/mixthirt 直接认定为已公开家族名；它们仅是样本内的模式/分支字符串，家族命名仅为低置信候选。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱在分析窗口内仅观测到样本对 drive[.]usercontent[.]google[.]com 的 DNS 解析、TCP 443 连接及完整 HTTP GET 请求；未观测到对 185.156.73[.]98:80 的后续连接，第二跳载荷未落地或执行，相关后续行为均为静态证据，需在能返回有效 Google Drive 响应的环境中复验。
2. 未观测到子进程创建、临时目录文件写入或 HKCU 注册表写入事件；FUN_000e151b 描述的执行链与 FUN_000e3742 描述的注册表操作均为静态反编译结论，pending_dynamic_verify 仍为 true。
3. 注册表目标子键名与值名由运行期构造，静态未完整还原，仅确认根键 HKCU 以及 RegCreateKeyExA/RegOpenKeyExA/RegSetValueExA 的调用关系。
4. 未取得外部多引擎判定或 YARA 指纹；family 字段的候选命名仅依据样本内模式字符串，置信度低，需结合外部情报复核。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000021` | decompile.function | 反编译 FUN_000e37ee @ 0xe37ee：基于 FNV-1a 查表的逐字符替换解码 |
| `ev-000018` | decompile.function | 反编译 FUN_000e2575 @ 0xe2575：硬编码 Google Drive URL 的 WinINet 443 下载流程 |
| `ev-000015` | decompile.function | 反编译 FUN_000e23c4 @ 0xe23c4：解析 URL 后 HttpOpenRequestA/HttpSendRequestA/InternetReadFile 读取响应 |
| `ev-000020` | decompile.function | 反编译 FUN_000e2049 @ 0xe2049：InternetReadFile 循环扩容读取响应体 |
| `ev-000014` | decompile.function | 反编译 FUN_000e151b @ 0xe151b：随机文件名、GetTempPathA、CreateProcessA/ShellExecuteA 执行第二跳 |
| `ev-000016` | decompile.function | 反编译 FUN_000e3742 @ 0xe3742：HKCU RegCreateKeyExA/RegSetValueExA 写入注册表 |
| `ev-000022` | decompile.function | 反编译 FUN_000e368a @ 0xe368a：Sleep(2000) 循环重试与阈值分支 |
| `ev-000017` | decompile.function | 反编译 FUN_000e38f0 @ 0xe38f0：启动延时、Google Drive 下载、模式串比较与 /service 拼接主流程 |
| `ev-000013` | decompile.function | 反编译 FUN_000e69db @ 0xe69db：主函数传入模式字符串 mixeleven 并调用 FUN_000e38f0 |
| `call_177e97253c7b4faa89dc3f55` | dynamic_sandbox | 动态沙箱时间线与内存转储/网络日志：进程 7400 创建；01:52:32 解析 drive[.]usercontent[.]google[.]com，01:52:40 记录到完整 GET /download?... 请求；内存转储中出现 185.156.73[.]98 与 /service |
| `dynamic_plan:a07f9b64` | PE 结构解析 | 纯字节预检类型 pe_exe，建议档位 windows_sandbox，反调试分级 crt_runtime_boilerplate |
| `c2_evidence:a07f9b64` | 连接证据提取 | 动态网络监控记录到 1 次到 drive[.]usercontent[.]google[.]com:443 的连接尝试；未捕获完整会话 |
| `telemetry:a07f9b64` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 186 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:a07f9b64:7400` | 进程事件监控 | 短命进程事件：a07f9b64f77b6f03fa604594515817aa96fc41db5793d09e50952471a73c1350.exe（pid 7400；MD5=32C6ED66AE8D516CD976458676A5C5D8,SHA256=A07F9B64F77B6F03FA604594515817AA96FC41DB5793D09E50952471A73C1350,IMPHASH=19ABCCFC67F3C5C9EE1339049BCE8639） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
