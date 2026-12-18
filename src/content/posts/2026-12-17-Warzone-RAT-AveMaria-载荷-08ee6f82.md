---
title: "恶意样本分析：Warzone RAT （AveMaria） 载荷（other · cmd · 08ee6f82）"
listTitle: "Warzone RAT (AveMaria) 载荷 · 08ee6f82"
published: 2026-12-17
draft: false
description: "恶意（置信度中）：Warzone RAT (AveMaria) 载荷 · loader/rat · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Warzone RAT (AveMaria) 载荷", "loader", "rat", "Script"]
family: "Warzone RAT (AveMaria) 载荷"
behaviors: ["loader", "rat"]
formats: ["Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "脚本宿主动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Warzone RAT (AveMaria) 载荷**（存疑） · 置信度 **中**
> 
> 别名：AveMaria、Warzone RAT
> 
> 该 CMD 批处理实为 CAB 多态文件，运行后经 PowerShell 解码、异或解密、expand 释放并启动 LuaJIT 宿主 AizvTfl.exe；动态沙箱中该宿主在内存中反射加载了一个未列名的 PE 载荷，载荷字符串包含在线/离线键盘记录、剪贴板监控、文件上传下载以及“Uploading file to Controller:”等远控功能，同时宿主持续解析三个 DuckDNS 域名并连接 8160 端口，具备明确的加载器与远控窃密行为。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Warzone RAT (AveMaria) 载荷** · 别名 AveMaria、Warzone RAT · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · rat |
| 难度 | hard |
| 首次出现 | 2026-12-15 13:47:25 |
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/08ee6f82658717760ec849d0c83f0abacaab8130b439a7b948965a4c8ca02664/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装批处理嵌入CAB</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解码脚本并释放文件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">释放并启动AizvTfl</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">LuaJIT加载混淆脚本</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">反射加载内存PE载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `08ee6f82658717760ec849d0c83f0abacaab8130b439a7b948965a4c8ca02664` |
| MD5 | _未记录_ |
| 大小 | 995,325 字节（972.0 KB） |
| 类型 | other · `cmd` |
| TLSH | `T1E92523F9B2CE8519FF22E5638A8D7A1911109ACF5177A4DC341C89BCBBE3138F6415E8` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **6** 条静态可得、**3** 条经动态分析取得。

### 1. 伪装批处理嵌入CAB

`T1027` · 置信度 **高** · 静态

文件以 MSCF 为文件头，同时作为批处理脚本执行；批处理行位于 CAB 头部之后，借助 ^ 转义混淆命令，使用 extrac32 解出 CAB 内名为 nhoomh 的加密文件。

> **证据**：文件头 4d 53 43 46（MSCF），偏移 0x2c 起为批处理行；CAB 头部 coffFiles=0xd1b，文件表项名 nhoomh，大小 991699 字节。
> 
> **来源**：`ref:31b6e5328c` · `ref:e5dd018318`

### 2. 解码脚本并释放文件

`T1059.001` · 置信度 **高** · 静态

PowerShell 隐藏执行 -EncodedCommand 载荷：将 %TEMP%\0qpfvd 逐字节先异或 0x06 再异或 0x14（等价异或 0x12）写入 %TEMP%\nhoomh，再调用 expand.exe 解压到 %USERPROFILE%\AizvTfl，并以隐藏窗口启动 AizvTfl.exe，参数为 lfTvziA。

> **证据**：解码明文 PowerShell 含 ReadAllBytes、-bxor 0x06 -bxor 0x14、expand.exe、Start-Process -ArgumentList \"lfTvziA\" -WindowStyle Hidden；内层 CAB 解出 AizvTfl.exe、lfTvziA、lua51.dll、AizvTfl.UP。
> 
> **来源**：`ref:1fd02e14d6` · `ref:75b53474b7`

### 3. 释放并启动AizvTfl

`T1059.003` · 置信度 **高** · 动态

动态沙箱中 cmd.exe 被拉起后生成 AizvTfl.exe 进程（PID 2444），主模块路径为 C:\Users\analyst\AizvTfl\AizvTfl.exe，证明批处理解码链在真实环境中执行并释放了 LuaJIT 宿主。

> **证据**：watch_timeline.json 记录 cmd.exe PID 7740；内存扫描报告 scan_report.json 记录 main_image_path 为 C:\Users\analyst\AizvTfl\AizvTfl.exe（PID 2444，32 位）。
> 
> **来源**：`ref:c9b599c71c` · `ref:225136c02e` · `ref:53afb63ac8`

### 4. LuaJIT加载混淆脚本

`T1140` · 置信度 **高** · 静态

AizvTfl.exe 导入 luaL_newstate、luaL_loadfile、lua_pcall 及 LuaJIT 版本符号，并依赖同目录 lua51.dll；参数 lfTvziA 是 1009176 字节单行 Lua 混淆脚本，首段内嵌 758568 字符 base64（解码 568926 字节，熵约 7.999）后再接 VM 风格混淆代码。

> **证据**：导入表含 lua51.luaL_loadfile / lua51.luaJIT_version_2_1_1748495995；lfTvziA 以 local skhpf = \"...\" 开头，解码块熵 7.999。
> 
> **来源**：`ref:02608974e2`

### 5. 反射加载内存PE载荷

`T1620` · 置信度 **高** · 动态

AizvTfl.exe 进程内存在一个未列入模块列表、MEM_MAPPED 的可执行 PE（基址 14df0000，5 个节），大小约 0x7b000；内存扫描将其标记为 implanted_pe，并从进程转储中还原出 515360 字节的植入 PE。

> **证据**：scan_report.json 中 modified.total=2、patched=1、implanted_pe=1；workingset_scan 模块 14df0000，has_pe=1，is_listed_module=0，protection=20，MEM_MAPPED；dump_report.json 导出 14df0000.exe。
> 
> **来源**：`ref:53afb63ac8` · `ref:6f47c6236a`

### 6. 查询DuckDNS并连接C2

`T1071.001` · 置信度 **高** · 动态

运行期间 AizvTfl.exe 对 maddycasefastfsat[.]duckdns[.]org、widerthingscomegood[.]duckdns[.]org、playmansiongreat[.]duckdns[.]org 发起 DNS 解析，并持续向 192.0.2[.]123:8160 发起 TCP 连接（观测到 531 次连接请求），监控端 TLS 包装握手报错，未完成完整 C2 会话。

> **证据**：网络监控日志出现 AizvTfl.exe (2444) requested TCP 192.0.2[.]123:8160 共 531 次，以及三个 *.duckdns.org 的 A 记录请求；代理监听器在 wrap_socket 阶段抛出 ssl.SSLError。
> 
> **来源**：`ref:53afb63ac8`

### 7. 记录键盘输入

`T1056.001` · 置信度 **中** · 静态

植入载荷包含在线与离线键盘记录功能及其启停提示字符串，表明其可在离线/在线状态下收集用户按键输入。

> **证据**：内存转储还原的植入 PE 字符串含 Online Keylogger Started、Offline Keylogger Started、Online/Offline Keylogger Stopped、Keylogger initialization failure。
> 
> **来源**：`ref:6f47c6236a`

### 8. 监控剪贴板内容

`T1115` · 置信度 **中** · 静态

植入载荷包含剪贴板文本捕获逻辑及标记字符串，用于记录用户复制/粘贴的文本内容。

> **证据**：植入 PE 字符串含 [Text copied to clipboard]、[Text pasted from clipboard]、[End of clipboard]、[Down]。
> 
> **来源**：`ref:6f47c6236a`

### 9. 上传下载远程文件

`T1041` · 置信度 **中** · 静态

植入载荷具备通过控制器上传、下载文件的能力和相应错误处理，支持远程文件管理与数据回传。

> **证据**：植入 PE 字符串含 Uploading file to Controller:、Uploaded file:、Downloading file:、Downloaded file:、Failed to download file:、Unable to create file:。
> 
> **来源**：`ref:6f47c6236a`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `maddycasefastfsat[.]duckdns[.]org` | 8160 | c2 | 静态 | ⏳ 未观测 |
| tcp | `widerthingscomegood[.]duckdns[.]org` | 8160 | c2 | 静态 | ⏳ 未观测 |
| tcp | `playmansiongreat[.]duckdns[.]org` | 8160 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%USERPROFILE%\AizvTfl\AizvTfl.exe`（上下文）
- `%USERPROFILE%\AizvTfl\lfTvziA`（上下文）
- `%USERPROFILE%\AizvTfl\lua51.dll`（上下文）
- `%TEMP%\0qpfvd`（高置信）
- `%TEMP%\nhoomh`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `maddycasefastfsat[.]duckdns[.]org, widerthingscomegood[.]duckdns[.]org, playmansiongreat[.]duckdns[.]org` | 是 | 静态 |
| `c2_port` | `8160` | 是 | 静态 |
| `install_path` | `%USERPROFILE%\AizvTfl` | 是 | 动态 |
| `loader_script` | `lfTvziA（单行 LuaJIT 混淆脚本，内嵌 base64 高熵二进制块）` | 是 | 静态 |
| `payload_loading` | `内存中反射加载未列名 PE（植入模块 14df0000）` | 是 | 动态 |
| `encryption_algo` | `TLS（载荷内置 mbedTLS 风格证书/错误字符串；握手未完成）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `maddycasefastfsat[.]duckdns[.]org`、`widerthingscomegood[.]duckdns[.]org`、`playmansiongreat[.]duckdns[.]org`（端口 8160）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\0qpfvd`、`%TEMP%\nhoomh` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 未观察到文件加密、勒索信或批量破坏行为，不应将其归类为 ransomware 或 wiper。
- 虽然载荷含服务控制与注册表相关 API 字符串，但遥测中未见 Run 键、服务安装或计划任务写入，不能据此断言已建立持久化。
- 网络监控中 TLS 握手未完成，未取得完整 C2 请求/响应，因此不能把 C2 协议细节、URI 或成功通信标记为已动态确认。
- 未取得多引擎/YARA 的直接家族命名，Warzone RAT/AveMaria 属于基于字符串与功能的候选归因，置信度中等，不宜当作确定命名。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 脱壳 | 是（stage2 `2b8e3c27f4f0177210ff7d8b24447110d1ddda0498c4c8f63b5a8dda3f75dc74`） |

**局限与待验证**

1. 网络监控端在 TLS 握手阶段报 ssl.SSLError，未取得 C2 完整请求/响应或成功会话；按无成功会话不得标 dynamic 的口径，C2 条目与 c2_hosts/c2_port 均标为 static，pending_dynamic_verify=true，需后续在受控环境确认协议与 URI。
2. Lua 脚本采用 VM 风格混淆，未完成完整反编译；内嵌 base64 数据块解码后熵约 7.999，静态未能直接解出明文配置。
3. 植入 PE 来自进程内存转储，节头与导入表为非标准/重建形态，部分静态解析依赖重建导入线索，可能缺失少量 API 语义。
4. 家族归因基于载荷字符串与行为特征，缺少多引擎/YARA 的独立命名佐证，故标记 uncertain=true。
5. 遥测未观察到 Run 键、服务安装或计划任务等持久化变更；受监控窗口与重定向网络限制，不能据此断言样本绝对不建立持久化或不存在其他 C2。
6. 动态运行时间有限，键盘记录与剪贴板捕获的实际数据回传未被完整复现，仅由植入载荷中的功能字符串与代码面支撑。

## 证据索引

<details>
<summary>展开 9 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c9b599c71c` | 动态分析平台 | 动态沙箱回滚后经预置 launch spec 投放并观测样本，产生 cmd.exe 候选进程与内存转储，产物打包为 zip。 |
| `ref:225136c02e` | zip-inspect | 解析沙箱产物 ctl/watch_timeline.json：cmd.exe PID 7740，候选进程 1 个，检测转储 6 个文件。 |
| `ref:53afb63ac8` | zip-inspect | 解析动态遥测与网络监控日志：AizvTfl.exe PID 2444 向 192.0.2[.]123:8160 发起 531 次 TCP 请求，解析三个 DuckDNS 域名，TLS 握手报错；内存扫描报告显示 main_image_path 与 implanted_pe=1。 |
| `ref:6f47c6236a` | zip-inspect | 从内存转储还原植入 PE（14df0000.exe，515360 字节，sha256 ec09bf5e...），提取键盘记录、剪贴板、文件上传下载、TLS 等功能字符串与重建导入表，并比对遥测状态。 |
| `ref:02608974e2` | static-script | 解析 AizvTfl.exe/lua51.dll 导入表（luaL_loadfile、luaJIT_version_2_1 等），检查 lfTvziA Lua 脚本结构、内嵌 base64（解码 568926 字节，熵 7.999）。 |
| `ref:1fd02e14d6` | static-script | 提取并解码批处理中的 PowerShell -EncodedCommand，得到异或 0x12、expand 解压、创建 AizvTfl 目录并隐藏启动 AizvTfl.exe 的明文脚本。 |
| `ref:75b53474b7` | static-extract | 内层 CAB 解出 AizvTfl.exe、lfTvziA、lua51.dll、AizvTfl.UP 四个文件并计算哈希。 |
| `ref:e5dd018318` | static-script | 解析外层 MSCF 多态 CAB，按文件表项提取名为 nhoomh 的 991699 字节加密内容。 |
| `telemetry:08ee6f82` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 400 条；已过滤工具/系统噪声 24 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
