---
title: "恶意样本分析：ServerUpDown（PE · exe · 68b4c76a）"
listTitle: "ServerUpDown · 68b4c76a"
published: 2026-12-04
draft: false
description: "恶意（置信度中）：ServerUpDown · backdoor/rat · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["ServerUpDown", "backdoor", "rat", "PE"]
family: "ServerUpDown"
behaviors: ["backdoor", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ServerUpDown**（存疑） · 置信度 **中**
> 
> 别名：server_updown、Rust WebSocket backdoor
> 
> 样本为 UPX 加壳的 32 位 Rust 程序，运行后在内存中还原出完整载荷；载荷实现 TLS WebSocket 服务端，绑定 0.0.0[.]0:443 与 0.0.0[.]0:50030 等待入站控制连接，并通过 cmd /c 与 CreateProcessW 执行远端命令、通过 !upload/!down 分支处理文件收发。上述远程命令执行与文件传输能力由反编译分支、字符串与导入调用链共同证明，构成典型后门/远控能力。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ServerUpDown** · 别名 server_updown、Rust WebSocket backdoor · _存疑_ |
| 置信度 | **中** |
| 行为类 | backdoor · rat |
| 难度 | hard |
| 首次出现 | 2026-12-03 10:08:15 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">启动后常驻运行</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内存自解压还原载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">监听双端口等待连接</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1571</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">建立 TLS WebSocket 通道</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1573.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">执行远端 shell 命令</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e` |
| MD5 | _未记录_ |
| 大小 | 1,131,008 字节（1.1 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `e88562bf8146321e8b42bd6a34959a10` |
| TLSH | `T1013523F9C81F8079DBD85236738B54D9923E90F1A4ABA5B83C6FB4E1C432BC568C4D24` |
| 编译时间 | 2026-05-14 08:22:35 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.93（`UPX1`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **6** 条行为，每条都挂了证据；其中 **4** 条静态可得、**2** 条经动态分析取得。

### 1. 启动后常驻运行

`T1204.002` · 置信度 **高** · 动态

样本被投放后创建独立进程并持续运行，未自行退出，为后续入站控制会话保持宿主环境。

> **证据**：动态时间线显示 pid 5340 于投放后约 6 秒出现并保持存活；进程创建事件记录镜像路径与父进程为命令行解析器。
> 
> **来源**：`ref:161ddc568e` · `ref:ae29a28dfd`

### 2. 内存自解压还原载荷

`T1027.010` · 置信度 **高** · 动态

UPX 外壳在内存中解压自身，原始高熵外壳段被还原为可执行载荷，内存镜像与磁盘文件不一致。

> **证据**：静态：UPX0/UPX1/UPX2 段、UPX1 熵 7.931、入口位于 UPX1；动态：内存扫描报告显示 1 个已解包段、6845 处补丁、节头被修改，转储镜像 SHA-256 与磁盘文件不同。
> 
> **来源**：`ref:7d8d70c4f0` · `ref:56d580d9ee` · `ref:8fd2a0b737` · `ref:ae29a28dfd`

### 3. 监听双端口等待连接

`T1571` · 置信度 **高** · 静态

载荷调用 socket/bind/listen/accept，在 0.0.0[.]0:443 与 0.0.0[.]0:50030 上建立入站监听，等待控制端接入。

> **证据**：0x4150b7 mov dword [edx], 0x598e18（指向 "0.0.0[.]0:443"）；0x428a61 call socket、0x428b6e call bind、0x428b7f call listen、0x4156f1 call accept；另有 0x598e30 处的 "0.0.0[.]0:50030" 绑定配置。
> 
> **来源**：`ref:b787ab9964` · `ref:ec289e69ba` · `ref:892307ba9f`

### 4. 建立 TLS WebSocket 通道

`T1573.002` · 置信度 **高** · 静态

使用 rustls 服务端与 tokio-tungstenite 完成 WebSocket 握手，并用 rcgen 生成自签名证书，为控制指令提供加密的 WebSocket 传输通道。

> **证据**：依赖路径包含 tokio-tungstenite-0.23.1、tungstenite-0.23.0、rustls-0.23.37、rcgen-0.13.2；字符串含 Sec-WebSocket-Key/Sec-WebSocket-Version 与 TLS 握手状态文案。
> 
> **来源**：`ref:da3fe8cb78` · `ref:53f689e4dd` · `ref:892307ba9f`

### 5. 执行远端 shell 命令

`T1059.003` · 置信度 **高** · 静态

收到控制指令后拼接 cmd /c 命令行并调用 CreateProcessW 启动子进程，实现任意命令执行。

> **证据**：0x598e64 处 "cmd/c" 与 0x598e67 处 "/c" 被拼装；rva 0xe130b 处 call dword ptr [0x598164] 即 CreateProcessW；控制分支以 !upload 等前缀区分指令。
> 
> **来源**：`ref:fe0d03012b` · `ref:ec289e69ba` · `ref:ebf0c586d4` · `ref:892307ba9f`

### 6. 上传下载远程文件

`T1105` · 置信度 **中** · 静态

指令分发函数识别 !upload 与 !down 前缀，分别处理本地文件外传与远端文件落盘，使用 NtCreateFile/NtWriteFile/NtReadFile 完成文件 I/O。

> **证据**：反编译 FUN_00408b6c 中 FUN_004ae5d9("!upload", 7) 分支与 "Saved file!" 提示；0x598c88 处命令表 "!upload!down!addlife!check!stop"；rva 0x4baa0/0xee042 分别调用 NtCreateFile/NtWriteFile。
> 
> **来源**：`ref:ebf0c586d4` · `ref:892307ba9f` · `ref:ec289e69ba`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `0[.]0[.]0[.]0:443` | 443 | c2 | 静态 | ⏳ 未观测 |
| tcp | `0[.]0[.]0[.]0:50030` | 50030 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `listen_addr` | `0[.]0[.]0[.]0:443 与 0[.]0[.]0[.]0:50030` | 是 | 静态 |
| `transport` | `TLS WebSocket 服务端（tokio-tungstenite + rustls，rcgen 生成自签名证书）` | 是 | 静态 |
| `command_prefixes` | `!upload / !down / !addlife / !check / !stop` | 是 | 静态 |
| `encryption_algo` | `TLS 1.2/1.3（aws-lc-rs 密码套件）` | 否 | 静态 |
| `auth_token` | `47c6235b4d2611184` | 否 | 静态 |
| `license_state` | `Survival Time / addlife（天数，提示 Must Less than 30）` | 否 | 静态 |
| `process_spawn` | `cmd /c <远端命令>` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `0[.]0[.]0[.]0:443`、`0[.]0[.]0[.]0:50030`（端口 443, 50030）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得判定为持久化：运行期间未观察到 Run 键、服务或计划任务写入；遥测中新增的服务与根证书均属分析环境自身组件。
- 不得把 0.0.0[.]0:443/50030 当作远端 C2 地址：它们是本地监听端点，样本运行窗口内没有产生任何面向外部地址的 DNS/HTTP 会话。
- 不得判定为凭据窃取或勒索：没有观察到 lsass/浏览器数据访问或加密文件行为；内存中出现的 comsvcs 模块转储属于分析环境的取证机制。
- 不得判定为下载器：样本自身未主动拉取二级载荷，只有等待入站指令的服务端逻辑。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `b6fe1703b9cae207b712b7282cd2cfcd133e7f02dba6a1105958502ee7c988d3`） |

**局限与待验证**

1. 动态窗口内样本的入站控制端口未收到任何操作者会话，网络日志中没有样本进程的对外连接，因此远程命令执行与文件传输只能由静态调用链证明，未取得运行时会话样本。
2. WebSocket 帧格式、认证握手细节与多客户端会话管理未完全还原，仅确认命令前缀与传输栈。
3. addlife/Survival Time 等授权字段的业务含义由字符串与分支推断，未在运行中触发验证。
4. 样本为本地监听型后门，二进制中不存在可静态提取的远端域名或 IP，故 c2 字段记录的是监听端点并标记待动态验证。
5. 分析对象为 32 位 PE，未发现其他架构载荷或外部配置文件。

## 证据索引

<details>
<summary>展开 8 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000010` | 样本分诊 | 加壳判定 85%：UPX 段名、极少量导入、W^X 段 |
| `ev-000007` | PE 结构解析 | PE 结构：3 段、入口 RVA 0x27B7B0、导出目录异常 |
| `ev-000012` | 字符串提取 | 载荷字符串：命令表、监听地址、授权文案 |
| `ev-000017` | 密码学常量识别 | SHA-256/base64 常量命中，佐证 Rust TLS 栈 |
| `ev-000021` | decompile.ghidra | 反编译 FUN_00408b6c：!upload 指令分支 |
| `ev-000022` | decompile.ghidra | 反编译 FUN_00408b6c：指令分发状态机 |
| `telemetry:68b4c76a` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 128 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:68b4c76a:5340` | 进程事件监控 | 短命进程事件：68b4c76a2280e3c31130d4de12b12dfd479a476f347f5b4a58cb2483d74aba7e.exe（pid 5340；MD5=1BFE2B9493128574907A8279256A8BCC,SHA256=68B4C76A2280E3C31130D4DE12B12DFD479A476F347F5B4A58CB2483D74ABA7E,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
