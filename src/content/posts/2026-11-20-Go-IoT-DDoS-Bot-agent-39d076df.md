---
title: "恶意样本分析：Go-IoT-DDoS-Bot — agent（ELF · elf · 39d076df）"
published: 2026-11-20
draft: true
description: "恶意（置信度中）：Go-IoT-DDoS-Bot(agent) · botnet · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["Go-IoT-DDoS-Bot", "botnet", "ELF"]
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Go-IoT-DDoS-Bot(agent)**（存疑） · 置信度 **中**
> 
> 别名：Go Mirai 变体、Go 语言 IoT DDoS 僵尸网络
> 
> 样本为静态链接的 Go 程序，主包函数与字符串明确实现了一套 IoT 僵尸网络逻辑：启动即写入 crontab @reboot 持久化，向硬编码 HTTP C2 注册并周期性轮询任务，使用 36 组 Mirai 风格 Telnet 口令扫描随机 IP 的 2323 端口进行自我传播，并可执行 UDP/TCP/原始包 SYN/ACK 洪水。行为链条由反汇编、符号表和常量交叉验证，恶意性明确；本次动态执行通道未能成功启动，因此未取得真机行为佐证。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Go-IoT-DDoS-Bot(agent)** · 别名 Go Mirai 变体、Go 语言 IoT DDoS 僵尸网络 · _存疑_ |
| 置信度 | **中** |
| 行为类 | botnet |
| 难度 | medium |
| 首次出现 | 2026-11-20 10:35:35 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/39d076dfe1818490d1d8b009a4481ea5cc2182a460a974f3705b528ed3229d95/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">写入 crontab 自启</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">注册并回传画像</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">45秒心跳保活</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">轮询下发任务</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Telnet 口令爆破</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1110.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `39d076dfe1818490d1d8b009a4481ea5cc2182a460a974f3705b528ed3229d95` |
| MD5 | _未记录_ |
| 大小 | 6,287,522 字节（6.0 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. 写入 crontab 自启

`T1053.003` · 置信度 **高** · 静态

persist 取自身可执行路径，执行 sh -c "(crontab -l 2>/dev/null | grep -v <自身路径>; echo '@reboot <自身路径> >/dev/null 2>&1') | crontab -"，实现开机自启并避免重复条目。

> **证据**：0x663b00 main.persist；0x76764e crontab 清理/写入模板；0x75ab63 "@reboot %s >/dev/null 2>&1\n"；0x4caa60 os.executable
> 
> **来源**：`ev-000017` · `ev-000023`

### 2. 注册并回传画像

`T1071.001` · 置信度 **高** · 静态

register 采集 bot_id、hostname、arch、Go 版本，构造 JSON 并以 HTTP POST 发送至 C2 的 /bot/register；失败时每 5 秒重试直至成功。

> **证据**：0x660960 main.register；字符串 /bot/register；0x4ceb40 os.hostname、0x532520 net.Interfaces、0x4d2e80 crypto/sha256.Sum256；0x4c9720 os.Getenv
> 
> **来源**：`ev-000018` · `ev-000023`

### 3. 45秒心跳保活

`T1071.001` · 置信度 **高** · 静态

heartbeat 每 45 秒向 C2 的 /bot/heartbeat 发送含 bot_id 与状态的 JSON，维持控制端在线列表。

> **证据**：0x660c40 main.heartbeat；0xa7a358200=45,000,000,000ns；接口 /bot/heartbeat；0x752b5c "bot_id"
> 
> **来源**：`ev-000016` · `ev-000023`

### 4. 轮询下发任务

`T1071.001` · 置信度 **高** · 静态

pollLoop 每 3 秒 GET /cmd?bot_id=<id>，解析返回的 JSON 任务列表，为每个任务启动 goroutine 执行，并在完成后 POST /cmd/ack 回报。

> **证据**：0x660d20 main.pollLoop；0x754594 "/cmd?bot_id="；0x4f32c0 encoding/json.Unmarshal；0x458c40 启动 goroutine；接口 /cmd/ack
> 
> **来源**：`ev-000019` · `ev-000023`

### 5. Telnet 口令爆破

`T1110.001` · 置信度 **高** · 静态

telnetSpray 内置 36 组账号口令，对目标主机逐组建立 TCP 连接并发送用户名、口令，读取回显并以 "busybox"/"linux" 等特征判断登录成功。

> **证据**：0x6631a0 main.telnetSpray；.data 0x9f9c60 处 36 组凭据表（admin/admin、root/vizxv、root/xc3511、root/hi3518、root/Zte521、root/oelinux123、support/support、ubnt/ubnt、cisco/cisco 等）；0x527680 net.DialTimeout 4s
> 
> **来源**：`ev-000020` · `ev-000023`

### 6. 扫描 2323 端口

`T1046` · 置信度 **中** · 静态

scannerLoop 每 20 秒生成一个随机公网 IPv4，以 1.2 秒超时连接其 2323/TCP 端口，成功则交给 Telnet 爆破模块继续。

> **证据**：0x662ce0 main.scannerLoop；0x662540 main.randIP；端口立即数 0x913=2323；超时 0x47868c00=1.2s；间隔 0x4a817c800=20s
> 
> **来源**：`ev-000023`

### 7. 上报开放设备

`T1046` · 置信度 **中** · 静态

对扫描成功的目标记录 ip/port 并 POST 至 C2 的 /report，用于向控制端汇报可感染设备。

> **证据**：0x662ce0 分支调用 0x65ffe0 main.post，路径 0x752e4c "/report"；日志格式 0x753b3a "open %s:%d"
> 
> **来源**：`ev-000023`

### 8. UDP 洪水攻击

`T1498.001` · 置信度 **高** · 静态

udpFlood 解析目标 host:port，创建 UDP 连接后按任务 pps（缺省 10000）循环发送 1024 字节随机负载，直到任务到期。

> **证据**：0x661940 main.udpFlood；0x5413c0 net.ResolveUDPAddr、0x5415c0 net.dialUDP、0x539640 conn.Write；1024 字节缓冲；dispatch 缺省 0x2710=10000
> 
> **来源**：`ev-000022` · `ev-000023`

### 9. TCP 连接洪水

`T1498.001` · 置信度 **高** · 静态

tcpFlood 对目标端口反复建立 TCP 连接（2 秒超时）并写入 512 字节数据后关闭，按任务 pps 控制速率。

> **证据**：0x661d60 main.tcpFlood；0x527680 net.DialTimeout（2s=0x77359400）；写入长度 0x200=512；dispatch 中任务类型 tcp/ssh 分支
> 
> **来源**：`ev-000021` · `ev-000023`

### 10. 伪造源包洪水

`T1498.001` · 置信度 **高** · 静态

rawFlood 创建原始套接字，随机源 IP/端口并构造 IP/TCP 报文（含校验和），按任务类型发送 SYN 或 ACK 标志报文，约每 100ms 一轮。

> **证据**：0x662200 main.rawFlood；0x263e20 main.rawSocket；0x662540 main.randIP；0x2626e0 main.buildPacket（校验和）；0x263ee0 main.sendRaw；dispatch 分支 syn=2、ack=16
> 
> **来源**：`ev-000021` · `ev-000023`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://2[.]26[.]145[.]96[:]8080` | 8080 | c2 | 静态 | ⏳ 未观测 |

### 主机

**计划任务**

- `crontab 条目: @reboot <样本自身可执行路径> >/dev/null 2>&1（写入前用 grep -v 清理同名旧条目）`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxp://2.26.145[.]96:8080 (默认值，可被环境变量 C2_URL 覆盖)` | 是 | 静态 |
| `c2_port` | `8080` | 是 | 静态 |
| `c2_secret` | `0136f40a6c1e38a33b912a3a40ad4ca30c309d5785ea6c71 (X-C2-Secret 默认值，可被环境变量 C2_SECRET 覆盖)` | 是 | 静态 |
| `c2_uri_register` | `/bot/register` | 是 | 静态 |
| `c2_uri_heartbeat` | `/bot/heartbeat` | 是 | 静态 |
| `c2_uri_task` | `/cmd?bot_id=` | 是 | 静态 |
| `c2_uri_ack` | `/cmd/ack` | 是 | 静态 |
| `c2_uri_report` | `/report` | 是 | 静态 |
| `http_header` | `X-C2-Secret` | 是 | 静态 |
| `scan_port` | `2323` | 是 | 静态 |
| `scan_interval_sec` | `20` | 否 | 静态 |
| `heartbeat_interval_sec` | `45` | 否 | 静态 |
| `task_poll_interval_sec` | `3` | 否 | 静态 |
| `register_retry_interval_sec` | `5` | 否 | 静态 |
| `telnet_credential_pairs` | `36` | 否 | 静态 |
| `attack_types` | `syn\|ack\|ssh\|tcp\|udp（缺省 pps: raw=5000, tcp=64, udp=10000）` | 否 | 静态 |
| `encryption_algo` | `无自定义加密；C2 为明文 HTTP，仅带 X-C2-Secret 头` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要把扫描到的 AES/SHA-256/base64/CRC32 常量当作样本自实现的加密外联：这些常量来自 Go 标准库（crypto/tls、crypto/sha256、encoding/base64、hash/crc32），实际 C2 为明文 HTTP，仅使用 X-C2-Secret 静态头。
- 不要将其归为勒索软件或窃密木马：未发现文件加密、浏览器凭据读取或数据打包外传逻辑；内置 Telnet 口令表用于入侵物联网设备，不是窃密模块。
- 不要声称已观测到真实 C2 会话或外联成功：本次动态执行通道未能启动，C2 地址、密钥与协议均为静态恢复，未经真机验证。
- 不要称其为下载器/投放器：未发现 HTTP 下载、写盘落地或启动二级载荷的函数与字符串。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 本次动态执行通道未能成功启动（实例返回 guest_rc=0 但无任何执行结果/事件），dyn_exec、dyn_trace 与跨架构运行均未产出行为、网络或文件事件，因此所有结论均来自静态反汇编、符号表与常量提取，未做真机回代验证。
2. C2 地址 2.26.145[.]96:8080、X-C2-Secret 密钥与协议接口仅从代码与 .rodata 静态恢复，未观测到真实会话，C2 当前是否存活、返回值格式均未知。
3. bot_id 的派生输入（hostname 与网卡信息的拼接顺序）由调用序列推断，未动态抓取实际值。
4. 未取得控制端下发的任务样本，攻击参数（pps/并发/持续时间）仅依据代码中的缺省常量推断。
5. ELF 符号表被剥离，但 Go pclntab 保留函数名；反编译器对 Go 函数边界识别较弱，函数语义通过反汇编调用目标与常量交叉确认。

## 证据索引

<details>
<summary>展开 10 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000016` | decompile.function | main.main @0x663c60：初始化随机种子、调用 botIDInit/persist/register，启动 heartbeat 与 scannerLoop goroutine，进入 pollLoop |
| `ev-000017` | decompile.function | main.persist @0x663b00：os.executable + sh -c 写入 @reboot crontab 条目 |
| `ev-000018` | decompile.function | main.register @0x660960：构造 bot_id/host/arch/version JSON 并 POST /bot/register，5 秒重试 |
| `ev-000019` | decompile.function | main.pollLoop @0x660d20：每 3 秒 GET /cmd?bot_id= 并分发任务 |
| `ev-000020` | decompile.function | main.telnetSpray @0x6631a0：遍历 36 组凭据进行 Telnet 登录尝试并识别 busybox/linux |
| `ev-000021` | decompile.function | main.runTask @0x661100：调用 dispatch 执行任务并向 /cmd/ack 回执 |
| `ev-000022` | decompile.function | main.udpFlood @0x661940：UDP 连接 + 1024 字节负载循环发送 |
| `ev-000023` | evidence.record | 自写脚本解析 Go pclntab 与 .rodata/.data：恢复 main.* 地址、C2 默认值/密钥、接口、持久化命令、36 组 Telnet 凭据、扫描与心跳间隔、任务类型与缺省 pps |
| `ev-000009` | 密码学常量识别 | AES S-box 命中，经确认来自 Go 标准库而非样本自定义加密 |
| `ev-000011` | 密码学常量识别 | SHA-256 轮常量命中，用于 bot_id 派生（crypto/sha256.Sum256） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
