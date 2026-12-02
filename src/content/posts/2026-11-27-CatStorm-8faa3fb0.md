---
title: "恶意样本分析：CatStorm（ELF · elf · 8faa3fb0）"
published: 2026-11-27
draft: false
description: "恶意（置信度中）：CatStorm · botnet/miner · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["CatStorm","botnet","miner","ELF"]
listTitle: "CatStorm · 8faa3fb0"
family: "CatStorm"
behaviors: ["botnet","miner"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **CatStorm**（存疑） · 置信度 **中**
> 
> 别名：catstorm、Go DDoS bot、Mirai-like Go botnet
> 
> 样本是自命名 catstorm/Bot 的 Go 僵尸网络：硬编码 C2 45.198.224[.]75:443、使用自定义公共 DNS 解析、安装 systemd/cron 多重持久化、伪装内核线程，并内置 24 种 L4/L7 洪泛与 XMRig 挖矿调用。动态执行中确认改写 /proc/self/comm 为 [kworker/0:0] 并尝试落地 0755 可执行副本，恶意意图与能力均可复核。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **CatStorm** · 别名 catstorm、Go DDoS bot、Mirai-like Go botnet · _存疑_ |
| 置信度 | **中** |
| 行为类 | botnet · miner |
| 难度 | medium |
| 首次出现 | 2026-11-26 18:16:24 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/8faa3fb07b27c86e5c588d251d392e1f7a7beebee217285bfe0bc7832ad0c72f/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装为内核工作线程</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">安装 systemd 服务</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">写入开机 cron 任务</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">持久化副本落地</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">连接硬编码 C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `8faa3fb07b27c86e5c588d251d392e1f7a7beebee217285bfe0bc7832ad0c72f` |
| MD5 | _未记录_ |
| 大小 | 6,619,351 字节（6.3 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **7** 条静态可得、**3** 条经动态分析取得。

### 1. 伪装为内核工作线程

`T1036.005` · 置信度 **高** · 动态

进程启动后把 /proc/self/comm 改写为 13 字节的 [kworker/0:0]，使 ps/top 中显示为内核工作线程，掩盖真实可执行文件。

> **证据**：0x2f528c process.Hide 引用 0x402475 的 13 字节串；动态记录 write(3,"[kworker/0:0]",13) -> /proc/self/comm
> 
> **来源**：`ev-000014` · `ev-000043` · `ev-000016` · `ev-000037`

### 2. 安装 systemd 服务

`T1543.002` · 置信度 **高** · 静态

写入 /etc/systemd/system/bot-update.service，单元描述伪装成 System Update Service，配置 Restart=always、RestartSec=10，并通过 systemctl enable/start 注册为开机自启。

> **证据**：0x2f6aa8 installSystemd：/etc/systemd/system/bot-update.service、Description=System Update Service、Restart=always、WantedBy=multi-user.target、systemctl
> 
> **来源**：`ev-000011` · `ev-000041` · `ev-000004`

### 3. 写入开机 cron 任务

`T1053.003` · 置信度 **高** · 静态

通过 installCron/installCronDir 生成 @reboot 与每 10 分钟执行的 system-update 任务，写入 /etc/cron.d/system-update 及 /tmp/.cron，再调用 crontab 装载，形成定时复活链。

> **证据**：0x2f66c4 installCron：@reboot root system-update、*/10 * * * *；0x2f68c8 引用 /tmp/.cron
> 
> **来源**：`ev-000011` · `ev-000042` · `ev-000004`

### 4. 持久化副本落地

`T1037` · 置信度 **中** · 动态

非 Android 环境下把自身复制到可写的系统路径并以 0755 权限创建；动态运行中该操作被非 root 权限拒绝（EACCES），但尝试行为已发生。

> **证据**：0x2f6290 pickPersistPath -> 0x2f64a0 copyFile；动态记录 openat(..., O_WRONLY|O_CREAT|O_TRUNC, 0755) = EACCES，随后 exit_group(1)
> 
> **来源**：`ev-000012` · `ev-000043` · `ev-000016` · `ev-000041`

### 5. 连接硬编码 C2

`T1095` · 置信度 **高** · 静态

通过 net.Dial("tcp", "45.198.224[.]75:443") 建立长连接并开启 TCP keepalive，上线时发送以 REGISTER linux mips 开头的注册包，附带内存、磁盘等主机指纹，失败后按 6 秒超时重试。

> **证据**：0x2f8954 main.main：字符串头 0x64b498->45.198.224[.]75、0x64b4a0->443；net.Dial(tcp,...)、SetKeepAlive、SetKeepAlivePeriod、concatstring3(REGISTER linux mips ...)
> 
> **来源**：`ev-000010` · `ev-000042` · `ev-000041`

### 6. 自建 DNS 解析 C2

`T1071.004` · 置信度 **高** · 静态

内置解析器依次向 1.1.1[.]1:53、1.0.0[.]1:53、8.8.8[.]8:53、8.8.4[.]4:53 直接发起解析，绕过宿主 DNS 配置；解析失败循环重试。

> **证据**：0x2f8688 main.resolveDomain：0x401194/0x40119e/0x4011a8/0x4011b2 四个 10 字节的 x.x.x.x:53 常量
> 
> **来源**：`ref:cfbdb6d94c` · `ev-000042`

### 7. 接收指令发动 DDoS

`T1498.001` · 置信度 **高** · 静态

内置 catstorm/Bot/Methods 下 24 个 L4/L7 洪泛实现（udp/tcp/syn/ack/pps/dns/http/discord/minecraft/ssh/fortnite 等），由 C2 指令经 startAttack 按方法名分发并并发执行。

> **证据**：catstorm/Bot/Methods/l4.Synflood、l4.Udpflood、l7.Httpflood 等；main.main 方法名表含 priv-flood/tcp-bypass/udp-bypass/sock-flooder/http-huricane；0x2fbf98 main.startAttack 负责参数解析与派发
> 
> **来源**：`ref:62bfd893a3` · `ev-000041` · `ev-000004`

### 8. 拉起 XMRig 挖矿

`T1496` · 置信度 **中** · 静态

MoneroMiner 以 -o、-u、-k、--donate-level 0、--no-color 参数启动名为 xmrig-mips 的挖矿程序，矿池地址支持 stratum+tcp://，把受控设备变为门罗币矿机。

> **证据**：0x2e5140 Methods.MoneroMiner 引用 -o、-u、-k、stratum+tcp://、--donate-level、0、--no-color、xmrig-mips
> 
> **来源**：`ev-000013` · `ev-000042`

### 9. 自更新替换本体

`T1105` · 置信度 **中** · 静态

C2 下发 UPDATE_OK/UPDATE_FAIL 语义，更新文件落到 /tmp/.upd，用于下载并替换当前样本，维持长期控制。

> **证据**：0x2fb8ec main.main.func1 引用 /tmp/.upd、UPDATE_OK、UPDATE_FAIL；主程序使用 /tmp/.google 作为临时工作路径
> 
> **来源**：`ev-000004` · `ev-000042` · `ev-000041`

### 10. 反调试与反转储

`T1622` · 置信度 **中** · 动态

Protect 启动 3 个守护协程，并调用 prctl(PR_SET_DUMPABLE,0) 与 prctl(PR_SET_PTRACER,0)，关闭 core dump 并阻止调试器附加；守护协程周期性自检以维持驻留。

> **证据**：0x2f7190 process.Protect 创建 3 个闭包；动态记录 prctl(PR_SET_DUMPABLE, SUID_DUMP_DISABLE)=0、prctl(PR_SET_PTRACER,0)=0
> 
> **来源**：`ev-000015` · `ev-000043` · `ev-000016`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `45.198.224[.]75` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `/etc/systemd/system/bot-update.service`
- `/etc/cron.d/system-update`
- `/etc/init.d/system-update`
- `/etc/profile.d/system-update.sh`
- `/etc/rc.local`
- `/usr/lib/systemd/systemd-update`
- `/lib/systemd/systemd-update`
- `/tmp/.upd`
- `/tmp/.cron`
- `/tmp/.google`
- `/data/local/tmp`

**服务**

- `bot-update.service`

**计划任务**

- `@reboot root system-update`
- `*/10 * * * * system-update`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `45.198.224[.]75` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_protocol` | `tcp；上线首包以 REGISTER linux mips 开头，含内存/磁盘指纹，启用 TCP keepalive` | 是 | 静态 |
| `dns_resolvers` | `1.1.1[.]1:53,1.0.0[.]1:53,8.8.8[.]8:53,8.8.4[.]4:53` | 否 | 静态 |
| `persist_units` | `bot-update.service; /etc/cron.d/system-update; /etc/init.d/system-update; /etc/profile.d/system-update.sh; /etc/rc.local` | 否 | 静态 |
| `update_path` | `/tmp/.upd` | 否 | 静态 |
| `miner_binary` | `xmrig-mips` | 否 | 静态 |
| `miner_args` | `-o <pool> -u <wallet> -k --donate-level 0 --no-color（矿池支持 stratum+tcp://）` | 否 | 静态 |
| `attack_methods` | `priv-flood,tcp-bypass,udp-bypass,sock-flooder,http-huricane,udp-pps,minecraft,tcp-stomp,monero 等` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为勒索软件：样本未包含文件加密、扩展名改写或勒索说明，其收益点明确指向 DDoS 与挖矿。
- 不能判定为窃密木马：未见浏览器凭据、钱包文件、键盘记录或数据回传逻辑，注册包仅上报内存/磁盘等主机指纹。
- 不能判定为蠕虫：未发现扫描、口令爆破、漏洞利用或横向传播代码，C2 指令面集中在攻击、挖矿与更新。
- 不能在缺少会话的情况下断言 C2 已上线：分析网络被隔离，只有静态地址与注册串，未取得任何 C2 请求/响应。
- 不能仅凭相邻字符串 full 断言运行模式：该串位于配置区但未被代码引用，含义未知。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态实例以非 root 权限运行，持久化文件写入被 EACCES 拒绝，未能观测 systemd 服务或 cron 任务的真正落地与自启。
2. 动态网络命名空间被隔离，样本未出现 socket/connect/sendto，C2 地址、端口与 REGISTER 协议均为静态恢复，待联网环境复核。
3. 样本内仅有一个 ELF 头（自身），未发现内嵌的 xmrig-mips 矿机；挖矿程序的实际来源（更新通道或外部投放）未观测。
4. 配置区相邻字符串 full 未被任何代码引用，可能是残留或未启用字段，不能据此推断运行模式。
5. Go 闭包与链接器字符串合并导致部分反编译伪代码可读性下降；关键字段均以字符串头、指令立即数与动态记录交叉校验。
6. 未观测到扫描/爆破/漏洞利用行为，无法判断是否存在样本外的初始入侵向量。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:0b39dfcefc` | static.elf | ELF 结构：MIPS32 大端、EXEC、静态链接、无 interp、含 .gopclntab/.go.buildinfo |
| `ev-000004` | static.strings | 字符串抽取：15087 条 ASCII，命中 REGISTER linux mips、xmrig-mips、UPDATE_OK、系统更新路径等 |
| `ev-000005` | static.crypto | 识别 AES S-box/逆 S-box、SHA-256 常量与 base64 字母表，属 Go 标准库密码学实现 |
| `ev-000010` | decompile | main.main 反编译：Hide/Protect/Persist -> RunSpeedtest -> resolveDomain -> net.Dial(tcp, host:443) -> 注册 -> 重试 |
| `ev-000011` | decompile | process.Persist 反编译：isAndroid 分支、pickPersistPath、异步 persistLoop |
| `ev-000012` | decompile | process.pickPersistPath 反编译：遍历候选路径并调用 copyFile |
| `ev-000013` | decompile | Methods.MoneroMiner 反编译：构造 -o/-u/-k/--donate-level/--no-color 参数并调用 xmrig-mips |
| `ev-000014` | decompile | process.Hide 反编译：改写进程名，引用 13 字节串 [kworker/0:0] |
| `ev-000015` | decompile | process.Protect 反编译：创建 3 个守护闭包并注册信号处理 |
| `ev-000016` | dynamic.trace | 隔离实例动态执行：1976 条 syscall，含 /proc/self/comm 写入与 0755 创建尝试，无网络调用 |
| `ref:62bfd893a3` | disasm | main.startAttack 反汇编：洪泛参数解析、并发 worker 与方法派发 |
| `ref:cfbdb6d94c` | disasm | main.resolveDomain 反汇编：四个公共 DNS 解析器常量 |
| `ev-000041` | script | Go 构建信息与 pclntab 解析：模块 catstorm/Bot、GOARCH=mips、6148 函数与关键函数地址 |
| `ev-000042` | script | .data 字符串头解码：C2 45.198.224[.]75、端口 443、REGISTER 前缀、DNS 解析器、方法名与持久化路径 |
| `ev-000043` | script | 动态 syscall 过滤：进程名伪装、0755 创建 EACCES、prctl 反调试、无网络调用、exit_group(1) |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
