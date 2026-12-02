---
title: "恶意样本分析：Mirai — SwaG variant（ELF · elf · 76de7419）"
published: 2026-11-27
draft: false
description: "恶意（置信度中）：Mirai (SwaG variant) · botnet/downloader/backdoor · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Mirai","botnet","downloader","backdoor","ELF"]
family: "Mirai"
behaviors: ["botnet","downloader","backdoor"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Mirai (SwaG variant)**（存疑） · 置信度 **中**
> 
> 别名：Mirai、SwaG
> 
> 该样本是 32 位 ARM 静态链接 ELF，运行后立即循环外连固定 IP 的 9050/TCP，并读取/枚举 /proc 下各进程名、尝试写入 /etc/init.d 与 /etc/rc.local、把自身进程名伪装为内核工作线程；静态字符串同时包含 Telnet 弱口令表、多个 IoT 漏洞利用路径、自复制下载脚本以及十余种 DDoS 指令。静态能力面与动态可观测行为一致，判定为恶意 IoT 僵尸网络程序，置信度高。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Mirai (SwaG variant)** · 别名 Mirai、SwaG · _存疑_ |
| 置信度 | **中** |
| 行为类 | botnet · downloader · backdoor |
| 难度 | hard |
| 首次出现 | 2026-11-27 12:46:03 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/76de7419d9fac818374757a04a882adf73954f0b7cd963e4c2f3ea12120404e8/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">循环外连C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">尝试写入开机自启</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037.004</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪装内核工作线程</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">枚举进程查杀竞品</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Telnet弱口令爆破</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1110.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `76de7419d9fac818374757a04a882adf73954f0b7cd963e4c2f3ea12120404e8` |
| MD5 | _未记录_ |
| 大小 | 919,492 字节（897.9 KB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **6** 条静态可得、**4** 条经动态分析取得。

### 1. 循环外连C2

`T1095` · 置信度 **高** · 动态

程序启动后创建 TCP 套接字并连接 77[.]239[.]124[.]181:9050，连接失败后间隔约 4 秒反复重试；在隔离网络中全部返回 ENETUNREACH，未建立会话。

> **证据**：strace: connect(3,{sin_port=htons(9050),sin_addr=77.239.124[.]181})=-1 ENETUNREACH，随后 clock_nanosleep 4s 并重复；字符串 0xa11b4 为 C2 IP
> 
> **来源**：`ev-000007` · `ev-000009`

### 2. 尝试写入开机自启

`T1037.004` · 置信度 **高** · 动态

启动阶段检查并尝试写入 /etc/init.d/xs.main 与 /etc/rc.local，以建立开机自启动；本次以非 root 运行，相关访问被 EACCES/ENOENT 拒绝。

> **证据**：strace: access("/etc/init.d",W_OK)=-EACCES、access("/etc/rc.local",W_OK)=-ENOENT；字符串 0x9ffa4 /etc/init.d、0x9ffb0 /etc/init.d/xs.main、0x9ffd8 /etc/rc.local
> 
> **来源**：`ev-000009` · `ev-000003`

### 3. 伪装内核工作线程

`T1036.005` · 置信度 **高** · 动态

把自身进程名设置为 [kworker/0:%d] 形式，伪装成 Linux 内核工作线程以降低被人工发现的概率。

> **证据**：strace 读取 /proc/97/comm 与 /proc/182/comm 均返回 "[kworker/0:7]"、"[kworker/0:5]"；字符串 0x9fff0 "[kworker/0:%d]"
> 
> **来源**：`ev-000009` · `ev-000003`

### 4. 枚举进程查杀竞品

`T1057` · 置信度 **高** · 动态

遍历 /proc/<pid>/comm，匹配已知僵尸网络/看门狗进程名并尝试终止，以独占受感染设备并清除竞争恶意软件。

> **证据**：strace 连续 openat /proc/<pid>/comm 并读取进程名（init、sh、sleep、SessionLeader、Relay、detonate 等）；字符串 0x9ff80 /proc/%s/comm、0x9ff94 /proc/%d/exe
> 
> **来源**：`ev-000009` · `ev-000003`

### 5. Telnet弱口令爆破

`T1110.001` · 置信度 **高** · 静态

内置约 40 组常见 IoT/路由器 Telnet 口令（xc3511、Zte521、hi3518、7ujMko0admin、vizxv、klv123 等）及 Login/Password 提示，向 23/TCP 目标尝试登录，成功后植入自身。

> **证据**：rodata 0xa240c-0xa25b0 口令表，0xa257c "Login:"、0xa25a4 "Password:"；0xa25bc 下载 telnet.sh 的 wget/curl 命令
> 
> **来源**：`ev-000003`

### 6. 多漏洞自动传播

`T1190` · 置信度 **高** · 静态

内置 Realtek、Hikvision、GoAhead、Netgear、D-Link、Zyxel、GPON、Shellshock、UPnP 等设备的 HTTP 漏洞路径与命令注入载荷，利用后从 79[.]132[.]141[.]139:9052 下载对应架构载荷执行。

> **证据**：rodata 0xa2a04 netgear setup.cgi 注入、0xa2aac/0xa2c0c luci/cgi-bin 注入、0xa2d24 /shell 注入、0xa2978 hedwig.cgi、0xa206b Shellshock、0xa21c8 realtek；载荷 URL 含 79.132.141[.]139:9052
> 
> **来源**：`ev-000003`

### 7. 自复制下发匹配架构

`T1105` · 置信度 **高** · 静态

响应 !selfrep 指令时，按目标架构从服务器下载 swag.armv7l / swag.mips / swag.mipsel，chmod 777 后执行，实现跨设备自我复制。

> **证据**：rodata 0xa17f0-0xa1940 !selfrep 各传播向量；0xa2340 下载 swag.armv7l/swag.mipsel/swag.mips 并 chmod 777；0xa1dcc realtek 专用下载命令
> 
> **来源**：`ev-000003`

### 8. 开放远程Shell

`T1059.004` · 置信度 **高** · 静态

支持 !openshell 与 !shellcmd 指令，调用 /bin/sh、/bin/bash 或 /bin/busybox 执行下发的命令并把 "%s 2>&1" 输出回传，形成远程控制后门。

> **证据**：rodata 0xa1954 "!openshell"、0xa1960 "!shellcmd "、0xa196c "%s 2>&1"，以及 /bin/bash、/bin/sh、/bin/busybox 字符串
> 
> **来源**：`ev-000003`

### 9. 发起多向量DDoS

`T1498` · 置信度 **高** · 静态

内置 udpplain、udp-raw、tcp-raw、http、https-flood、discord、flood、synack、xmas、sslflood、h2flood 等攻击方法及 psize/srcport/gport/usleep 等参数，受控后可对目标发起流量型与应用层 DDoS。

> **证据**：rodata 0xa1a28-0xa1aa4 攻击方法名，0xa1988-0xa1a20 psize/srcport/httpmode/gport/gre_proto/usleep/conns 等参数键
> 
> **来源**：`ev-000003`

### 10. 内置Discord接口

`T1102` · 置信度 **低** · 静态

内置 Discord API v9 的 gateway、users/@me、channels、guilds、webhooks、oauth2/applications 等端点与 Bot 认证头，可能作为备用控制/上报通道；本次未观测到实际请求。

> **证据**：rodata 0xa0314 /api/v9/gateway、0xa035c /api/v9/webhooks、0xa0085 "Authorization: Bot %08x.%s"；动态窗口内无 DNS/HTTP 请求
> 
> **来源**：`ev-000003` · `ev-000009`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `77[.]239[.]124[.]181` | 9050 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxp://79[.]132[.]141[.]139:9052/swag[.]mips` | 9052 | download | 静态 | ⏳ 未观测 |
| http | `hxxp://77[.]239[.]124[.]181:9052/swag[.]mips` | 9052 | download | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `/etc/init.d/xs.main`
- `/etc/rc.local`
- `/dev/watchdog`
- `/dev/misc/watchdog`
- `/dev/watchdog0`
- `/dev/watchdog1`
- `/usr/bin/watchdogd`
- `/usr/sbin/watchdog`
- `/bin/sw_watchdog`
- `/tmp`
- `/var`
- `/dev/shm`
- `/proc/self/comm`
- `/proc/%s/comm`
- `/proc/net/route`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `77[.]239[.]124[.]181` | 是 | 静态 |
| `c2_port` | `9050` | 是 | 静态 |
| `payload_hosts` | `79[.]132[.]141[.]139:9052, 77[.]239[.]124[.]181:9052` | 否 | 静态 |
| `persist_paths` | `/etc/init.d/xs.main; /etc/rc.local` | 否 | 静态 |
| `masquerade_name` | `[kworker/0:%d]` | 否 | 静态 |
| `selfrep_payloads` | `swag.mips, swag.mipsel, swag.armv7l, swag-h2, swag-tls` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要判定为勒索软件或窃密木马：未发现文件加密、浏览器凭据/钱包/键盘记录等证据，主要能力是传播、远控与 DDoS。
- 不要声称已成功写入 /etc/init.d 或 /etc/rc.local：本次运行以非 root 执行，写入检查返回 EACCES/ENOENT，只证明存在持久化尝试。
- 不要声称已获得 C2 会话或已接收指令：所有 connect 均为 ENETUNREACH，未出现请求/响应。
- 不要把 79[.]132[.]141[.]139:9052 说成动态确认的下载服务器：该地址仅来自静态漏洞利用字符串，动态环境无网络无法验证。
- 不要断言 Discord 接口就是主 C2：仅见端点与认证头字符串，未观测到实际流量。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态运行在隔离网络中进行，connect 全部返回 ENETUNREACH，未建立 C2 会话，因此 C2 指令协议、任务下发与配置解密结果未能动态确认。
2. 进程以非 root 账号运行，/etc/init.d 与 /etc/rc.local 写入被拒绝，持久化仅能证明尝试而非成功落地。
3. 未捕获到 swag.* 自复制/stage2 载荷，无法分析后续组件。
4. 家族定名依赖内部 swag 载荷前缀与 Mirai 风格命令集，缺少厂商签名/多引擎命名交叉验证，命名存在不确定性。
5. 样本已 strip 且 ARM/Thumb 指令混合，函数级符号缺失，部分逻辑通过字符串与动态系统调用推断。
6. Discord API 相关代码的实际用途（备用 C2、上报或凭据滥用）未在动态窗口中出现，无法确认。

## 证据索引

<details>
<summary>展开 4 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000003` | 字符串提取 | ASCII/UTF16 字符串抽取，共 4378 条 ASCII；用于定位 Telnet 口令表、漏洞路径、!selfrep/!openshell 指令、DDoS 方法名与 swag 载荷名 |
| `ev-000007` | dyn.exec | 加固 WSL 内 qemu-user 实际运行 ARM ELF；trace 尾部显示连接 77.239.124[.]181:9050 返回 ENETUNREACH，并 4 秒后重试 |
| `ev-000009` | dyn.trace.strace | 完整 strace（544 次调用）：/etc/init.d 与 /etc/rc.local 写入尝试、/proc/<pid>/comm 枚举、[kworker/0:N] 进程名、连续 connect 9050 |
| `ev-000049` | decompile.ghidra | Ghidra 函数级反编译能力验证；样本主体为 strip 的 ARM/Thumb 混合代码，用于辅助确认控制流 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
