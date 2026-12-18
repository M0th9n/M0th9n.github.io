---
title: "恶意样本分析：Go DDoS Bot （bot.go） · （ELF · elf · ffcb35e0）"
listTitle: "botnet · ffcb35e0"
published: 2026-12-17
draft: false
description: "恶意（置信度中）：Go DDoS Bot (bot.go) · botnet · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["botnet", "ELF"]
behaviors: ["botnet"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Go DDoS Bot (bot.go)**（存疑） · 置信度 **中**
> 
> 别名：Linux DDoS bot、Go botnet client
> 
> 分析窗口内真实运行观察到后台守护化、单实例锁文件与机器人标识文件创建、定时任务持久化命令执行以及对固定 C2 的多次连接尝试；静态解包确认其为 Go 编写的 Linux DDoS 客户端，包含 register/poll/submit 任务循环与 UDP/TCP/HTTP/DNS 洪泛函数，具备明确的恶意控制与攻击能力。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Go DDoS Bot (bot.go)** · 别名 Linux DDoS bot、Go botnet client · _存疑_ |
| 置信度 | **中** |
| 行为类 | botnet |
| 难度 | medium |
| 首次出现 | 2026-12-17 03:17:57 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">自解压UPX壳</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">创建单实例锁文件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">生成并缓存机器人ID</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">守护化并重新执行</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">写入定时任务持久化</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9` |
| MD5 | _未记录_ |
| 大小 | 2,204,172 字节（2.1 MB） |
| 类型 | ELF · `elf` |
| TLSH | `T1F3A533CA0E33DF026AD179B477AC8A585AD9FC050EB1C647BCFAB115C7792EA4930C91` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **2** 条静态可得、**6** 条经动态分析取得。

### 1. 自解压UPX壳

`T1027.002` · 置信度 **高** · 静态

以 UPX 3.96 加壳的 ELF64 程序在运行时内存中自解压，释放 Go 1.22.5 编译的 Linux/x86-64 主程序（构建源 /opt/bot/bot.go）。

> **证据**：文件尾 0x219923 含 '$Info: This file is packed with the UPX executable packer ... UPX 3.96'，0x21a1dc/0x21a1e8 含 UPX! 包头；静态解包得到 5,210,264 字节 Go 程序，sha256=19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff。
> 
> **来源**：`ref:3f5135c26c` · `ref:f1a3f0cdec` · `ref:bef293411c` · `ref:796eaa2fb9`

### 2. 创建单实例锁文件

`T1564.001` · 置信度 **高** · 动态

启动后创建并探测 /tmp/.botprobe，随后删除；创建 /tmp/.botlock 作为单实例文件锁，并向 /tmp/.botpid 写入当前进程号，防止重复运行。

> **证据**：动态观测到 /tmp/.botprobe 创建后 unlink、/tmp/.botlock 以 O_RDWR|O_CREAT 打开、/tmp/.botpid 写入 '349'；运行结束后 /tmp/.botlock 与 /tmp/.botpid 留存。
> 
> **来源**：`ev-000006` · `ref:77a03b8c67` · `ref:5126ab2f53`

### 3. 生成并缓存机器人ID

`T1074.001` · 置信度 **高** · 动态

首次运行时生成 16 字节机器人标识并保存到 /tmp/.botid，后续注册与轮询阶段从该文件读取标识作为节点身份。

> **证据**：第一次运行创建 /tmp/.botid(16B)；跟踪日志显示后续以 O_RDONLY 打开 /tmp/.botid；解包符号含 main.getBotID。
> 
> **来源**：`ev-000006` · `ref:5126ab2f53` · `ref:796eaa2fb9`

### 4. 守护化并重新执行

`T1564` · 置信度 **高** · 动态

调用 setsid 脱离终端，随后以当前可执行文件路径重新 execve 自身，父进程退出后由守护进程继续常驻并维持 C2 通信循环。

> **证据**：系统调用跟踪记录 setsid=349 与 execve('/tmp/<run>/prog')；事后进程快照显示 pid 349 常驻，文件描述符包含 eventpoll 与 pipe。
> 
> **来源**：`ev-000006` · `ref:77a03b8c67` · `ref:5126ab2f53`

### 5. 写入定时任务持久化

`T1053.003` · 置信度 **高** · 动态

通过 /bin/sh -c 调用 grep 和 echo，尝试向 /etc/crontabs/root 与 /var/spool/cron/crontabs/root 追加每分钟执行和 @reboot 执行自身的两条 cron 记录；分析窗口内因目录不存在或权限不足写入失败。

> **证据**：跟踪日志出现 4 次 /bin/sh -c 命令，包含 '* * * * * <self> >/dev/null 2>&1' 与 '@reboot <self> >/dev/null 2>&1'；openat('/etc/crontabs/root')=ENOENT、openat('/var/spool/cron/crontabs/root')=EACCES。
> 
> **来源**：`ref:77a03b8c67` · `ref:5126ab2f53`

### 6. 排查旧实例与父进程

`T1622` · 置信度 **中** · 动态

枚举进程并读取 /proc/<pid>/exe 以查找旧实例；跟踪日志显示读取 /proc/341/exe 得到 /usr/bin/strace，说明其在跟踪器环境下感知到父进程为外部跟踪工具，但未因此中止主体行为。

> **证据**：跟踪日志记录 readlinkat(AT_FDCWD, '/proc/341/exe', '/usr/bin/strace', 128)=15；解包符号含 main.killOldInstances 与 main.acquireLock。
> 
> **来源**：`ref:77a03b8c67` · `ref:5126ab2f53` · `ref:796eaa2fb9`

### 7. 连接C2轮询任务

`T1071.001` · 置信度 **高** · 动态

使用 Go net/http 访问 hxxps://196[.]251[.]102[.]78:443/api 的注册、轮询与结果提交接口（main.register/poll/submit）；分析窗口内因网络隔离仅观测到对 196[.]251[.]102[.]78:443 的多次 connect 尝试，未建立会话。

> **证据**：解包文件 0x2d79c3 含字符串 'hxxps://196.251.102[.]78:443/api'；动态跟踪出现 socket(AF_INET, SOCK_STREAM) 与 connect(..., 196.251.102[.]78:443)；符号含 main.register、main.poll、main.submit。
> 
> **来源**：`ref:3b1c8fc7aa` · `ref:5126ab2f53` · `ref:77a03b8c67`

### 8. 执行DDoS洪泛攻击

`T1498.001` · 置信度 **高** · 静态

从 C2 下发任务中解析 main.Task 并分发到 main.udpFlood、main.tcpFlood、main.httpFlood、main.dnsFlood，对目标主机实施 UDP/TCP/HTTP/DNS 流量洪泛攻击。

> **证据**：解包后 Go 符号表保留 main.launchAttack、main.udpFlood、main.tcpFlood、main.httpFlood、main.dnsFlood 与 type:.eq.main.Task；分析窗口内未取得 C2 任务，故未实际触发。
> 
> **来源**：`ref:796eaa2fb9` · `ref:3b1c8fc7aa`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://196[.]251[.]102[.]78:443/api` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `/tmp/.botlock`（高置信）

**落地路径**

- `/tmp/.botid`（高置信）
- `/tmp/.botlock`（高置信）
- `/tmp/.botpid`（高置信）
- `/tmp/.botprobe`（高置信）
- `/etc/crontabs/root`（高置信）
- `/var/spool/cron/crontabs/root`（高置信）

**计划任务**

- `cron: * * * * * <self> >/dev/null 2>&1`（高置信）
- `cron: @reboot <self> >/dev/null 2>&1`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `196[.]251[.]102[.]78` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_uri` | `hxxps://196[.]251[.]102[.]78:443/api` | 是 | 静态 |
| `protocol` | `HTTPS (Go net/http)` | 是 | 静态 |
| `state_dir` | `/tmp` | 是 | 动态 |
| `bot_id_file` | `/tmp/.botid` | 是 | 动态 |
| `lock_file` | `/tmp/.botlock` | 是 | 动态 |
| `pid_file` | `/tmp/.botpid` | 是 | 动态 |
| `persistence` | `cron @reboot + every minute entry targeting current executable` | 是 | 动态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://196[.]251[.]102[.]78:443/api`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `/tmp/.botid`、`/tmp/.botlock`、`/tmp/.botpid` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 计划任务 `cron: * * * * * <self> >/dev/null 2>&1`、`cron: @reboot <self> >/dev/null 2>&1`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `/tmp/.botlock` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称样本已成功连接 C2 或收到攻击任务：分析窗口内网络隔离，仅观测到对 196[.]251[.]102[.]78:443 的 connect 尝试，无成功请求/响应或任务下发。
- 不得声称定时任务已成功写入系统：/etc/crontabs/root 不存在且 /var/spool/cron/crontabs/root 权限不足，相关 openat 均失败，仅能确认持久化命令被执行。
- 不得声称样本具备勒索、窃密或挖矿功能：解包代码与字符串未见相关能力，主要业务为 C2 任务轮询与 UDP/TCP/HTTP/DNS 洪泛。
- 不得声称样本存在高级反调试或反虚拟机门禁：仅见读取 /proc/<pid>/exe 发现父进程为 strace，未见 ptrace、TracerPid 或虚拟化特征检测导致的自退。
- 不得把 C2 条目标为动态已验证：只有连接尝试，无任何成功会话，C2 配置按静态发现记录并等待动态复核。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 是（stage2 `19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff`） |

**局限与待验证**

1. 隔离环境使用无网网络命名空间，C2 会话未建立，无法观测 register/poll/submit 的完整请求/响应与任务格式；C2 项按静态配置记录并标记 pending_dynamic_verify。
2. 容器内 /etc/crontabs 目录不存在、/var/spool/cron/crontabs/root 权限不足，cron 写入均失败，持久化仅能确认命令执行意图。
3. 跟踪日志显示程序读取 /proc/341/exe 返回 /usr/bin/strace，提示其在跟踪器下检查父进程；该行为也可能属于 killOldInstances 的进程枚举逻辑，且未见因此中止主体行为。
4. UPX 解包时报告 bad b_info at 0x21a134 并执行恢复，解包文件大小与解包器预期相差 1226 字节；Go 构建信息与 main 符号完整，不影响主要结论。
5. 动态运行受 15 秒超时限制且未从 C2 取得任务，udpFlood/tcpFlood/httpFlood/dnsFlood 仅由静态符号与代码结构确认，未实际触发。
6. 未获得厂商引擎或公开报告中的家族命名，family 仅为基于代码特征与源路径的候选命名。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:773ccb2fd7` | ELF 结构解析 | 解析 ELF64 x86-64 静态可执行文件，入口点 RVA 0x2196B8，无节表，仅两个 PT_LOAD 段 |
| `ref:3f5135c26c` | scan.entropy | 整体熵 7.888，提示加壳或加密 |
| `ref:f1a3f0cdec` | script | 解析 UPX 包尾：检测到 UPX 3.96 提示串、UPX! 包头与 /proc/self/exe 引用 |
| `ref:bef293411c` | script | UPX 静态解包生成 unpacked.elf，sha256=19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff |
| `ref:796eaa2fb9` | script | 从解包文件提取 Go 构建信息(go1.22.5, /opt/bot/bot.go)、main.* 函数名与动态 post_collect.json |
| `ref:3b1c8fc7aa` | script | 提取 C2 URL hxxps://196[.]251[.]102[.]78:443/api、IPv4 与构建信息，并解析动态 trace 摘要 |
| `ev-000006` | dyn.exec | 加固隔离环境真实运行 exit=0，创建 /tmp/.botid、/tmp/.botlock、/tmp/.botpid 并留下后台守护进程 |
| `ref:77a03b8c67` | dyn.trace | 系统调用跟踪记录 1630+ 事件，含 setsid、重执行、cron 写入尝试与多次 C2 connect |
| `ref:5126ab2f53` | script | 解析完整跟踪日志：cron 写入失败原因、/proc/341/exe->strace、/tmp/.botid 读取与 196[.]251[.]102[.]78:443 connect 事件 |
| `ref:8c3669c5da` | disasm.function | 入口附近反汇编，原始打包体入口指向加壳存根区域 |
| `dynamic_plan:ffcb35e0` | PE 结构解析 | 纯字节预检类型 elf，建议档位 wsl_hardened，反调试分级 none |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
