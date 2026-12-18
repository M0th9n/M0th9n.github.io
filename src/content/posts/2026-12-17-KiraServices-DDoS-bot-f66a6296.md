---
title: "恶意样本分析：KiraServices DDoS bot（ELF · elf · f66a6296）"
listTitle: "KiraServices DDoS bot · f66a6296"
published: 2026-12-17
draft: false
description: "恶意（置信度中）：KiraServices DDoS bot · botnet/implant · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["KiraServices DDoS bot", "botnet", "implant", "ELF"]
family: "KiraServices DDoS bot"
behaviors: ["botnet", "implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **KiraServices DDoS bot**（存疑） · 置信度 **中**
> 
> 别名：KiraServices、kiraservices[.]shop bot、Linux DDoS bot
> 
> 样本为 32 位静态链接 stripped ELF，运行后通过 setpgid/fork/setsid 脱离终端并关闭标准文件描述符，使用 prctl 将进程名伪装为 uhttpd/ksoftirqd 等系统服务名并尝试改写 /proc/<pid>/cmdline；内含多目录自拷贝及 systemd、/etc/init.d、/etc/rc.local、crontab 持久化代码，使用 XOR-0x3a 编码的 kiraservices[.]shop 作为 C2 域名并通过 8.8.8[.]8:53 自定义 DNS 解析节点，随后以 ChaCha20（静态密钥 00..1f）加密协议连接 TCP 6621 端口；命令分发器注册 27 个处理函数，包含 UDP/TCP 洪泛等 DDoS 载荷。动态窗口内观测到守护化、进程名伪装、持久化路径探测、反调试探测以及向 8.8.8[.]8:53 的 DNS 尝试；因隔离环境无网且无特权，未建立 C2 会话、未落地持久化文件、未发起实际攻击。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **KiraServices DDoS bot** · 别名 KiraServices、kiraservices[.]shop bot、Linux DDoS bot · _存疑_ |
| 置信度 | **中** |
| 行为类 | botnet · implant |
| 难度 | medium |
| 首次出现 | 2026-12-15 12:43:08 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f66a62965163c944159a5f88b98362c6354ba646330a61ba937e59b5776ffc1c/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">双重脱离并后台运行</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">伪装进程名并改写命令行</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">多路径自拷贝与持久化</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">探测可写目录</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">检测调试器环境</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f66a62965163c944159a5f88b98362c6354ba646330a61ba937e59b5776ffc1c` |
| MD5 | _未记录_ |
| 大小 | 91,860 字节（89.7 KB） |
| 类型 | ELF · `elf` |
| TLSH | `T1DA935BC1E253E8F5ED1705751137E33B4B37F539102DDA97DBA8AA32BCA2600D5262AC` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **7** 条静态可得、**3** 条经动态分析取得。

### 1. 双重脱离并后台运行

`T1564` · 置信度 **高** · 动态

启动后调用 setpgid(0,0)、fork 与 setsid，父进程立即返回退出，子进程关闭 0/1/2 号文件描述符后在后台继续运行，并以本地 127.0.0[.]1:39123 绑定作为单实例锁。

> **证据**：0x8050e30 main 调用 0x80541f1(setpgid)、0x8053ee9(syscall 2 fork) 与 0x8054223(syscall 0x42 setsid)；0x80509a0 绑定 127.0.0[.]1:39123；动态跟踪观测到 setpgid(0,0)、fork 返回 243、close(0/1/2) 与 bind(127.0.0[.]1:39123)=0。
> 
> **来源**：`ev-000006` · `ev-000007` · `ev-000008` · `ev-000009`

### 2. 伪装进程名并改写命令行

`T1036.005` · 置信度 **高** · 动态

使用 prctl(PR_SET_NAME) 将进程名改为 nginx/apache/lighttpd/sshd/telnetd/uhttpd/dropbear/systemd/kworker 等诱饵名，并尝试以 O_WRONLY 打开 /proc/<pid>/cmdline 写入随机 10 字符串以隐藏真实命令行；动态窗口内观测到进程名被设置为 uhttpd、ksoftirqd，open("/proc/243/cmdline", O_WRONLY) 返回 EACCES，写入返回 EBADF。

> **证据**：0x8053780 调用 prctl(PR_SET_NAME, decoy) 并向 /proc/%d/cmdline 写诱饵名；0x8050760 向 /proc/%d/cmdline 写随机名；动态跟踪观测到 prctl(PR_SET_NAME, "uhttpd"/"ksoftirqd")、open("/proc/243/cmdline", O_WRONLY)=-1 EACCES、write(-1, "nwlrbbmqbh", 10)=-1 EBADF。
> 
> **来源**：`ev-000013` · `ev-000022` · `ev-000023` · `ev-000024`

### 3. 多路径自拷贝与持久化

`T1543.002` · 置信度 **高** · 静态

读取 /proc/self/exe，在 /usr/local/bin、/usr/local/lib、/opt、/var/lib、/usr/bin、/usr/sbin、/usr/lib、/tmp、/var/tmp、/dev/shm 等目录生成随机 10 字符文件名并自拷贝；落地后还会写入随机名 systemd unit 并 systemctl enable，写入 /etc/init.d 脚本并修改 /etc/rc.local。

> **证据**：0x8051f60（FUN_08051f60）读取 /proc/self/exe 并遍历目录自拷贝，构造 /etc/systemd/system/%s.service、systemctl enable %s.service、/etc/init.d/%s 与 /etc/rc.local 写入内容。
> 
> **来源**：`ev-000014`

### 4. 探测可写目录

`T1083` · 置信度 **高** · 动态

动态窗口内依次对 /usr/local/bin、/usr/local/lib、/opt、/var/lib、/usr/bin、/usr/sbin、/lib、/usr/lib、/tmp、/var/tmp、/dev/shm 执行 access/statfs 探测；系统目录返回 EACCES，仅 /tmp、/var/tmp、/dev/shm 允许写入，但本次未创建持久化文件（fs_changes=0）。

> **证据**：动态跟踪观测到 access("/usr/local/bin", F_OK)=0、access("/usr/local/bin", W_OK)=-1 EACCES，并对后续目录逐一探测；动态运行事后快照 fs_changes=0。
> 
> **来源**：`ev-000027` · `ev-000006`

### 5. 检测调试器环境

`T1622` · 置信度 **高** · 静态

读取 /proc/self/status 查找 TracerPid，调用 ptrace(PTRACE_TRACEME)，并检查 LD_PRELOAD、LD_AUDIT、STRACE 环境变量，命中则退出；静态比较逻辑含 11 字节（含结尾 NUL）导致 TracerPid 行匹配失效，追迹运行中 TracerPid=239、ptrace 返回 EPERM 后仍继续主循环。

> **证据**：0x8053620（FUN_08053620）打开 /proc/self/status，按 11 字节比较 "TracerPid:"，调用 ptrace(PTRACE_TRACEME) 并 getenv("LD_PRELOAD")/"LD_AUDIT"/"STRACE"；动态跟踪观测到读取 TracerPid: 239 与 ptrace=-1 EPERM。
> 
> **来源**：`ev-000011`

### 6. XOR解码内置字符串表

`T1027` · 置信度 **高** · 静态

初始化 20 项字符串表，将 0x3a 逐字节 XOR 编码的字符串按需解码：索引 0 为 kiraservices[.]shop（C2 域名），索引 1 为 about to cum inside a femboy btw（输出横幅），索引 3 为 TSource Engine Query（攻击载荷），另有 /proc/、/exe、/fd 路径片段。

> **证据**：0x80539c0 复制 0x805cb64 等表项到 0x8061800 表；0x8053920 用 0x805f260 表项表逐字节 XOR 解码；0x805cb64 字节 51 53 48 5b... XOR 0x3a 得 kiraservices[.]shop；0x8050a32、0x8050f7d、0x804f17b 分别按索引 0/1/3 使用。
> 
> **来源**：`ev-000064` · `ev-000068` · `ev-000069`

### 7. DNS解析C2节点域名

`T1071.004` · 置信度 **高** · 静态

构造自定义 DNS A 查询发往 8.8.8[.]8:53 解析 kiraservices[.]shop，最多重试 5 次；解析结果会过滤 127/10/192.168/172.16-31/100.64-127/169.254/198.18-19 等私有与保留地址，随机选取公网 IP 并设置端口 6621，以非阻塞 TCP socket 发起连接。

> **证据**：0x8053160（FUN_08053160）构造域名 A 查询发往 sockaddr 8.8.8[.]8:53 并解析应答；0x8050a20（FUN_08050a20）以索引 0 取 kiraservices[.]shop，过滤保留地址后写 _DAT_080617a6=0xdd19（网络序端口 6621）；动态跟踪观测到重复 connect(2, 8.8.8[.]8:53)=-1 ENETUNREACH。
> 
> **来源**：`ev-000066` · `ev-000063` · `ev-000067` · `ev-000069`

### 8. ChaCha20解密C2指令

`T1573` · 置信度 **高** · 静态

建立连接后等待 4 字节握手值，以常量 expand 32-byte k 初始化 ChaCha20，使用内置静态 32 字节密钥（00..1f）和由握手值重复填充的 12 字节 nonce，读取 2 字节长度后对负载执行 20 轮 ChaCha20 解密，再交给命令解析器。

> **证据**：0x804fb10 写入 0x61707865/0x3320646e/0x79622d32/0x6b206574（expand 32-byte k），密钥指针 0x805c660 内容为 00 01 ... 1f；0x804fd10 执行 20 轮 ChaCha20 异或解密；主循环 0x8051a12 初始化状态、0x8051a9a 调用解密。
> 
> **来源**：`ev-000062` · `ev-000061` · `ev-000007`

### 9. 解析并分发攻击指令

`T1498.001` · 置信度 **高** · 静态

将解密后的指令解析为 4 字节大端目标 IP、标志字节、目标条目数以及每项 5 字节的 4 字节 IP+1 字节端口/标志，并调用 0x80481f0 按操作码在 27 项处理函数表中分发；表项覆盖 opcode 0x00..0x1a，包含 UDP/TCP 洪泛等攻击处理器。

> **证据**：0x80482b0（FUN_080482b0）解析目标 IP、标志、条目数与每项 5 字节目标；0x8048630（FUN_08048630）向 0x805f540 表注册 27 个处理器（opcode 0x00..0x1a），其中 0x13=FUN_080494e0、0x1a=FUN_0804bc50。
> 
> **来源**：`ev-000017` · `ev-000019`

### 10. 内置UDP与TCP洪泛载荷

`T1498.001` · 置信度 **高** · 静态

攻击处理器内置多种洪泛载荷：UDP 处理器向目标 IP:端口循环发送空包、ASCII 填充、TSource Engine Query 与 Actor 标语字符串；TCP 处理器构造包含 "GET /?v=9&encoding=json HTTP/1.1 Host: gateway.discord.gg" 的 WebSocket/HTTP 报文并循环发送。

> **证据**：0x804bc50（FUN_0804bc50）创建 AF_INET/SOCK_DGRAM 套接字并循环发送四类载荷（含 0x805be24 Actor 字符串）；0x80494e0（FUN_080494e0）分配缓冲并填入 Discord 网关 GET 报文后循环发送；0x804f0e0 使用索引 3 的 TSource Engine Query。
> 
> **来源**：`ev-000016` · `ev-000018` · `ev-000069`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `kiraservices[.]shop` | 6621 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `/etc/systemd/system/<random>.service`（高置信）
- `/etc/init.d/<random>`（高置信）
- `/etc/rc.local`（高置信）
- `/usr/local/bin/<random>`（高置信）
- `/usr/local/lib/<random>`（高置信）
- `/opt/<random>`（高置信）
- `/var/lib/<random>`（高置信）
- `/usr/bin/<random>`（高置信）
- `/usr/sbin/<random>`（高置信）
- `/usr/lib/<random>`（高置信）
- `/tmp/<random>`（高置信）
- `/var/tmp/<random>`（高置信）
- `/dev/shm/<random>`（高置信）

**服务**

- `随机名 systemd 服务 /etc/systemd/system/<random>.service，并通过 systemctl enable <random>.service 启用`（高置信）

**计划任务**

- `crontab @reboot 条目：(crontab -l 2>/dev/null; echo '@reboot <persistence_path> &') | crontab -`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `kiraservices[.]shop` | 是 | 静态 |
| `c2_port` | `6621` | 是 | 静态 |
| `dns_resolver` | `8.8.8[.]8:53 (自定义 DNS A 查询)` | 是 | 静态 |
| `encryption_algo` | `ChaCha20 (20 轮)；静态 32 字节密钥 00 01 02 ... 1f；12 字节 nonce 由 4 字节握手值重复填充` | 是 | 静态 |
| `process_name_pool` | `nginx, apache, lighttpd, sshd, telnetd, uhttpd, mini_httpd, dropbear, systemd, kthreadd, ksoftirqd, kswapd, kworker` | 是 | 静态 |
| `persistence_mechanisms` | `随机名自拷贝 + systemd unit + /etc/init.d 脚本 + /etc/rc.local + crontab @reboot` | 是 | 静态 |
| `attack_command_table` | `opcode 0x00..0x1a 共 27 个处理函数，含 UDP/TCP 洪泛等 DDoS 载荷` | 是 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `kiraservices[.]shop`（端口 6621）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `/etc/systemd/system/<random>.service`、`/etc/init.d/<random>`、`/etc/rc.local` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 服务 `随机名 systemd 服务 /etc/systemd/system/<random>.service，并通过 systemctl enable <random>.service 启用`；计划任务 `crontab @reboot 条目：(crontab -l 2>/dev/null; echo '@reboot <persistence_path> &') | crontab -`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得判定为勒索软件或窃密木马：样本没有文件加密、赎金提示、键盘记录或浏览器/凭据收集逻辑，核心能力是持久化远程控制与 DDoS 洪泛。
- 不得把 gateway.discord.gg 当作真实 C2：该字符串位于 FUN_080494e0 构造的 TCP 洪泛报文 Host 头中，属于攻击载荷伪装/放大内容；实际 C2 域名为 kiraservices[.]shop。
- 不得声称已建立 C2 会话、收到攻击指令或实际发起 DDoS：隔离环境无网络，DNS 查询均返回 ENETUNREACH，未观测到 kiraservices[.]shop 解析结果、TCP 6621 连接或指令收发。
- 不得把 XOR 表解码出的 89.190.156[.]145 断言为已确认 C2：当前代码只在初始化时复制了索引 18 的表项，未见按索引 18 解码或使用的调用点，只能作为待验证线索。
- 不得把 TracerPid 检查描述为已成功绕过：静态比较按 11 字节（含 NUL）匹配 "TracerPid:" 导致该行匹配失败，且 ptrace(TRACEME) 在 EPERM 时返回 false；动态追踪下 TracerPid=239 仍未阻止主循环，属于检查实现缺陷而非主动绕过。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态运行处于无网隔离命名空间，向 8.8.8[.]8:53 的 DNS 查询均返回 ENETUNREACH，未能解析 kiraservices[.]shop 或建立 TCP 6621 会话；C2 域名、端口与 ChaCha20 指令协议仅由静态分析还原，c2 项标记为 static 且 pending_dynamic_verify=true。
2. 样本以 uid 1000 非特权用户运行，对 /usr/local/bin、/opt、/var/lib、/usr/bin 等目录的写入探测返回 EACCES，未观测到持久化文件实际落地（fs_changes=0）；持久化路径、服务名与 crontab 行为来自反编译代码。
3. 样本包含 TracerPid/LD_PRELOAD/LD_AUDIT/STRACE/ptrace 等反调试检查，但静态比较包含结尾 NUL 字节导致 TracerPid 行匹配失效，动态追踪下 TracerPid=239 仍未触发退出；反调试有效性仅能按代码逻辑推断。
4. 家族命名依据内置 C2 域名 kiraservices[.]shop 与 DDoS 功能推断，缺少第三方厂商命名或签名交叉验证，因此 family.uncertain=true。
5. XOR 表解码出的 IP 字符串 89.190.156[.]145 在当前代码中未见按索引 18 的解码/使用点（仅在表初始化时复制），未作为 C2 IOC 采纳。

## 证据索引

<details>
<summary>展开 25 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000006` | dyn.exec | 隔离无网动态运行：exit=0，无标准输出，事后快照显示残留后台进程（pid=91 名称 nginx 样式） |
| `ev-000007` | decompile.function | 主函数 FUN_08050e30 反编译：守护化、持久化调用、C2 主循环、握手与 ChaCha20 解密路径 |
| `ev-000008` | decompile.function | FUN_08053ee9 为 int 0x80 syscall 2 (fork) 封装 |
| `ev-000009` | decompile.function | FUN_08054223 为 int 0x80 syscall 0x42 (setsid) 封装 |
| `ev-000011` | decompile.function | FUN_08053620 读取 /proc/self/status 的 TracerPid，调用 ptrace(TRACEME) 并检查 LD_PRELOAD/LD_AUDIT/STRACE |
| `ev-000013` | decompile.function | FUN_08053780 恶意 prctl 进程名伪装与 /proc/<pid>/cmdline 改写 |
| `ev-000014` | decompile.function | FUN_08051f60 多目录自拷贝、systemd unit、/etc/init.d 与 /etc/rc.local 持久化 |
| `ev-000016` | decompile.function | FUN_0804bc50 创建 UDP 套接字并循环发送四类洪泛载荷（含 Actor 标语字符串） |
| `ev-000017` | decompile.function | FUN_080482b0 解析解密后的指令：目标 IP、标志、条目数、每项 5 字节目标列表 |
| `ev-000018` | decompile.function | FUN_080494e0 构造含 Host: gateway.discord.gg 的 WebSocket/HTTP GET 洪泛报文并循环发送 |
| `ev-000019` | decompile.function | FUN_08048630 向 0x805f540 注册 27 个攻击处理函数（opcode 0x00..0x1a） |
| `ev-000022` | dyn.trace | 动态跟踪：open("/proc/243/cmdline", O_WRONLY) 返回 EACCES，命令行改写失败 |
| `ev-000023` | dyn.trace | 动态跟踪：write(-1, "nwlrbbmqbh", 10) 返回 EBADF，随机进程名写入失败 |
| `ev-000024` | dyn.trace | 动态跟踪：再次 open("/proc/243/cmdline", O_WRONLY) 返回 EACCES |
| `ev-000027` | dyn.trace | 动态跟踪：access("/usr/local/bin", F_OK)=0，后续对系统目录写入权限探测被拒绝 |
| `ev-000061` | decompile.function | FUN_0804fd10 执行 20 轮 ChaCha20 分组与异或解密 |
| `ev-000062` | decompile.function | FUN_0804fb10 写入 expand 32-byte k 常量并初始化 ChaCha20 状态与密钥/随机数 |
| `ev-000063` | decompile.function | FUN_08050a20 以索引 0 取域名解析结果、过滤保留地址、设置端口 0xdd19（6621）并触发连接 |
| `ev-000064` | decompile.function | FUN_080539c0 将 0x805cb64 等编码字符串复制到索引表 0x8061800 |
| `ev-000066` | decompile.function | FUN_08053160 自定义 DNS 查询发往 8.8.8[.]8:53 并解析 A 记录，提取 IPv4 地址列表 |
| `ev-000067` | decompile.function | FUN_08053850 按索引返回 0x8061800 表中的字符串指针与长度 |
| `ev-000068` | decompile.function | FUN_08053920 用 0x805f260 表项逐字节 XOR 解码字符串表 |
| `ev-000069` | evidence.record | 脚本 XOR-0x3a 解码并交叉验证：kiraservices[.]shop、TSource Engine Query、/proc 路径片段、89.190.156[.]145（未使用）及端口 6621 |
| `dynamic_plan:f66a6296` | PE 结构解析 | 纯字节预检类型 elf，建议档位 wsl_hardened，反调试分级 high_confidence_evasion |
| `anti-debug:call_c82616f859ed43098d7ba5c5` | dyn.anti_debug.verified | dyn_trace 输出检测到调试器/追踪器：TracerPid: 239 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
