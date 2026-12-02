---
title: "恶意样本分析：Linux/MemfdLoader.TCP（ELF · elf · e2554ab0）"
published: 2026-11-28
draft: false
description: "恶意（置信度低）：Linux/MemfdLoader.TCP · loader/downloader · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["loader","downloader","ELF"]
behaviors: ["loader","downloader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Linux/MemfdLoader.TCP**（存疑） · 置信度 **低**
> 
> 别名：Kworker memfd 加载器、linux_i386_tcp stager、l32 XOR-0x99 memfd loader
> 
> 反编译 main 与隔离实例内真机运行相互印证：程序启动先探测 /tmp/log_de.log 单实例标记，随后向硬编码地址 140.150.236[.]191:8000 反复建立原始 TCP 连接（运行期间观测到 connect 返回 ENETUNREACH 并每 10 秒重试），连接成功后发送 "l32 " 架构标签、端口与主机标识，把接收数据逐字节 XOR 0x99 写入 memfd_create 创建的匿名内存文件，最后 fexecve 以 "[kworker/0:2]" 为进程名执行远端载荷。整条链只为下载并隐蔽执行远端代码而设计，无任何正常业务功能，判恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Linux/MemfdLoader.TCP** · 别名 Kworker memfd 加载器、linux_i386_tcp stager、l32 XOR-0x99 memfd loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader |
| 难度 | easy |
| 首次出现 | 2026-11-27 02:18:22 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/e2554ab0a47ef97f13d527641bc087441181e52ba7b8db1dee5176cd1aacfe30/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">检查单实例标记</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">循环连接硬编码 C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">发送架构标识握手</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">解析地址并回退</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">创建匿名内存文件</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `e2554ab0a47ef97f13d527641bc087441181e52ba7b8db1dee5176cd1aacfe30` |
| MD5 | _未记录_ |
| 大小 | 6,968 字节（6.8 KB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **4** 条静态可得、**3** 条经动态分析取得。

### 1. 检查单实例标记

`T1480` · 置信度 **高** · 动态

入口先访问 /tmp/log_de.log（F_OK），文件存在则直接 exit(0)；运行期间该文件不存在，程序继续执行，属于限制重复运行/规避重复分析的执行护栏。

> **证据**：main @0x80486b0；0x80486d7 call access，参数 "/tmp/log_de.log" @0x8048a60；0x80486e8 分支 call exit；运行期 strace: access("/tmp/log_de.log", F_OK) = -1 ENOENT
> 
> **来源**：`ev-000001` · `ev-000002` · `ev-000011`

### 2. 循环连接硬编码 C2

`T1095` · 置信度 **高** · 动态

解析内置 IPv4 地址 140.150.236[.]191 填充 sockaddr_in，端口 8000；socket 建立后设置 TCP_SYNCNT=10，循环 connect，失败即 sleep(10) 无限重试；运行期间观测到两次 connect 均返回 ENETUNREACH。

> **证据**：0x8048763 socket(AF_INET,SOCK_STREAM,0)；0x8048790 setsockopt(3,SOL_TCP,TCP_SYNCNT,[10],4)；0x804879d connect(3,{htons(8000),140.150.236[.]191},16)；strace: connect -1 ENETUNREACH + clock_nanosleep(10s) 重试
> 
> **来源**：`ev-000002` · `ev-000016` · `ev-000017` · `ev-000018`

### 3. 发送架构标识握手

`T1095` · 置信度 **高** · 静态

连接建立后依次发送 6 字节 "l32 " 架构标签、2 字节网络序端口 0x1f40（8000）与 32 字节主机标识缓冲，向服务端登记受害端架构与回连参数。

> **证据**：0x80487c1 send(fd,"l32 " @0x8048a70,6,0)；0x80487e9 send(fd,&port,2,0)；0x80487f7 send(fd,hostbuf,0x20,0)
> 
> **来源**：`ev-000001` · `ev-000002`

### 4. 解析地址并回退

`T1095` · 置信度 **高** · 动态

对内置地址先调用 gethostbyname，返回空时回退 inet_addr，保证域名解析不可用时仍能得到连接地址；运行期间可见其触发 glibc 读取 /etc/host.conf 与 /etc/resolv.conf。

> **证据**：0x8048729 call gethostbyname；0x804873f call inet_addr；strace: openat("/etc/host.conf")、openat("/etc/resolv.conf")
> 
> **来源**：`ev-000002` · `ev-000012` · `ev-000015`

### 5. 创建匿名内存文件

`T1620` · 置信度 **高** · 静态

通过 syscall(0x164)（i386 memfd_create）创建名称为 "a" 的匿名内存文件作为载荷载体，不在磁盘生成可执行文件。

> **证据**：0x804880b call syscall，入栈 0x164 / 名称 "a" @0x8048a77 / flags 0
> 
> **来源**：`ev-000001` · `ev-000002`

### 6. XOR 解密并写入载荷

`T1140` · 置信度 **高** · 静态

对每次 recv 收到的数据块逐字节 XOR 0x99 后 write 到 memfd，直到对端关闭连接，构成单字节流式混淆传输。

> **证据**：0x8048832 call recv(fd,buf,0x1000,0)；0x8048846 xor byte ptr [edx+ecx],0x99；0x8048859 call write(memfd,buf,n)
> 
> **来源**：`ev-000002`

### 7. 伪装内核线程执行

`T1036.005` · 置信度 **高** · 静态

收完载荷后 close 套接字，realpath(argv[0]) 写入环境变量 CWD，再以 fexecve 执行 memfd，argv[0] 置为 "[kworker/0:2]" 伪装成内核工作线程，实现无文件执行。

> **证据**：0x804887e call realpath；0x804889e call setenv("CWD" @0x8048a79)；0x80488c8 call fexecve，argv 首项 "[kworker/0:2]" @0x8048a7d
> 
> **来源**：`ev-000001` · `ev-000002`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `140.150.236[.]191` | 8000 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `/tmp/log_de.log`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `140.150.236[.]191` | 是 | 静态 |
| `c2_port` | `8000` | 是 | 静态 |
| `c2_protocol_handshake` | `原始 TCP；首包 6 字节 "l32 " + 2 字节网络序端口 0x1f40 + 32 字节主机标识缓冲` | 是 | 静态 |
| `payload_transport_encoding` | `逐字节 XOR 0x99` | 是 | 静态 |
| `exec_method` | `memfd_create("a") 接收载荷后 fexecve 执行，不落盘` | 是 | 静态 |
| `argv0_masquerade` | `[kworker/0:2]` | 是 | 静态 |
| `env_injected` | `CWD=realpath(argv[0])` | 否 | 静态 |
| `single_instance_marker` | `/tmp/log_de.log（仅检查是否存在，未见创建逻辑）` | 是 | 静态 |
| `arch_tag` | `l32（32 位小端架构标签）` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要声称样本创建了 /tmp/log_de.log：反编译显示只检查该文件是否存在，未见任何创建或写入逻辑。
- 不要声称 140.150.236[.]191 已被确认为在线可用 C2：隔离网络内只观测到 ENETUNREACH 连接尝试，没有任何成功会话或下发载荷。
- 不要称其为勒索软件或挖矿程序：样本不含文件加密、密钥管理或矿池/挖矿逻辑，唯一的编码操作是单字节 XOR 0x99。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 隔离环境无网络，仅观测到 connect 尝试返回 ENETUNREACH 与每 10 秒重试，未取得 C2 会话与下发载荷，XOR 解密后的 stage2 内容未知；C2 与载荷均按静态可恢复处理并标记待动态确认。
2. 协议字段（"l32 "、2 字节端口、32 字节主机标识、XOR 0x99）来自反编译与字符串，而非成功会话流量。
3. 家族归属缺少厂商引擎、签名或 YARA 佐证，仅依据与已知 linux_<arch>_tcp 模板的行为一致性，属候选命名，置信度低。
4. memfd_create + fexecve 能否成功执行取决于目标内核是否允许执行匿名内存文件，在缺少 C2 下发载荷的情况下未能验证。
5. 单实例标记 /tmp/log_de.log 的实际用途（是否由第二阶段创建）无法确认。

## 证据索引

<details>
<summary>展开 7 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 抽取 119 条 ASCII 字符串，命中 /tmp/log_de.log、"l32 "、CWD、[kworker/0:2]、140.150.236[.]191、linux_i386_tcp.c |
| `ev-000002` | decompile.function | 反编译 main @0x80486b0，还原 access 检查、connect/setsockopt/send 握手、syscall(0x164) memfd_create、XOR 0x99 写入与 fexecve("[kworker/0:2]") 全链 |
| `ev-000003` | dyn.exec | 隔离实例真机运行：无 stdout，持续连接 140.150.236[.]191:8000 并重试，超时被终止（exit=124） |
| `ev-000011` | dyn.trace.strace | access("/tmp/log_de.log", F_OK) = -1 ENOENT，确认单实例标记检查被执行 |
| `ev-000016` | dyn.trace.strace | socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3 |
| `ev-000017` | dyn.trace.strace | connect(3, {AF_INET, htons(8000), inet_addr("140.150.236[.]191")}) = -1 ENETUNREACH |
| `ev-000018` | dyn.trace.strace | 第二次 connect 仍为 ENETUNREACH，其间 clock_nanosleep(10s)，证明失败重试循环 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
