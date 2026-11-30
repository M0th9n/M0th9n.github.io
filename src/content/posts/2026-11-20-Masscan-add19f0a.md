---
title: "恶意样本分析：Masscan（ELF · elf · add19f0a）"
published: 2026-11-20
draft: true
description: "灰色/PUA（置信度高）：Masscan · benign · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["Masscan", "ELF"]
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **Masscan** · 置信度 **高**
> 
> 别名：masscan、MASSCAN、masscan port scanner
> 
> 样本为开源快速端口扫描器 masscan 的 ELF 构建：内置帮助文本明确写出 “Masscan (hxxps://github[.]com/robertdavidgraham/masscan)”“masscan/1.1”“Masscan 1.3.9-integration”，导入面为 libc/libpthread/libm/libdl，代码实现 SYN/ICMP 扫描、服务横幅抓取、网卡与路由枚举、多种格式结果导出。未发现 C2、持久化、注入、凭据窃取或加载第二阶段的调用面，因此不构成传统意义上的恶意软件；但其能力是攻击链中的侦察/扫描工具，具备明显的双用途与滥用风险，按风险软件（PUA/HackTool）归类。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Masscan** · 别名 masscan、MASSCAN、masscan port scanner |
| 置信度 | **高** |
| 行为类 | benign |
| 难度 | medium |
| 首次出现 | 2026-11-20 08:28:09 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/add19f0aea004956074253a17dd25b8368268a285356c12af657c44292d49363/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">主动扫描目标端口</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">抓取服务横幅指纹</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">枚举本机网卡路由</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1016</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">原始套接字发包</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1046</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">运行时加载抓包库</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `add19f0aea004956074253a17dd25b8368268a285356c12af657c44292d49363` |
| MD5 | _未记录_ |
| 大小 | 1,245,184 字节（1.2 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **9** 条行为，每条都挂了证据，且全部静态可得。

### 1. 主动扫描目标端口

`T1046` · 置信度 **高** · 静态

解析目标 IP/CIDR 与端口范围后发起 SYN/ICMP 扫描，按 --max-rate 控制发包速率，并将开放端口结果写入输出。

> **证据**：字符串 0x5ce57 “Initiating SYN Stealth Scan”、0x5cc30 “Scanning %u hosts”、0x59950 “masscan -p80,8000-8100 10.0.0[.]0/8 --rate=10000”；socket/ioctl 原始套接字调用点 0x3efbf/0x3efec
> 
> **来源**：`ref:13fc81bf85` · `ref:f0c6587a24` · `ref:7c5cae8e8a`

### 2. 抓取服务横幅指纹

`T1046` · 置信度 **高** · 静态

对判定为开放的端口建立 TCP 连接并读取服务横幅，按 SSH/HTTP/RDP/Redis/MongoDB 等模板进行指纹匹配。

> **证据**：connect 调用点 0x26186（AF_INET/SOCK_STREAM，目标字段 [rbp+0x2d8]/[rbp+0x2f0]）；字符串 0x641f4 “SSH-1./SSH-2./HTTP/1.”、0x6410a “banner-redis-server”、0x6411e “banner-docker”
> 
> **来源**：`ref:f0c6587a24` · `ref:13fc81bf85`

### 3. 枚举本机网卡路由

`T1016` · 置信度 **高** · 静态

通过 getifaddrs/ioctl 枚举本机接口、MAC 与路由信息，用来自动选择发包网卡；失败时提示手工配置 adapter-ip/adapter-mac/router-mac。

> **证据**：getifaddrs 调用点 0x3f08e，ioctl 调用点 0x3efec/0x3f1ee；字符串 0x5bd90 “try --router-mac 66-55-44-33-22-11 instead to bypass ARP”、0x5b13b “--adapter-ip 192.168.10[.]123”
> 
> **来源**：`ref:f0c6587a24` · `ref:13fc81bf85`

### 4. 原始套接字发包

`T1046` · 置信度 **高** · 静态

使用原始套接字/以太网帧自行构造并发送扫描报文，可设置源地址、源端口、TTL 与伪造 MAC 以实现扫描规避。

> **证据**：字符串 0x5a39d “SCAN TECHNIQUES:”、0x5b7f8 “WARNING: doing SYN scan (-sS) anyway”、0x5a32d8 附近的 “--spoof-mac …”；socket 调用点 0x3eae4/0x3efbf/0x3f1c0/0x3f33b
> 
> **来源**：`ref:f0c6587a24` · `ref:13fc81bf85`

### 5. 运行时加载抓包库

`T1129` · 置信度 **高** · 静态

启动后通过 dlopen/dlsym 动态加载 libpcap 并解析所需符号，用于收包与接口访问。

> **证据**：dlopen 调用点 0x4bc99/0x4cda8/0x4d94c，dlsym 84 处；字符串 0x731f0 “libpcap not load”
> 
> **来源**：`ref:f0c6587a24` · `ref:13fc81bf85`

### 6. 崩溃回溯调用符号化

`T1059.004` · 置信度 **高** · 静态

捕获崩溃信号后打印回溯，并通过 shell 执行 addr2line 将回溯地址转换为源码位置，失败时提示 addr2line 缺失。

> **证据**：system 调用点 0x27bd1；命令格式字符串 0x63eb3 “addr2line -p -i -f -e %s %.*s”，配套字符串 0x63e38 “Segmentation fault: please post this backtrace to:”、0x63ed1 “(addr2line missing)”
> 
> **来源**：`ref:f0c6587a24`

### 7. 导出扫描结果

`T1074` · 置信度 **高** · 静态

按 --output-format 将扫描结果写为 binary/list/json/ndjson/grepable/xml/unicornscan 等格式，支持 --readscan 读取历史二进制结果并转换。

> **证据**：字符串 0x5a6fb “--output-format <format>: Sets output to binary/list/unicornscan/json/ndjson/grepable/xml”、0x59910 帮助文本；fopen64 调用点 0x3fd7b/0x40108/0x40255，fwrite 141 处
> 
> **来源**：`ref:13fc81bf85` · `ref:f0c6587a24`

### 8. 读取本地扫描配置

`T1005` · 置信度 **中** · 静态

支持从命令行或配置文件读取扫描参数，内置默认路径为 /etc/masscan/masscan.conf，并可用 --echo 输出当前配置。

> **证据**：字符串 0x5cd8c “/etc/masscan/masscan.conf”、0x5b36e “masscan -c <filename>”；fopen/fopen64 共 14 处调用点（如 0xe372/0x12c5a/0x3fd7b）
> 
> **来源**：`ref:13fc81bf85` · `ref:f0c6587a24`

### 9. 解析自身可执行路径

`T1083` · 置信度 **高** · 静态

读取 /proc/self/exe 获取自身路径，供崩溃回溯与符号化使用。

> **证据**：readlink 调用点 0x27c3c；字符串 0x63ee5 “/proc/self/exe”
> 
> **来源**：`ref:f0c6587a24`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

**落地路径**

- `/etc/masscan/masscan.conf`
- `/proc/self/exe`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `-` | 否 | 静态 |
| `builtin_config_path` | `/etc/masscan/masscan.conf` | 否 | 静态 |
| `default_output_format` | `xml` | 否 | 静态 |
| `embedded_version` | `masscan 1.3.9-integration / wire protocol masscan/1.1` | 否 | 静态 |
| `pcap_loading` | `dlopen/dlsym 运行时加载 libpcap` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得将其判定为后门、远控或 C2 植入：未发现 C2 地址、心跳/指令解析、持久化或横向移动逻辑。
- 不得把文件尾部约 0.66 MB 的附加数据描述为可执行的第二阶段载荷：该区不被任何 PT_LOAD 映射，程序也不具备 execve/mmap 等加载能力。
- 不得称其具备勒索、挖矿或窃密行为：未发现文件加密、钱包/矿池地址或凭据收集相关代码与字符串。
- 不得声称本次已真实引爆并观测到扫描：动态执行环境未返回可用运行事件，所有行为结论均来自静态代码与字符串证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 动态执行通道在本次分析中未返回可用事件（实例初始化失败），因此扫描、横幅抓取与本地文件读写均未经运行时观测，相关结论为静态推断。
2. ELF 节头表偏移 e_shoff=0x292848 超出文件长度，构建工具无法解析节表，反编译得到 0 个函数；函数边界由反汇编与导入调用点推断，个别调用归属可能存在误判。
3. 文件尾部 693,352 字节为未被任何 PT_LOAD 映射的附加数据，熵约 5.33、可打印字符约 20%，含与正文重复的 masscan 帮助文本及类符号表结构；其来源与用途无法静态确定，但确认不存在执行路径。
4. 未发现 C2，故 c2 字段为空；若该工具被用于攻击，实际扫描目标由命令行或 /etc/masscan/masscan.conf 在运行时指定，无法从文件本身恢复。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:852158bfae` | 哈希与指纹 | md5 cb983decf18a51a8b182c5e71207e31b，sha256 与题面一致，大小 1,245,184 字节 |
| `ref:308071a72c` | ELF 结构解析 | ELF64 x86-64 DYN，入口 0x9dc0，依赖 libm/libdl/libpthread/libc，节头越界(shdr_oob @0x292848) |
| `ref:6c6941d8fc` | elf.sections | 节表为空；PT_LOAD 文件内容最远止于 0x86b98，RW 段 memsz 0x10c460 |
| `ref:7c5cae8e8a` | elf.imports | 动态依赖与导入面，无 execve/fork/ptrace 等进程或注入类符号 |
| `ref:efb7e34630` | scan.entropy | 整文件熵 6.011，未达加壳阈值；仅有节表缺失异常 |
| `ref:55600cbe5c` | 字符串提取 | ASCII 字符串 3104 条，含 masscan 版本/帮助文本，无 flag/C2 |
| `ref:13fc81bf85` | 字符串提取 | 长字符串证据：masscan 帮助、masscan/1.1、banner 模板与配置项文本 |
| `ref:e15684552f` | disasm.function | 入口 0x9dc0 为 _start，向 __libc_start_main 传入 main(0x8ce0) |
| `ref:942a47d1a5` | decompile.function | 因节表损坏，反编译返回 0 个函数，说明需以反汇编为准 |
| `ref:2e27a34bea` | evidence.record | 脚本分析：尾部 693,352 字节未被映射，无第二个 ELF/压缩包/脚本载荷 |
| `ref:f0c6587a24` | evidence.record | 脚本分析：99 个 PLT 桩解析，system 仅用于 addr2line，connect 为横幅抓取，无 exec 族导入 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
