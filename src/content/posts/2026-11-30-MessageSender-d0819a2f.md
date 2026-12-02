---
title: "恶意样本分析：MessageSender（PE · exe · d0819a2f）"
published: 2026-11-30
draft: false
description: "恶意（置信度低）：MessageSender · loader/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["MessageSender","loader","downloader","PE"]
family: "MessageSender"
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **MessageSender**（存疑） · 置信度 **低**
> 
> 入口函数先做多手段反分析校验，通过后从自身 RT_RCDATA 资源(类型10/ID 1337)取出 1719 字节 x86 shellcode，分配到可执行内存并以线程执行；shellcode 采用导出哈希解析 API，解密内置配置得到 C2 121.127.244[.]93:443，随后建立原始 TCP 连接、发送 8 字节标识 "BFuck"、接收最多 0x7014c 字节的第二阶段并通过计时器回调执行。上述调用链由入口反编译与指令级仿真逐条复现。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **MessageSender** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader |
| 难度 | medium |
| 首次出现 | 2026-11-29 17:59:50 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">校验调试与沙箱环境</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">枚举进程比对黑名单</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">解包内嵌资源并执行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">哈希解析系统 API</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">仿真触发反调试退出</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e` |
| MD5 | _未记录_ |
| 大小 | 17,408 字节（17.0 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 校验调试与沙箱环境

`T1622` · 置信度 **高** · 静态

入口先调用 FUN_004010e0：校验 PEB.BeingDebugged(PEB+2) 与 PEB+0x68 的 NtGlobalFlag(0x70)，调用 CheckRemoteDebuggerPresent，经 GetProcAddress 取 ntdll!NtQueryInformationProcess 并以 ProcessDebugPort(7) 查询调试端口，任一命中即返回 0 使主程序退出。

> **证据**：0x4010e0: fs:[0x30]、[eax+2]、[eax+0x68]&0x70、CheckRemoteDebuggerPresent、NtQueryInformationProcess(7)
> 
> **来源**：`ev-000011`

### 2. 枚举进程比对黑名单

`T1057` · 置信度 **高** · 静态

通过 CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)+Process32FirstW/NextW 枚举系统进程，并把每个进程名与内置 19 个分析/沙箱工具名（sandboxie.exe、sbiectrl.exe、sbiedll.exe、wireshark.exe、dumpcap.exe、procmon.exe、procmon64.exe、processhacker.exe、ollydbg.exe、x32dbg.exe、x64dbg.exe、windbg.exe、ida.exe、idag64.exe、idat64.exe、debugger.exe、joeboxcontrol.exe、cuckoo-agent.exe、apatedns.exe）用 CompareStringOrdinal 比较，命中即关闭句柄并退出。

> **证据**：0x401282 Process32NextW 循环；0x402000 起的 IAT 与 0x403000 的 19 项宽字符指针数组
> 
> **来源**：`ev-000011` · `ev-000009`

### 3. 解包内嵌资源并执行

`T1027.009` · 置信度 **高** · 静态

反分析通过后，FindResourceW(NULL,1337,RT_RCDATA) 定位资源、SizeofResource 取长度、LoadResource/LockResource 取指针，VirtualAlloc(PAGE_READWRITE) 分配同尺寸内存并逐字节拷贝，VirtualProtect 改为 PAGE_EXECUTE_READ，FlushInstructionCache 后 CreateThread 执行，主线程 WaitForSingleObject(INFINITE) 后进入 Sleep(-1) 死循环常驻。

> **证据**：entry 反编译：FindResourceW((HMODULE)0,0x539,0xa) → VirtualAlloc(dwSize,0x3000,4) → VirtualProtect(...,0x20,...) → CreateThread → WaitForSingleObject(0xffffffff)
> 
> **来源**：`ev-000010` · `ev-000013`

### 4. 哈希解析系统 API

`T1106` · 置信度 **高** · 静态

内嵌 shellcode 不依赖导入表：遍历 PEB→Ldr→InMemoryOrderModuleList 与各模块导出表，对导出名与模块名分别做 32 位循环右移 13 位累加哈希，以 hash(导出名)+hash(DLL名) 匹配硬编码常量，从而解析出 LoadLibraryA、VirtualAlloc、VirtualFree、WSAStartup、socket、getaddrinfo、htons、connect、send、recv、WSACleanup、Sleep、CreateTimerQueueTimer。

> **证据**：0x400324 ror edx,0xd 哈希函数；0x400349 PEB/导出表遍历；仿真中逐一命中 13 个 API 常量
> 
> **来源**：`ev-000012` · `f89554ca02`

### 5. 解密内置 C2 配置

`T1140` · 置信度 **高** · 静态

shellcode 在位相无关代码中搜索标记 "By@V<"，把标记后 0x144 字节密文拷贝到堆缓冲区，用 32 字节密钥（含 MD5 初始常量）生成的自制 XOR 密钥流原地解密；明文偏移 0 处为 C2 地址字符串，偏移 0x40 处为 WORD 端口 0x01bb(443)。

> **证据**：0x40017f 起 xor byte [edi+ebx],dl 循环；解密输出 "121.127.244[.]93"，偏移 0x40 为 bb 01
> 
> **来源**：`ev-000012`

### 6. TCP 连接 C2 取载荷

`T1095` · 置信度 **高** · 静态

WSAStartup(0x202) 后 socket(AF_INET=2,SOCK_STREAM=1,IPPROTO_TCP=6)，用 getaddrinfo 解析解密得到的 IP、以 htons(443) 填充 sockaddr，connect 失败每 3 秒重试；连接成功后 send 8 字节 "BFuck\x00\x00\x00" 作为阶段标识，再循环 recv 到 0x7014c 字节的 RWX 缓冲区。

> **证据**：0x4001f5 WSAStartup；0x400213 socket(2,1,6)；0x40027d connect；0x40029x send("BFuck")；0x4002b4 recv 循环
> 
> **来源**：`ev-000012`

### 7. 计时器回调执行载荷

`T1620` · 置信度 **高** · 静态

接收完成后把 0x144 字节配置块复制到载荷缓冲区偏移 0x70008，再调用 CreateTimerQueueTimer(&hTimer,NULL,Callback=缓冲区基址,Parameter=缓冲区基址,DueTime=0,Period=0,Flags=WT_EXECUTEINTIMER(0x20))，让下载内容在计时器线程中直接执行；随后 Sleep(INFINITE) 保持进程存活。

> **证据**：0x4002d5 memcpy 到 [ebx+0x70008]；0x4002e9 解析 CreateTimerQueueTimer 并以 7 个参数调用；0x400305 Sleep(0xffffffff)
> 
> **来源**：`ev-000012`

### 8. 仿真触发反调试退出

`T1622` · 置信度 **高** · 动态

指令级仿真中 CheckRemoteDebuggerPresent 返回 1（被判定处于调试状态），入口校验函数随即返回 0，程序直接 ExitProcess，未执行资源加载与网络阶段；说明反调试分支在受监控环境中会阻断后续载荷。

> **证据**：仿真事件：KERNEL32.CheckRemoteDebuggerPresent ret=0x1 @pc=0x40112f，之后仅剩 ExitProcess，无 FindResourceW/VirtualAlloc
> 
> **来源**：`1db7254bbb`

### 9. 沙箱内快速退出

`T1497.001` · 置信度 **中** · 动态

真实沙箱中样本进程以独立 PID 启动后，在 20 秒静默窗口/11 次轮询内没有派生新进程、没有文件落地，网络监控日志中也未出现该进程到 121.127.244[.]93 或任何地址的连接，进程随即结束。

> **证据**：沙箱时间线：样本 PID 7820 创建后无候选子进程；网络监控日志无该进程与目标 IP 的任何请求/响应
> 
> **来源**：`0ae07f1dc1`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `121.127.244[.]93` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `resource_id` | `RT_RCDATA(10) / ID 1337 (0x539)` | 是 | 静态 |
| `c2_hosts` | `121.127.244[.]93` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `encryption_algo` | `自制 XOR 流密码：32 字节密钥(12 字节常量 + MD5 初始常量 0x67452301/0xefcdab89/0x98badcfe/0x10325476)，按字节索引做移位/乘法/异或生成密钥流` | 是 | 静态 |
| `protocol_magic` | `BFuck\x00\x00\x00` | 是 | 静态 |
| `stage2_recv_buffer` | `0x7014c bytes (PAGE_EXECUTE_READWRITE 分配)` | 否 | 静态 |
| `config_offset_in_stage2` | `0x70008` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称已真实捕获该样本的外联会话：沙箱内进程快速退出，网络监控未记录其到 121.127.244[.]93:443 的连接。
- 不得声称样本具备持久化能力：代码中没有服务/注册表/计划任务/自启动写入，也没有文件落地行为。
- 不得把 443 端口理解为 HTTPS/TLS 通信：该阶段是原始 TCP，仅发送 8 字节固定标识后接收二进制载荷，未使用任何 TLS/HTTP 库。
- 不得判定最终载荷类型（窃密、勒索、远控等）：未取得第二阶段样本，无法评估其功能。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱内样本进程启动后很快结束，未观察到网络连接或内存载荷执行，C2 与协议只能由静态反编译与指令级仿真确认，故 C2 标记 recoverability=static、pending_dynamic_verify=true。
2. 未取得第二阶段载荷，无法判定其最终功能与后续持久化/横向行为。
3. 样本反分析条件较多（PEB 调试标志、NtGlobalFlag、远程调试、ProcessDebugPort、物理内存大小、RDTSC 计时、19 个工具进程名），在监控/虚拟化环境中可能直接不执行，真实行为面可能被压制。
4. 家族命名仅依据样本自带版本信息 MessageSender，缺少厂商命名、YARA 或多引擎结果交叉印证。
5. 动态窗口内记录到的 443 端口流量均来自系统组件（系统更新/浏览器更新进程），与本样本无关联，不能作为其 C2 会话证据。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 17408 |
| `ev-000002` | scan.imphash | imphash=a7d6aedc1b2f5d689be195d37c6db4e2 |
| `ev-000009` | 字符串提取 | 字符串：19 个沙箱/调试工具名、NtQueryInformationProcess、版本信息 MessageSender 1.1.2[.]0 |
| `ev-000010` | decompile.function | 入口 0x401000：FindResourceW(1337,RCDATA)→VirtualAlloc→VirtualProtect(0x20)→CreateThread 执行 |
| `ev-000011` | decompile.function | 0x4010e0 反分析函数：PEB/NtGlobalFlag/CheckRemoteDebuggerPresent/NtQueryInformationProcess(7)/GlobalMemoryStatusEx/RDTSC/进程名黑名单 |
| `ev-000012` | 脚本化取证 | 指令级仿真 RCDATA 1337 shellcode：哈希解析 13 个 API，解密配置为 121.127.244[.]93:443，send "BFuck"、recv、CreateTimerQueueTimer 执行 |
| `ev-000013` | 脚本化取证 | 提取 RT_RCDATA ID 1337：1719 字节、文件偏移 0x2528、sha256=790fdca3...，合法 x86 序言 |
| `1db7254bbb` | dyn.run | 仿真观测：CheckRemoteDebuggerPresent 返回 1 → 立即 ExitProcess，未进入资源加载 |
| `0ae07f1dc1` | 动态分析平台 | 真实沙箱：样本 PID 7820 启动后无子进程/无落地文件，网络监控无其外联记录，进程快速退出 |
| `66e08ce193` | 样本分诊 | 分诊：5 个节、无异常、未加壳(score 0)，.rsrc 12508 字节承载内嵌载荷 |
| `2d7642279a` | PE 结构解析 | PE32 i386 GUI、入口 RVA 0x1000、资源目录 RVA 0x4000 大小 12508 |
| `40d7634af0` | 导入表解析 | 仅 KERNEL32 21 个导入：FindResourceW/LoadResource/VirtualAlloc/VirtualProtect/CreateThread/进程枚举等 |
| `2def715616` | disasm.function | 入口反汇编：FindResourceW→SizeofResource→LoadResource→LockResource→VirtualAlloc→copy→VirtualProtect→CreateThread |
| `f89554ca02` | disasm.bytes | RCDATA shellcode 反汇编：哈希解析桩、"By@V<" 检索、XOR 解密循环、WSAStartup/socket/connect/send/recv/CreateTimerQueueTimer |
| `telemetry:d0819a2f` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 127 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:d0819a2f:7820` | 进程事件监控 | 短命进程事件：d0819a2f720d5017dfc6a9f82aa4bbfb97cd7e8ec9eede38c1f9b4f39d3cf98e.exe（pid 7820；MD5=61DACC1E62D0E182D363D1304FEE408B,SHA256=D0819A2F720D5017DFC6A9F82AA4BBFB97CD7E8EC9EEDE38C1F9B4F39D3CF98E,IMPHASH=A7D6AEDC1B2F5D689BE195D37C6DB4E2） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
