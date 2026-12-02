---
title: "恶意样本分析：Unattributed HTTP stage-1 shellcode loader（PE · exe · bc95c48a）"
published: 2026-11-30
draft: false
description: "恶意（置信度低）：Unattributed HTTP stage-1 shellcode loader · downloader/loader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["downloader","loader","PE"]
behaviors: ["downloader","loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed HTTP stage-1 shellcode loader**（存疑） · 置信度 **低**
> 
> 样本为 64 位极小体积 PE，仅静态导入 Sleep，其余 API 全部通过 PEB 遍历与哈希算法在运行时解析；它在隔离 Windows 环境中真实向硬编码地址 103.75.190[.]47:49152 发起 TCP 连接并发送 HTTP 心跳，随后用 recv 接收响应、以 XOR 0x99 解码，并把缓冲区按 PAGE_EXECUTE_READWRITE 分配后直接 call 执行，属于典型的内存级下载/加载器。真实动态捕获到外联请求，静态反汇编确认了载荷接收与执行路径，故判定恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed HTTP stage-1 shellcode loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | downloader · loader |
| 难度 | medium |
| 首次出现 | 2026-11-29 07:43:57 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">哈希解析导入 API</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">加载网络与运行时库</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">初始化 TCP 套接字</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">连接硬编码 C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">伪装浏览器心跳</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279` |
| MD5 | _未记录_ |
| 大小 | 4,608 字节（4.5 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 哈希解析导入 API

`T1027` · 置信度 **高** · 静态

遍历 PEB 的 InMemoryOrderModuleList，以“模块名哈希 + 函数名哈希”的动态解析方式（逐字符加法后循环移位）定位 LoadLibraryA、WSAStartup、WSASocketA、connect、send、recv、closesocket、inet_addr、gethostbyname、_access、VirtualAlloc、GetTempPathA、wsprintfA 等 13 个 API，隐藏静态导入面。

> **证据**：0x140001724 为解析器；入口 0x140001034 mov ecx,0x7267744c 后 call 0x140001724，后续依次传入 0x6b8029/0xe0df0fea 等常量；哈希常量由脚本复算与导出表匹配验证
> 
> **来源**：`ref:61239df6c6` · `ref:d68439b1b9` · `ref:0b6a2a2a4d` · `ref:ddd3fecc41`

### 2. 加载网络与运行时库

`T1129` · 置信度 **高** · 静态

调用哈希解析得到的 LoadLibraryA 依次加载 user32.dll、ws2_32.dll、msvcrt.dll，为窗口格式化输出、Winsock 通信与 C 运行库调用做准备。

> **证据**：入口 0x14000104b-0x14000108d 在栈上构造三个 DLL 名并 call rbx；仿真观测到 kernel32.LoadLibraryA('user32.dll'/'ws2_32.dll'/'msvcrt.dll')
> 
> **来源**：`ref:61239df6c6` · `ref:4c2474912a`

### 3. 初始化 TCP 套接字

`T1095` · 置信度 **高** · 静态

以 WSAStartup(0x202) 初始化 Winsock，再调用 WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0) 创建面向连接的 TCP 套接字。

> **证据**：0x1400010e4 mov ecx,0x6b8029 后 call 解析器；0x1400012d3 附近以 ecx=2/edx=1/r8d=6 调 WSASocketA
> 
> **来源**：`ref:61239df6c6` · `ref:0b6a2a2a4d`

### 4. 连接硬编码 C2

`T1095` · 置信度 **高** · 动态

把目标字符串解析为 103.75.190[.]47 并 connect 到 49152 端口；连接失败时每次 Sleep(10000ms) 后重试，形成固定 C2 的持续回连逻辑。

> **证据**：0x14000130e-0x14000133a：gethostbyname/inet_addr 取得地址后 connect(sock,sockaddr,16)，失败跳回 0x140001325 执行 Sleep(0x2710)；动态网络日志记录进程 7596 请求 TCP 103.75.190[.]47:49152
> 
> **来源**：`ref:57f1c4b7c7` · `ref:9eeb169516` · `ref:1db917e997`

### 5. 伪装浏览器心跳

`T1071.001` · 置信度 **高** · 动态

建立连接后发送 HTTP/1.1 GET 心跳，URI 形如 /?a=w64&h=103.75.190[.]47&t=ws_&p=49152，Host 头携带同一目标，User-Agent 伪装为 Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0（实际拼接时夹带多余空格）。

> **证据**：0x1400013e0 起以 wsprintfA 逐段拼出 GET 行、Host、User-Agent 与 \r\n\r\n；动态网络日志完整记录该 GET 与请求头，内存转储中亦可见同一请求串
> 
> **来源**：`ref:57f1c4b7c7` · `ref:9eeb169516` · `ref:784d08173f`

### 6. 临时目录单实例检查

`T1480` · 置信度 **高** · 静态

调用 GetTempPathA 取临时目录后拼出 %TEMP%\log_de.log，并以 _access(path,0) 检查其是否存在；若已存在则直接跳转到退出流程，避免重复运行。

> **证据**：0x140001170 GetTempPathA；0x14000118c-0x1400011b8 用 wsprintfA 拼接 'log_de.'+'log'；0x1400011c3 以 edx=0 调 _access（0x70f2fa31），返回 0 时跳 0x14000170f 退出
> 
> **来源**：`ref:57f1c4b7c7` · `ref:0b6a2a2a4d`

### 7. 申请可执行内存

`T1055` · 置信度 **高** · 静态

调用 VirtualAlloc(NULL, 0x1c9c380, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE) 申请约 30MB 的可读可写可执行缓冲区，用于承载即将下载的载荷。

> **证据**：0x1400016a0 设 edx=0x1c9c380、r8d=0x1000、r9d=0x40（PAGE_EXECUTE_READWRITE）后 call VirtualAlloc
> 
> **来源**：`ref:57f1c4b7c7` · `ref:0b6a2a2a4d`

### 8. 接收并异或解码载荷

`T1140` · 置信度 **高** · 静态

在 recv 循环中把服务端响应写入上述可执行缓冲区，并对收到的每个字节做 XOR 0x99 解码；内存取证可见服务端返回的 HTTP/1.0 200 响应被完整读入进程空间。

> **证据**：0x1400016dc-0x1400016ea：xor byte ptr [rcx+rbx],0x99 按接收长度循环；0x1400016fc call recv。内存转储中检出 'HTTP/1.0 200 OK ... Content-Length: 1447' 响应
> 
> **来源**：`ref:77f77d4c4a` · `ref:1f21f5c9d9`

### 9. 内存中执行下载代码

`T1620` · 置信度 **高** · 静态

recv 返回小于 1 时，关闭套接字并直接 call 已解码缓冲区（无文件落地），把下载内容作为 stage-2 代码在当前进程内执行。

> **证据**：0x1400016f8 call [rbp+0x98]（closesocket）后 0x1400016fd call rbx，rbx 即 VirtualAlloc 返回并写入解码数据的缓冲区
> 
> **来源**：`ref:77f77d4c4a` · `ref:511ed26a41`


## IOC（已去武器化）

### 网络

:::note
**已动态观测到连接**：样本实际向该目标发起 TCP 连接（短时间内多次重试）。
:::

:::caution
**真实服务器侧仍未验证**：上述连接/握手是与本地受控仿真服务完成的，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://103[.]75[.]190[.]47:49152/?a=w64&h=%s&t=ws_&p=%d` | 49152 | c2 | 动态 | 已观测 |

### 主机

**落地路径**

- `%TEMP%\log_de.log`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `103.75.190[.]47` | 是 | 动态 |
| `c2_port` | `49152` | 是 | 动态 |
| `c2_uri` | `/?a=%s&h=%s&t=%s&p=%d` | 是 | 动态 |
| `http_method` | `GET` | 是 | 静态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 6.1; rv:48.0) Gecko/20100101 Firefox/48.0` | 否 | 静态 |
| `arch_tag` | `w64` | 否 | 静态 |
| `transport_tag` | `ws_` | 否 | 静态 |
| `state_marker_path` | `%TEMP%\log_de.log` | 否 | 静态 |
| `payload_xor_key` | `0x99` | 否 | 静态 |
| `stage2_alloc_bytes` | `0x1c9c380` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言样本创建了注册表 Run 项、服务或计划任务：运行期遥测中新增的 WinDivert/监控组件 服务与根证书均来自分析设施，样本自身未观察到持久化写入。
- 不能断言已成功执行 stage-2 或建立了持续 C2 会话：动态窗口内仅捕获一次 HTTP 心跳及模拟服务返回，未观察到后续指令、子进程或二次外联。
- 不能因存在 VirtualAlloc(RWX)、XOR 与下载行为就归为 ransomware/wiper：代码只体现下载并执行内存载荷，未见加密、删除或破坏逻辑。
- 不能把 family 当作已确认家族：无签名、无 PDB、无厂商命名，家族归属仅为候选。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱仅捕获一次 HTTP 心跳，未获得真实服务端的 stage-2 载荷，无法确认后续模块的具体功能。
2. 内存转储中可见服务端响应原文，但未检出 XOR 0x99 后的副本，因而未动态确认解码执行结果；执行路径由反汇编中的 recv→xor→call 证明。
3. 样本无数字签名、无 PDB 路径、无厂商命名，且动态窗口较短，家族归属无法确认，family 为不确定候选。
4. 运行期遥测记录的服务、证书与注册表变化可归因于分析设施，不作为样本行为依据。
5. 样本为无参数直接运行的 stage-1，未观察到命令行参数或互斥量等其他运行模式。

## 证据索引

<details>
<summary>展开 23 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:0e88431283` | 样本分诊 | 哈希/imphash/熵/加壳评分与导入面初判 |
| `ref:54350c95c1` | PE 结构解析 | PE64 头、节表、入口点与数据目录 |
| `ref:d6d081ae88` | 导入表解析 | 仅导入 KERNEL32!Sleep |
| `ref:61320d0caf` | 字符串提取 | 字符串与栈上构造片段 |
| `ref:61239df6c6` | disasm.function | 入口反汇编：DLL 名构造与哈希解析调用 |
| `ref:d68439b1b9` | disasm.function | 0x140001724 PEB 遍历+导出表哈希匹配解析器 |
| `ref:57f1c4b7c7` | disasm.function | 套接字/连接/HTTP 构造/文件检查/VirtualAlloc |
| `ref:77f77d4c4a` | disasm.function | recv + XOR 0x99 + call 缓冲区 |
| `ref:0b6a2a2a4d` | script | 复算哈希常量并匹配 11 个 API（kernel32/user32/ws2_32） |
| `ref:ddd3fecc41` | script | 系统 DLL 导出表匹配剩余 WSASocketA 与 _access |
| `ref:4c2474912a` | dyn.run | 仿真观察到三次 LoadLibraryA |
| `ref:ff9bef2cfb` | 动态分析平台 | 真实沙箱投放与产物收集 |
| `ref:1db917e997` | 动态分析平台 | watch 时间线与进程/转储记录 |
| `ref:9eeb169516` | 动态分析平台 | 网络捕获：进程 7596 请求 103.75.190[.]47:49152 与完整 GET 心跳 |
| `ref:784d08173f` | 动态分析平台 | 内存转储中的请求串与配置字段 |
| `ref:1f21f5c9d9` | 动态分析平台 | 内存转储中的服务端 HTTP 响应 |
| `ref:89e662aad9` | 动态分析平台 | 遥测差分：Run 键/服务/证书变化归因分析设施 |
| `ref:f137ebe517` | 动态分析平台 | 进程树：样本未派生任何子进程 |
| `ref:fd892f0958` | 动态分析平台 | 内存扫描未发现注入/挂钩植入 |
| `ref:694f70df20` | script | 调试目录与版本信息：无 PDB，编译时间戳 2023-10-26 |
| `c2_evidence:bc95c48a` | 连接证据提取 | 动态网络监控记录到 1 次到 103.75.190[.]47:49152 的连接尝试；未捕获完整会话 |
| `telemetry:bc95c48a` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 105 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:bc95c48a:7596` | 进程事件监控 | 短命进程事件：bc95c48ae63dad4a3d19364e7a96d21c0d39de90433053d751659c0cb5d63279.exe（pid 7596；MD5=5DE9B338994CCFD4BFE96610174E62BA,SHA256=BC95C48AE63DAD4A3D19364E7A96D21C0D39DE90433053D751659C0CB5D63279,IMPHASH=E82DD51B077167BE63C004BED23D0C1E） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
