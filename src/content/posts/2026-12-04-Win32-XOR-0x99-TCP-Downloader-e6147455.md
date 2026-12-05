---
title: "恶意样本分析：Win32/XOR-0x99 TCP Downloader（PE · exe · e6147455）"
listTitle: "Win32/XOR-0x99 TCP Downloader · e6147455"
published: 2026-12-04
draft: false
description: "恶意（置信度低）：Win32/XOR-0x99 TCP Downloader · downloader/loader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Win32/XOR-0x99 TCP Downloader", "downloader", "loader", "PE"]
family: "Win32/XOR-0x99 TCP Downloader"
behaviors: ["downloader", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Win32/XOR-0x99 TCP Downloader**（存疑） · 置信度 **低**
> 
> 反汇编显示程序通过 PEB 遍历与哈希解析 API，启动后连接硬编码地址 119.42.148[.]186:21，接收数据后逐字节 XOR 0x99，写入 PAGE_EXECUTE_READWRITE 内存并转入执行，属于典型的第二阶段载荷下载/加载行为。动态沙箱中该样本进程真实发起上述 TCP 连接，静态与动态证据一致。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Win32/XOR-0x99 TCP Downloader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | downloader · loader |
| 难度 | medium |
| 首次出现 | 2026-12-04 14:34:18 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">遍历PEB哈希解析API</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">运行时加载网络库</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">拼接C2地址与端口</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">发起TCP回连C2</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">套接字接收载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d` |
| MD5 | _未记录_ |
| 大小 | 3,584 字节（3.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | _未采集_ |
| 编译时间 | 2023-10-26 14:42:18 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.00（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 遍历PEB哈希解析API

`T1027` · 置信度 **高** · 静态

通过 fs:[0x30] 读取 PEB，遍历 Ldr 模块链，对模块名（大写归一）与导出名（原始字节）分别做 ror13 哈希并相加，与内置常量比较来定位 API，规避导入表暴露。

> **证据**：0x40145f FUN_40145f: mov eax, fs:[0x30] → Ldr → InLoadOrderModuleList；0x4013ba/0x401407 两段 ror13 哈希；lstrlenA/lstrcatA/lstrcpyA 在模块哈希 0x21d0939e 下与常量精确对应
> 
> **来源**：`ref:498e8001ad` · `ref:959e15beb7` · `ref:bf9cb89224` · `ref:d54a4cf638`

### 2. 运行时加载网络库

`T1129` · 置信度 **高** · 动态

程序导入表仅有 KERNEL32!Sleep，运行期再加载 user32.dll、ws2_32.dll、msvcrt.dll，随后才具备窗口格式化和套接字能力。

> **证据**：仿真记录 kernel32.LoadLibraryA("user32.dll") @0x401492；动态内存扫描 pid 6200 的模块表包含 ws2_32.dll、msvcrt.dll、user32.dll
> 
> **来源**：`ref:70a6412d2a` · `ref:4a6dbcc6e4` · `ref:7dc1d16b0d`

### 3. 拼接C2地址与端口

`T1027` · 置信度 **高** · 静态

用栈上立即数与格式串 "%s%s" 组合出 C2 地址 119.42.148[.]186，并把 sockaddr_in 的端口字段写成 0x1500（网络字节序 00 15，即 21）。

> **证据**：0x401151/0x40116b/0x401187: 立即数 0x2e393131('119.')、0x312e3234('42.1')、0x312e3834('48.1')、0x3638('86')；0x4012b4: push 0x1500 存入 [esp+0x8a]
> 
> **来源**：`ref:81a8313c1f` · `ref:d54a4cf638`

### 4. 发起TCP回连C2

`T1095` · 置信度 **高** · 动态

样本进程实际向 119.42.148[.]186:21 发起 TCP 连接，网络监控记录到该外联并由假网服务端接受会话；同时系统遥测记录到该进程对同一地址的 DNS 查询。

> **证据**：网络监控：e614…exe (pid 6200) requested TCP 119.42.148[.]186:21；随后 FTP session opened (connect)；系统事件遥测：pid 6200 Dns query QueryName=119.42.148[.]186
> 
> **来源**：`ref:7dc1d16b0d` · `ref:0a7a428ccb` · `ref:66a880d5fd`

### 5. 套接字接收载荷

`T1105` · 置信度 **中** · 静态

对已建立的套接字循环调用接收函数，缓冲区大小 0x64000，把收到的数据写入随后分配的可执行内存区域。

> **证据**：0x4012d3–0x40131e: call [esp+0xc0] 以 0x64000 为长度接收数据并循环；接收函数指针来自哈希解析表
> 
> **来源**：`ref:af70af83a1` · `ref:d54a4cf638`

### 6. XOR解密载荷

`T1140` · 置信度 **高** · 静态

对接收缓冲区逐字节执行 XOR 0x99 解密，循环长度为接收函数返回的字节数。

> **证据**：0x401327: xor byte ptr [esi], 0x99；0x40132f–0x40133b 按返回长度循环
> 
> **来源**：`ref:af70af83a1` · `ref:5d42d0e91f`

### 7. RWX内存执行载荷

`T1620` · 置信度 **高** · 静态

调用 VirtualAlloc(0, 0x1C9C380, MEM_COMMIT, PAGE_EXECUTE_READWRITE) 分配约 30MB 可读可写可执行内存，将解密后的数据写入并直接 call 执行。

> **证据**：0x4012b9: push 0x40; push 0x1000; push 0x1c9c380; call [esp+0xc0]；0x40135c call [pcStack_3ac]；0x401380 call pcVar4（分配区）
> 
> **来源**：`ref:af70af83a1` · `ref:5d42d0e91f`

### 8. 定时休眠重试连接

`T1497.003` · 置信度 **中** · 静态

在等待/重试路径中调用 Sleep(10000)，以 10 秒间隔循环，降低行为密度并等待网络条件。

> **证据**：0x401239: push 0x2710; call dword ptr [0x402000]（Sleep）；0x401231 附近循环回跳
> 
> **来源**：`ref:81a8313c1f`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::note
**已动态观测到连接**：样本实际向该目标发起 TCP 连接（短时间内多次重试）。
:::

:::caution
**真实服务器侧仍未验证**：上述连接/握手是与本地受控仿真服务完成的，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `119.42.148[.]186:21` | 21 | download | 动态 | 已观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `119.42.148[.]186` | 是 | 静态 |
| `c2_port` | `21` | 是 | 静态 |
| `transport` | `raw TCP (connect + recv)` | 是 | 静态 |
| `payload_xor_key` | `0x99` | 是 | 静态 |
| `recv_chunk_size` | `0x64000 (409600)` | 否 | 静态 |
| `alloc_size` | `0x1C9C380 (30000000)` | 是 | 静态 |
| `alloc_protection` | `PAGE_EXECUTE_READWRITE (0x40)` | 是 | 静态 |
| `api_resolution` | `PEB walk + ror13(module name) + ror13(export name) hash lookup` | 否 | 静态 |
| `runtime_dlls` | `user32.dll; ws2_32.dll; msvcrt.dll` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `119.42.148[.]186:21`（端口 21）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不可报为勒索/擦除/窃密：未发现文件加密、删除、凭据或浏览器数据访问行为。
- 不可断言已成功下载并执行第二段载荷：动态沙箱只记录到 TCP 连接，未获得服务端响应或下载数据，stage2 未取得。
- 不可断言存在持久化：动态遥测中未见该样本写注册表、创建服务/计划任务或落地文件。
- 不可断言所有哈希解析 API 的名称：除 lstrlenA/lstrcatA/lstrcpyA 可精确映射外，其余函数名按调用签名推断。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱仅记录到样本进程（pid 6200）发起 TCP 119.42.148[.]186:21 的连接与 DNS 查询，未获得完整请求/响应或下载数据；C2 的“下载”角色与载荷内容为静态推断，pending_dynamic_verify。
2. 载荷接收、XOR 0x99 解密与 RWX 执行链均由反汇编确认，但运行期间未收到有效服务端数据，未能动态复现完整解密执行过程。
3. API 通过 PEB 遍历与“模块名/导出名”组合哈希动态解析；除 lstrlenA/lstrcatA/lstrcpyA 可精确映射外，其余函数名依据调用签名与参数推断，存在不确定性。
4. 系统事件遥测未显示该样本的注册表、服务、计划任务或文件写入；不排除在收到有效载荷后产生后续行为。
5. 未取得 stage2，无法评估最终载荷的功能与危害。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:aeb64c4e63` | 样本分诊 | sha256/imphash/节熵/导入面分诊：3584 字节、单导入 Sleep、.text 熵 6.001 |
| `ref:c04f7dda6d` | PE 结构解析 | PE 结构：I386、GUI 子系统、3 节、EP RVA 0x1000、导入目录 RVA 0x2114 |
| `ref:4c295adf06` | 导入表解析 | 导入表仅 KERNEL32.dll!Sleep，imphash e82dd51b077167be63c004bed23d0c1e |
| `ref:3ab6c33393` | 字符串提取 | 字符串面仅有 user/ws2_/msvc 碎片与 Sleep/KERNEL32.dll，无明文 C2 |
| `ref:81a8313c1f` | disasm.function | 入口 0x401000 反汇编：字符串拼接、WSAStartup/socket/connect、Sleep(10000) 重试 |
| `ref:959e15beb7` | unpack.antidebug | 静态识别 PEB 访问 fs:[0x30] @ RVA 0x136f |
| `ref:5d42d0e91f` | decompile.function | 入口伪代码：VirtualAlloc(0,0x1c9c380,0x1000,0x40)、XOR 0x99、call 分配区 |
| `ref:498e8001ad` | decompile.function | FUN_00401369 伪代码：模块名大写 ror13 + 导出名 ror13 组合哈希解析 API |
| `ref:bf9cb89224` | disasm.bytes | 0x40145f 起完整 API 解析代码与 18 个哈希常量 |
| `ref:70a6412d2a` | dyn.run | 仿真记录 kernel32.LoadLibraryA("user32.dll") @0x401492 |
| `ref:7dc1d16b0d` | 动态分析平台 | 真实动态观测：样本 pid 6200 启动并进入网络行为；时间线/内存转储/网络日志打包 |
| `ref:4a6dbcc6e4` | sandbox.artifacts | pid 6200 内存扫描模块表含 user32/ws2_32/msvcrt；可疑注入计数 0 |
| `ref:0a7a428ccb` | sandbox.netlog | 网络监控：e614…exe (6200) requested TCP 119.42.148[.]186:21，随后 FTP 会话建立 |
| `ref:66a880d5fd` | sandbox.telemetry | 系统事件遥测：pid 6200 发起 Dns query 119.42.148[.]186；其余注册表/服务事件均来自分析设施 |
| `ref:d54a4cf638` | evidence.record | 脚本核对：C2 字符串拼接、端口 21、XOR 0x99、0x64000 接收缓冲、30MB RWX、组合哈希映射 lstr* |
| `c2_evidence:e6147455` | 连接证据提取 | 动态网络监控记录到 1 次到 119.42.148[.]186:21 的连接尝试；未捕获完整会话 |
| `telemetry:e6147455` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 118 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:e6147455:6200` | 进程事件监控 | 短命进程事件：e614745567517accfc45cf94938f9d240aecd308e278f97d7255995356d1cd0d.exe（pid 6200；MD5=9E49F7B5678A902DB5403F7088479457,SHA256=E614745567517ACCFC45CF94938F9D240AECD308E278F97D7255995356D1CD0D,IMPHASH=E82DD51B077167BE63C004BED23D0C1E） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
