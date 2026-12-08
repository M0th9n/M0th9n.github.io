---
title: "恶意样本分析：Cobalt Strike Beacon（PE · exe · 8717141d）"
listTitle: "Cobalt Strike Beacon · 8717141d"
published: 2026-12-07
draft: false
description: "恶意（置信度高）：Cobalt Strike Beacon · implant/backdoor · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["Cobalt Strike Beacon", "implant", "backdoor", "PE"]
family: "Cobalt Strike Beacon"
behaviors: ["implant", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Cobalt Strike Beacon** · 置信度 **高**
> 
> 别名：Cobalt Strike、CS Beacon、Beacon、CobaltStrike
> 
> 该文件是带自实现反射加载器的 64 位 DLL（导出名 server.dll，唯一导出为序号 1），反编译该导出可见完整的 ReflectiveLoader 逻辑：遍历 PEB 模块链表、用 ROR13 哈希定位 kernel32/ntdll 的 LoadLibraryA/GetProcAddress、按节映射镜像、处理重定位与 IAT 后跳转入口。文件内置 Cobalt Strike 风格的 HTTPS 回连地址、Chrome/58 默认 User-Agent、dns:// 请求模板与 base32 字母表，并导入进程注入、令牌窃取、CryptoAPI 会话加密等能力。综合判定为恶意后门/植入体，而非通用打包器或普通工具。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Cobalt Strike Beacon** · 别名 Cobalt Strike、CS Beacon、Beacon、CobaltStrike |
| 置信度 | **高** |
| 行为类 | implant · backdoor |
| 难度 | medium |
| 首次出现 | 2026-12-06 19:50:52 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/8717141d03b4be2b7124f3c4f5d8b17a2d08973217d0982569febfe0d0922eed/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">反射加载自身</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">HTTPS 信标回连</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">DNS 隐蔽信道</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">SMB 命名管道通联</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1021.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">注入远程进程</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `8717141d03b4be2b7124f3c4f5d8b17a2d08973217d0982569febfe0d0922eed` |
| MD5 | _未记录_ |
| 大小 | 294,912 字节（288.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `e0c6330275987a3a8a4a08496229f1da` |
| TLSH | `T11F54D647F2BA20E9D8B6C1395697722BBAB2B4564774DB8BC304564F1F32BE0A53D304` |
| 编译时间 | 2026-01-18 04:41:24 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 5.87（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据，且全部静态可得。

### 1. 反射加载自身

`T1620` · 置信度 **高** · 静态

唯一导出（序号 1，RVA 0x00A28C）是自实现 ReflectiveLoader：向后搜索 MZ/PE 头、遍历 PEB InLoadOrderModuleList，用 ROR13 哈希定位 kernel32.dll(0x6A4ABC5B)/ntdll.dll(0x3CFA685D) 及 LoadLibraryA(0xEC0E4E8E)/GetProcAddress(0x7C0DFCAA)，随后映射节、修复重定位、按哈希重建 IAT 并调用映像入口，实现不落地的反射加载。

> **证据**：0x18000A28C 反编译：PEB+0x18→+0x20 模块遍历；哈希 0x6A4ABC5B/0x3CFA685D/0xEC0E4E8E/0x7C0DFCAA；结尾 (*entry)(0,1)；导出表 dll_name=server.dll ordinal 1 rva 41612
> 
> **来源**：`ref:05b331251f` · `ref:af54fd6c5a` · `ref:063978d259`

### 2. HTTPS 信标回连

`T1071.001` · 置信度 **高** · 静态

从内置配置读取 hxxps://172.232.226[.]103:36169/VVfHxMEc/.../ 作为回连地址，通过 WinINet/WinHTTP 的 InternetOpenW/HttpSendRequestW 与 WinHttpConnect/WinHttpSendRequest 发 HTTP(S) 信标；User-Agent 固定为 Chrome/58.0.3029.110。

> **证据**：附加数据区 0x47630 UTF-16 C2 URL；0x47C3C UTF-16 User-Agent；导入 WININET(HttpSendRequestW iat 234784/InternetReadFile 234808) 与 WINHTTP(WinHttpConnect 234736/WinHttpSendRequest 234688)
> 
> **来源**：`ref:66acc957c2` · `ref:f73cef4497` · `ref:0eeb2957ac`

### 3. DNS 隐蔽信道

`T1071.004` · 置信度 **高** · 静态

内置 dns://%s?ns=%s&sid=%s&req=%d&cli=%s& 请求模板、base32 字母表及 %03u.%u.tx.、7812.reg0. 编码格式，可把任务与回传数据编码进 DNS 查询/TXT 记录；代码在 RVA 0x12C09 处引用该模板拼装查询串，并通过 DNSAPI 的 DnsQuery_W/DnsFree 解析。

> **证据**：UTF-16 0x38770 dns:// 模板、0x38690 base32、0x38710 %03u.%u.tx.、0x38728 7812.reg0.；xref RVA 0x12C09 lea r8,[rip+0x26F60] 指向 0x39B70；导入 DnsQuery_W iat 233680/DnsFree 233672
> 
> **来源**：`ref:66acc957c2` · `ref:14975f7f2f` · `ref:f73cef4497`

### 4. SMB 命名管道通联

`T1021.002` · 置信度 **高** · 静态

使用 \\%s\pipe\%s 构造远端命名管道路径，并配合 CreateNamedPipeW/ConnectNamedPipe/PeekNamedPipe/SetNamedPipeHandleState 实现点对点命名管道通道（可用于 SMB 信标或横向通联）。

> **证据**：UTF-16 0x38650 \\%s\pipe\%s；xref RVA 0x10EF8 lea rcx,[rip+0x28B51]；导入 CreateNamedPipeW 234304/ConnectNamedPipe 234240/PeekNamedPipe 234288
> 
> **来源**：`ref:66acc957c2` · `ref:dd5b6babe7` · `ref:f73cef4497`

### 5. 注入远程进程

`T1055` · 置信度 **高** · 静态

组合 VirtualAllocEx/WriteProcessMemory/VirtualProtectEx/CreateRemoteThread，并可经 ntdll 的 RtlCreateUserThread/NtQueueApcThread 执行远程代码；同时用 CreateToolhelp32Snapshot+Thread32First/Next+OpenThread+SuspendThread/ResumeThread 枚举并控制目标线程，属于典型进程注入与线程劫持能力。

> **证据**：IAT VirtualAllocEx@234072、WriteProcessMemory@234120、VirtualProtectEx@234080、CreateRemoteThread@234104、OpenThread@233952、SuspendThread@233968；.rdata 0x385A0 RtlCreateUserThread、0x38310 NtQueueApcThread
> 
> **来源**：`ref:f73cef4497` · `ref:7de6676239`

### 6. 窃取并模拟令牌

`T1134.001` · 置信度 **高** · 静态

通过 OpenProcessToken/OpenThreadToken/DuplicateHandle 获取并复制进程/线程令牌，再以 ImpersonateLoggedOnUser 模拟登录用户；同时用 AdjustTokenPrivileges+LookupPrivilegeValueW 启用 SeDebugPrivilege/SeSecurityPrivilege 以扩大操作权限。

> **证据**：ADVAPI32 ImpersonateLoggedOnUser iat 233624、OpenProcessToken 233480、OpenThreadToken 233488、AdjustTokenPrivileges 233568；UTF-16 SeDebugPrivilege 0x382C8、eSeSecurityPrivilege 0x385D6；xref RVA 0x2B16
> 
> **来源**：`ref:f73cef4497` · `ref:66acc957c2` · `ref:dd5b6babe7`

### 7. CLR 内存执行程序集

`T1055` · 置信度 **中** · 静态

显式引用 mscoree.dll 并具备 CLR 加载相关代码路径，可配合进程注入在内存中加载执行 .NET 程序集（execute-assembly 风格），避免向磁盘落地托管模块。

> **证据**：UTF-16 mscoree.dll 0x38FD8；xref RVA 0x2B2B9（lea rdx,[rip+0xF118]）指向该字符串
> 
> **来源**：`ref:66acc957c2` · `ref:dd5b6babe7`

### 8. 滥用工作线程工厂

`T1055` · 置信度 **中** · 静态

在代码中动态解析 ntdll 的 TpWorkerFactory 对象类型，并结合导入的 NtQueryInformationWorkerFactory/NtSetInformationWorkerFactory 以及 IoCompletion 对象名，具备通过工作线程工厂/完成端口执行代码或注入的技术路径。

> **证据**：UTF-16 TpWorkerFactory 0x38E70、IoCompletion 0x38E50；RVA 0x278B9 lea rdx,[rip+0x129F0]=0x3A270 后 call [GetProcAddress]；.rdata 0x38E00/0x38E20 导入 NtQuery/SetInformationWorkerFactory
> 
> **来源**：`ref:66acc957c2` · `ref:5ea1da491e` · `ref:7de6676239`

### 9. 加密会话回传

`T1573.002` · 置信度 **中** · 静态

调用 CryptoAPI（CryptAcquireContextW/CryptImportKey/CryptGenRandom/CryptEncrypt/CryptDecrypt/CryptDuplicateKey）并使用 Microsoft Enhanced RSA and AES Cryptographic Provider，配合 CRYPT32 的公钥导入/证书属性接口，对信标会话与回传数据做非对称+对称加密。

> **证据**：UTF-16 provider 0x38420；ADVAPI32 CryptImportKey iat 233472、CryptEncrypt 233560、CryptDecrypt 233552、CryptGenRandom 233576；CRYPT32 CryptImportPublicKeyInfo 233656/CertGetCertificateContextProperty 233640
> 
> **来源**：`ref:66acc957c2` · `ref:f73cef4497`

### 10. 侦查主机信息

`T1082` · 置信度 **高** · 静态

通过 GetComputerNameW/GetVolumeInformationW/GetSystemTime/GetVersionExW/IsWow64Process 采集主机名、卷序列号、系统版本与位数等指纹，供信标注册与后续任务决策使用。

> **证据**：KERNEL32 GetComputerNameW iat 234192、GetVolumeInformationW 234184、GetSystemTime 234128、GetVersionExW 234008、IsWow64Process 234424
> 
> **来源**：`ref:f73cef4497`

### 11. 反调试与环境探测

`T1622` · 置信度 **中** · 静态

导入 IsDebuggerPresent 并用 OutputDebugStringW 构造异常式检测，代码中存在直接读取 PEB（x64 gs:[0x60]）与 cpuid 指令，用于判断是否处于调试器/虚拟机环境。

> **证据**：静态反调试：IsDebuggerPresent 导入；PEB x64 访问 code rva 41834(0xA36A)；cpuid code rva 178882(0x2BAC2)
> 
> **来源**：`ref:999470af1e` · `ref:f73cef4497`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://172.232.226[.]103:36169/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/` | 36169 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `172.232.226[.]103:36169` | 是 | 静态 |
| `c2_uri` | `/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/` | 是 | 静态 |
| `transport` | `HTTPS(WinINet/WinHTTP) + DNS(dns://) + SMB 命名管道(\\%s\pipe\%s)` | 是 | 静态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36` | 否 | 静态 |
| `dns_request_template` | `dns://%s?ns=%s&sid=%s&req=%d&cli=%s&` | 否 | 静态 |
| `dns_encoding` | `base32 字母表 abcdefghijklmnopqrstuvwxyz234567；编码串 %03u.%u.tx. 与 7812.reg0.` | 否 | 静态 |
| `pipe_path_template` | `\\%s\pipe\%s` | 否 | 静态 |
| `encryption_algo` | `CryptoAPI 会话密钥加密（Microsoft Enhanced RSA and AES Cryptographic Provider；CryptImportKey/CryptGenRandom/CryptEncrypt/CryptDecrypt）` | 否 | 静态 |
| `beacon_params` | `附加配置区 0x47A30 处 u32 0x12C(300)/0xE10(3600)/0x0A(10)，语义未确认（疑似休眠/重试参数）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://172.232.226[.]103:36169/VVfHxMEc/tehh8wmNHj816jToXudhqwQ0j9ZaImRgJfgaMQ5mkImtifvcJIJvLqOCGFO55i4s5MK7QHhwgHNJ_JU_A5hAf67/`（端口 36169）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭导入 VirtualAllocEx/CreateRemoteThread/WriteProcessMemory 就断言已在真实主机完成进程注入；本次运行窗口内未观测到任何注入或子进程。
- 不能把该文件当作可双击运行的 EXE；它是仅含序号 1 反射加载器导出的 DLL，需宿主/加载器，沙箱自动引爆未产生进程。
- 不能把网络监控日志中的 ctldl[.]windowsupdate[.]com / Microsoft-CryptoAPI 流量归因于样本；这些来自系统进程的更新流量。
- 不能声称 C2 已在运行中连通或配置已动态解密；C2/模板来自附加数据区的明文静态配置，未取得任何成功会话，应标 static 且 pending_dynamic_verify。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 样本为需宿主或反射加载器加载的 DLL，且无供 rundll32 使用的具名导出；动态沙箱分析窗口内候选进程数为 0，未观测到任何恶意运行时行为，reproduced=false。
2. C2 URL、User-Agent 与 DNS/SMB 模板位于 PE 声明节区之外的附加数据区（0x47600 起，声明 raw 结束于 0x44E00），常规映像映射不会加载该区域；因此配置仅作静态恢复，recoverability=static 且 pending_dynamic_verify=true。
3. DNS 信道具体域名、SMB 管道名、互斥体、注册表/服务/计划任务等宿主持久化项未从静态配置中恢复，未观测到相应写入行为。
4. 仿真执行仅到达 CRT/DllMain 初始化阶段（约 157 次 API 调用，无网络/文件/注册表事件），不能作为恶意行为动态证据。
5. 附加配置区 0x47A30 的数值 0x12C/0xE10/0x0A 语义无法从静态字节唯一确定，仅有疑似休眠/重试参数的推断。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c01358fa24` | 样本分诊 | 哈希/imphash/Rich/逐段熵与加壳评分(packing.score=0) |
| `ref:063978d259` | PE 结构解析 | PE32+ AMD64 DLL，5 节，入口 RVA 0x2B004，SizeOfImage 0x4F000 |
| `ref:af54fd6c5a` | pe.exports | dll_name=server.dll，唯一导出序号 1，RVA 41612 |
| `ref:f73cef4497` | 导入表解析 | 9 个 DLL/187 个导入：网络、注入、令牌、CryptoAPI、命名管道、DNS |
| `ref:05b331251f` | decompile.ghidra | 反编译 0x18000A28C：ReflectiveLoader(PEB 遍历/ROR13 哈希/映射/重定位/IAT/入口调用) |
| `ref:66acc957c2` | custom.strings | UTF-16 字符串提取：C2 URL、Chrome/58 UA、dns:// 模板、base32、管道模板、TpWorkerFactory/mscoree 等 |
| `ref:7de6676239` | custom.strings | .rdata ASCII 字符串：\\%s\pipe\%s、PACKET TRANSMIT/RECEIVE、ntdll 注入相关 API 名 |
| `ref:0eeb2957ac` | custom.hexdump | 附加数据区 0x47600-0x48000：配置 URL/UA/数值参数与导入片段 |
| `ref:dd5b6babe7` | custom.xref | 在 .text 中定位字符串引用的 RVA：DNS 模板 0x12C09、管道 0x10EF8、TpWorkerFactory 0x278B9、mscoree 0x2B2B9 |
| `ref:14975f7f2f` | disasm | 0x12BF0 起反汇编：引用 dns:// 模板并拼装查询串 |
| `ref:5ea1da491e` | disasm | 0x27830 起反汇编：解析 TpWorkerFactory 并调用 GetProcAddress |
| `ref:999470af1e` | unpack.antidebug | 静态反调试：IsDebuggerPresent/OutputDebugString/PEB x64/cpuid |
| `ref:6ee66b8337` | dyn.run | Speakeasy 仿真仅到 CRT/DllMain 初始化，无网络/文件/注册表事件 |
| `ref:3b1a30bc06` | 动态分析平台 | 动态沙箱引爆：候选进程 0、转储 0、时间线 events 为空，已回滚 |
| `ref:49559adae2` | sandbox.live | 运行日志显示仅有系统 windowsupdate 流量，样本未产生进程 |
| `telemetry:8717141d` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 109 条；已过滤工具/系统噪声 24 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
