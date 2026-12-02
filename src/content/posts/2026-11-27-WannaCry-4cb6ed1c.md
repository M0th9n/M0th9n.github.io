---
title: "恶意样本分析：WannaCry（PE · dll · 4cb6ed1c）"
published: 2026-11-27
draft: false
description: "恶意（置信度高）：WannaCry · dropper/ransomware · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["WannaCry","dropper","ransomware","PE"]
listTitle: "WannaCry · 4cb6ed1c"
family: "WannaCry"
behaviors: ["dropper","ransomware"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **WannaCry** · 置信度 **高**
> 
> 别名：WanaCrypt0r 2.0、WanaCrypt、WCry、WannaCrypt、WCrypt
> 
> 该 DLL 导出 PlayGame，运行后把资源 W(type 101, 5.2MB) 中的可执行体按 "C:\%s\%s"→"C:\WINDOWS\mssecsvc.exe" 落盘并立即 CreateProcessA 执行（静态反编译/反汇编确认）。取出的内嵌载荷在隔离沙箱中真实运行：安装自启动服务 "Microsoft Security Center (2.0) Service"（服务键 mssecsvc2.0，ImagePath 指向自身 -m security），把 C:\Windows\tasksche.exe 写入磁盘并以 "C:\WINDOWS\tasksche.exe /i" 拉起；其资源内含 28 种语言的勒索提示 .wnry、s.wnry 加密归档与 WNACRY! 标记。综合为 WannaCry 家族的投放/加载组件，破坏性与勒索意图明确。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **WannaCry** · 别名 WanaCrypt0r 2.0、WanaCrypt、WCry、WannaCrypt、WCrypt |
| 置信度 | **高** |
| 行为类 | dropper · ransomware |
| 难度 | medium |
| 首次出现 | 2026-11-27 05:18:06 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/4cb6ed1cec23d867519052a90c1518f96bffa6ce1a7dd2f418dd90e51de615e0/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">释放内嵌勒索载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">启动释放的载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">安装伪装安全服务</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">以服务模式自我重启</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">落盘并拉起 tasksche</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `4cb6ed1cec23d867519052a90c1518f96bffa6ce1a7dd2f418dd90e51de615e0` |
| MD5 | _未记录_ |
| 大小 | 5,267,459 字节（5.0 MB） |
| 类型 | PE · `dll` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 释放内嵌勒索载荷

`T1027` · 置信度 **高** · 静态

导出函数 PlayGame 先用 sprintf 拼出 "C:\WINDOWS\mssecsvc.exe"，再 FindResourceA(type 101, name "W")/LoadResource/LockResource/SizeofResource 取出内嵌 5.2MB 可执行体，以 GENERIC_WRITE 创建文件后 WriteFile 写入并 CloseHandle。

> **证据**：0x10001114 PlayGame→sprintf("C:\\%s\\%s","WINDOWS","mssecsvc.exe")；0x10001134 FindResourceA / 0x1000114D LoadResource / 0x1000115C LockResource / 0x10001173 CreateFileA / 0x1000118E WriteFile；资源目录 /W/101/1033 rva 0x4060 size 5242880
> 
> **来源**：`ref:0d1e7e4bd5` · `ref:9c7efb438e` · `ref:8e3475edd8` · `ref:aecdc6638a` · `ref:c55813a323` · `ref:d01f76c60a` · `ev-000014`

### 2. 启动释放的载荷

`T1106` · 置信度 **高** · 静态

落盘成功后在同一导出函数内调用 CreateProcessA 启动 C:\WINDOWS\mssecsvc.exe，STARTUPINFO 设为 0x44 字节、dwFlags=1（STARTF_USESHOWWINDOW）、wShowWindow=0，创建标志 0x08000000（CREATE_NO_WINDOW），实现无窗口执行。

> **证据**：0x100011B1 call [0x1000201c]=CreateProcessA；0x100010C8 mov dword [ebp-0x54],0x44；0x100010DA push 0x8000000；0x100010E4 mov dword [ebp-0x28],0x81
> 
> **来源**：`ref:7fe36078eb` · `ref:f103118146` · `ref:8e3475edd8`

### 3. 安装伪装安全服务

`T1543.003` · 置信度 **高** · 动态

内嵌载荷运行后通过 OpenSCManagerA/CreateServiceA 在 HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0 创建服务，显示名 "Microsoft Security Center (2.0) Service"，ImagePath 为 "<自身> -m security"，Start=2（自动启动），账户 LocalSystem；系统日志记录服务安装事件 7045。

> **证据**：动态事件 7045 + 注册表写入 HKLM\System\CurrentControlSet\Services\mssecsvc2.0\ImagePath="...\<sample>.exe -m security"、\Start=DWORD(0x00000002)；静态导入 OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA（iat_rva 0x9ff0-0xa018 区间）
> 
> **来源**：`ref:7d3653f369` · `ref:524916fcf8` · `ref:a35d18e51b` · `ref:27de7a14ed` · `ref:2105328947`

### 4. 以服务模式自我重启

`T1543.003` · 置信度 **高** · 动态

服务控制器以 "<自身> -m security" 拉起同一可执行体（父进程 services.exe），命令行携带 -m security 走服务分支；本次分析窗口内该进程被服务管理器重复拉起 3 次，并伴随异常退出（WER 报告）。

> **证据**：动态进程事件：Image=<sample>.exe，CommandLine="... -m security"，ParentImage=C:\Windows\System32\services.exe；同一镜像在窗口内出现 4 个 PID（1360 首次、5000/5916/6072 服务拉起）
> 
> **来源**：`ref:415a2e7f3e` · `ref:7d3653f369` · `ref:2105328947`

### 5. 落盘并拉起 tasksche

`T1106` · 置信度 **高** · 动态

内嵌载荷在 C:\Windows\tasksche.exe 写入文件（创建者即样本 PID 1360），随后以 "C:\WINDOWS\tasksche.exe /i" 创建子进程（完整路径大小写混用，/i 为安装式参数），进入勒索组件部署阶段。

> **证据**：动态事件：File created TargetFilename=C:\Windows\tasksche.exe（Image=<sample>.exe, PID 1360）；Process Create Image=C:\Windows\tasksche.exe CommandLine="C:\WINDOWS\tasksche.exe /i" IntegrityLevel=High
> 
> **来源**：`ref:415a2e7f3e` · `ref:7d3653f369` · `ref:adcce7a91b`

### 6. 内置加密压缩包

`T1027` · 置信度 **高** · 静态

内嵌载荷的 .rsrc 中存放一个 ZipCrypto 加密归档，条目为 b.wnry、c.wnry、msg/m_*.wnry（28 种语言）、r.wnry、s.wnry；同区段存在口令字符串 WNcry@2ol7 与勒索标记 WANACRY!，用于落地勒索界面与文件加密组件。

> **证据**：0x312fc "mssecsvc2.0"；0x415d0 "WNcry@2ol7"；0x40c20 "WANACRY!"；zip 本地文件头链 0x42194(b.wnry)…0x860fc(s.wnry)，flags=0x1 method=8
> 
> **来源**：`ref:adcce7a91b` · `ref:f2ce21e695` · `ref:8b9c7589d3` · `ev-000015`

### 7. 预置多语言勒索文案

`T1486` · 置信度 **中** · 静态

加密归档内含 28 种语言的勒索提示文件（msg/m_bulgarian.wnry … msg/m_vietnamese.wnry）及 b.wnry（1.44MB 位图）、c.wnry（780 字节配置）、r.wnry（勒索说明模板），说明其面向全球投递并准备展示勒索界面。

> **证据**：zip 条目 csz/usz：b.wnry 14164/1440054、c.wnry 177/780、r.wnry 484/864、s.wnry 3009375/3038286；28 条 msg/m_*.wnry
> 
> **来源**：`ref:8b9c7589d3` · `ev-000015`

### 8. 内置 SMB 传播代码痕迹

`T1210` · 置信度 **中** · 静态

内嵌载荷中存在 SMB 会话协商/管道相关字符串（PC NETWORK PROGRAM 1.0、LANMAN2.1、NT LM 0.12、\\%s\IPC$、\PIPE\、__TREEID__PLACEHOLDER__），并导入原始套接字与网卡信息 API，具备内网 SMB 横向传播能力；本次窗口未观测到 445 端口流量。

> **证据**：字符串 0x312b8 "\\%s\IPC$"、0x2e53b "\PIPE\"、0x2e41d "NT LM 0.12"；导入 WS2_32 原始套接字(ordinal 23/4/19/16/3/115) 与 iphlpapi GetAdaptersInfo
> 
> **来源**：`ref:2105328947` · `ref:27de7a14ed` · `ref:95a32a7e15`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

**落地路径**

- `C:\WINDOWS\mssecsvc.exe`
- `C:\WINDOWS\tasksche.exe`
- `C:\%s\qeriuwjhrf`

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0\ImagePath`
- `HKLM\SYSTEM\CurrentControlSet\Services\mssecsvc2.0\Start`

**服务**

- `mssecsvc2.0（显示名 Microsoft Security Center (2.0) Service，自动启动，LocalSystem）`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `service_name` | `mssecsvc2.0` | 是 | 动态 |
| `service_display_name` | `Microsoft Security Center (2.0) Service` | 是 | 动态 |
| `service_image_path` | `<sample>.exe -m security` | 是 | 动态 |
| `dropped_payload_path` | `C:\WINDOWS\mssecsvc.exe` | 是 | 静态 |
| `stage2_path` | `C:\WINDOWS\tasksche.exe (命令行 /i)` | 是 | 动态 |
| `marker_file` | `C:\%s\qeriuwjhrf` | 否 | 静态 |
| `zip_password` | `WNcry@2ol7` | 否 | 静态 |
| `encryption_algo` | `载荷使用系统加密 API（CryptAcquireContextA/CryptGenRandom）生成密钥；具体文件加密算法位于内层加密归档中，未解密确认` | 否 | 静态 |
| `killswitch_url` | `-` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为导入 ADVAPI32 的 CryptAcquireContextA/CryptGenRandom 就断言本 DLL 自己加密用户文件：文件加密由它释放并拉起的 tasksche/勒索组件完成，本样本只负责投放与执行。
- 不要把 SMB 相关字符串直接当成已发生的横向移动：本次窗口未观测到 445 端口流量或漏洞利用成功。
- 不要把网络监控中出现的 Windows Update/Edge 等系统流量当作样本 C2，样本进程未发起任何外联会话。
- 不要声称发现 C2 域名或 kill-switch URL：本样本中未找到明文 URL/域名，运行期也无样本发起的请求。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本本体为 DLL，沙箱中以独立进程投放未产生任何进程（未观测到 mssecsvc.exe 的落盘动作），该步骤仅有静态反编译证据；动态行为来自在隔离沙箱中执行由该 DLL 资源取出的 mssecsvc.exe。
2. 内层加密归档未解密（外层归档口令不是 WNcry@2ol7，该口令用于内层 s.wnry），因此 .WNCRY 文件加密、Tor 支付页、.wnry 配置内容均未确证，仅为静态资源清单。
3. 本样本中未找到明文 kill-switch 域名/URL，也未观测到样本进程的外联请求；是否存在被移除或编码的域名无法确认。
4. 动态窗口内 4 个 mssecsvc 进程均异常退出（WER 报告），tasksche.exe 未产生子进程，勒索加密在窗口内未完成，因此没有观测到勒索说明落地或文件被加密。
5. SMB 横向传播仅见静态字符串与相关导入，未观测到实际 445 连接或漏洞利用流量。

## 证据索引

<details>
<summary>展开 30 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:b9f2e37317` | 样本分诊 | sha256/imphash/节表与熵：5 节、.rsrc 5.24MB(熵 6.43)、packing.score=0、导出 1 个 |
| `ref:e12fec4fd8` | PE 结构解析 | PE32 i386 DLL，ImageBase 0x10000000，RESOURCE 目录 rva 0x4000 size 0x500060，入口 rva 0x11E9 |
| `ref:aecdc6638a` | pe.exports | dll_name=launcher.dll，唯一导出 PlayGame @ rva 0x1114 |
| `ref:f103118146` | 导入表解析 | 仅 KERNEL32/MSVCRT：FindResourceA/LoadResource/LockResource/SizeofResource/CreateFileA/WriteFile/CreateProcessA/sprintf |
| `ref:0d1e7e4bd5` | disasm.function | PlayGame 反汇编：sprintf 拼路径→0x1016 落盘→0x10AB CreateProcess |
| `ref:8e3475edd8` | decompile.function | Ghidra 伪代码：PlayGame 调 sprintf("C:\\%s\\%s","WINDOWS","mssecsvc.exe") 后顺序调用两个子函数 |
| `ref:9c7efb438e` | disasm.function | 0x1016：FindResourceA/LoadResource/LockResource/SizeofResource/CreateFileA(0x40000000)/WriteFile/CloseHandle |
| `ref:7fe36078eb` | disasm.function | 0x10AB：构造 STARTUPINFO(0x44, flags=1, show=0) 与 0x08000000 后 CreateProcessA |
| `ref:d01f76c60a` | 字符串提取 | 字符串命中 "C:\\%s\\%s"、"WINDOWS"、"mssecsvc.exe"、launcher.dll/PlayGame |
| `ref:c55813a323` | 脚本(资源目录解析) | DLL 资源目录仅 /W/101/1033，rva 0x4060 size 5242880 |
| `ref:8ebbfdec63` | 脚本(载荷提取) | 取出内嵌 PE 为 stage1_mssecsvc.exe，sha256=5176465e…69e954 |
| `ev-000014` | evidence.record | 载荷提取结果登记（自述） |
| `ref:d5cd9e5f05` | PE 结构解析 | 内嵌载荷 PE32 i386，入口 0x9A16，.rsrc 3.5MB 可写可执行，导入 7 个 DLL |
| `ref:27de7a14ed` | 导入表解析 | 内嵌载荷导入 ADVAPI32 服务 API、CryptGenRandom/CryptAcquireContextA、WININET、WS2_32 原始套接字、iphlpapi |
| `ref:adcce7a91b` | 脚本(字符串检索) | 命中 mssecsvc2.0、tasksche.exe、TaskStart、icacls、attrib +h、WNcry@2ol7、WANACRY! |
| `ref:2105328947` | 脚本(字符串检索) | 命中服务显示名、-m security、C:\%s\qeriuwjhrf、IPC$/PIPE/NT LM 0.12 等 SMB 串 |
| `ref:f2ce21e695` | 脚本(资源/zip 解析) | R/1831/1033 rva 0x3100a4 size 3514368；本地文件头链给出 b.wnry…s.wnry |
| `ref:8b9c7589d3` | 脚本(zip 条目遍历) | 29 个本地文件头，全部 flags=0x1 method=8（ZipCrypto+deflate） |
| `ev-000015` | evidence.record | zip 条目与关键字符串登记（自述） |
| `ref:ed7eb1bf6d` | dyn.run | 仿真仅执行 DllMain 初始化（malloc/_initterm），未触发导出函数 |
| `ref:8b74dc7ebc` | 动态分析平台 | DLL 单独投放：0 个候选进程，无落盘，已回滚 |
| `ref:7d3653f369` | 动态分析平台 | 内嵌载荷投放：1 个候选进程、2 个内存转储、时间线完整 |
| `ref:18b2854db8` | 脚本(产物清单) | 动态产物包含时间线、网络监控日志、遥测、内存转储 |
| `ref:524916fcf8` | 脚本(遥测解析) | 服务表出现 mssecsvc2.0（ImagePath=-m security, Start=2）；事件 7045 记录服务安装 |
| `ref:a35d18e51b` | 脚本(遥测解析) | 注册表写入 Services\mssecsvc2.0\ImagePath 与 \Start；tasksche.exe 进程与文件创建事件 |
| `ref:415a2e7f3e` | 脚本(遥测解析) | 进程时间线：sample→services.exe 拉起 -m security（3 次）→C:\WINDOWS\tasksche.exe /i |
| `ref:95a32a7e15` | 脚本(网络监控解析) | 窗口内仅系统更新/Edge 域名，无样本进程发起的 DNS/TCP |
| `ref:dac409fe98` | 脚本(产物读取) | 时间线首次进程、内存转储摘要与网络监控日志读取 |
| `ref:8e6b770b73` | 脚本(遥测结构) | 遥测含 Run 键、服务、证书、事件集合，可用于差分确认注册表/服务改动 |
| `telemetry:4cb6ed1c` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 93 条；已过滤工具/系统噪声 22 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
