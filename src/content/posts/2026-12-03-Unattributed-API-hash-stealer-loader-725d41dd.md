---
title: "恶意样本分析：Unattributed API-hash stealer/loader（PE · exe · 725d41dd）"
listTitle: "stealer/loader/injector · 725d41dd"
published: 2026-12-03
draft: false
description: "恶意（置信度低）：Unattributed API-hash stealer/loader · stealer/loader/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["stealer", "loader", "injector", "PE"]
behaviors: ["stealer", "loader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed API-hash stealer/loader**（存疑） · 置信度 **低**
> 
> 别名：API-hash infostealer loader
> 
> 样本为 PE32+ x64，导入表与重定位均为空，入口位于 .text，启动前执行 rdtsc、cpuid 与 PEB(gs:[0x60]) 访问等反分析检查；运行期用自定义导出名哈希手工解析系统 API，静态反编译与哈希全量比对确认其具备 WinHTTP 通信、浏览器 SQLite 读取、DPAPI 解密、GDI/GDI+ 截屏，以及 CreateProcessA + 父进程属性伪装 + VirtualAllocEx/WriteProcessMemory 的进程注入能力。动态沙箱中进程成功启动并动态加载 ws2_32/advapi32 等库，但受反虚拟化门控影响未触发后续外联与注入，故动态侧只确认了运行与模块装载。综合判定为恶意，置信度高。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed API-hash stealer/loader** · 别名 API-hash infostealer loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | stealer · loader · injector |
| 难度 | hard |
| 首次出现 | 2026-12-03 09:43:24 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">反调试与反虚拟化</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">哈希解析系统API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">动态加载网络与加密库</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1129</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">注入并执行内存载荷</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055.012 / T1134.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">截取屏幕图像</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120` |
| MD5 | _未记录_ |
| 大小 | 694,309 字节（678.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | _未计算_ |
| TLSH | `T1F7E45C15729741D4E537957AE2CBB10BB1F23D599BA4DE3B06408F8A2AD3220375B3CB` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.65（`.data`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 反调试与反虚拟化

`T1497.001` · 置信度 **高** · 静态

入口先执行 rdtsc、cpuid、PEB(gs:[0x60]) 访问及多组不透明判断，任一检查失败即提前返回；FUN_14379d4dc 串联 FUN_14373736c、FUN_14379d85c、FUN_14374c7e4 三项门控，只有全部通过才进入后续载荷路径。

> **证据**：entry @RVA 0x6D93C；FUN_14379d4dc @RVA 0x6D4DC；rdtsc @RVA 4343、cpuid @RVA 8095、PEB @RVA 17402
> 
> **来源**：`ev-000012` · `ev-000014` · `ev-000023` · `ref:6ea92b822e`

### 2. 哈希解析系统API

`T1027` · 置信度 **高** · 静态

通过 PEB 遍历已加载模块，对导出名计算自定义哈希并与立即数比较，找到目标函数后以 GetProcAddress 取地址；哈希函数为 ((c^h)*0x10006BB) ^ 0x6a729436，样例 0x6f43e8f8=ReleaseSemaphore、0xf1c1c877=NtTerminateProcess、0x6bae4395=SetUnhandledExceptionFilter。

> **证据**：FUN_14373611c @RVA 0x611C 枚举导出并比较哈希；FUN_143735ec8 为哈希函数；FUN_1437baf14/FUN_1437bb024 构建 API 名哈希表
> 
> **来源**：`ev-000020` · `ev-000024` · `ev-000031` · `ev-000032`

### 3. 动态加载网络与加密库

`T1129` · 置信度 **高** · 动态

文件导入表为空，但样本在沙箱内启动后，进程模块列表出现 ws2_32.dll、advapi32.dll、user32.dll、ntmarta.dll 等，说明其在运行期通过手工解析/装载获得网络、注册表与加密相关系统能力。

> **证据**：动态沙箱进程 PID 2448 的模块扫描列表包含 ws2_32.dll、advapi32.dll、user32.dll、ntmarta.dll；时间线记录进程于 00:43:53 启动
> 
> **来源**：`ref:0a2f2efa3d` · `ref:5f435ef295`

### 4. 注入并执行内存载荷

`T1055.012 / T1134.004` · 置信度 **高** · 静态

FUN_14378f264 使用 CreateProcessA 创建挂起进程，InitializeProcThreadAttributeList/UpdateProcThreadAttribute 设置父进程属性，随后 VirtualAllocEx/WriteProcessMemory 写入按 0x328 字节记录组织的两段数据并恢复线程，构成父进程伪装 + 远程写入的注入链。

> **证据**：FUN_14378f264 @RVA 0x8F264；CreateProcessA 标志 0x8000004；VirtualAllocEx(0x3000, PAGE_EXECUTE_READWRITE=4)；0x5E8xx 处哈希簇对应 InitializeProcThreadAttributeList/UpdateProcThreadAttribute/DeleteProcThreadAttributeList/VirtualAllocEx/WriteProcessMemory/ResumeThread
> 
> **来源**：`ev-000035` · `ev-000039`

### 5. 截取屏幕图像

`T1113` · 置信度 **高** · 静态

FUN_1437a27fb 通过 GetSystemMetrics 获取屏幕宽高，CreateCompatibleDC/CreateCompatibleBitmap/BitBlt(0xCC0020) 抓取桌面，再经 GDI+ 的 GdipCreateBitmapFromHBITMAP/GdipSaveImageToStream 编码为图像流，随后交给上传/打包函数处理。

> **证据**：FUN_1437a27fb @RVA 0xA27FB；BitBlt rop=0xcc0020；GdipSaveImageToStream @哈希 0x6b1d44a5 等
> 
> **来源**：`ev-000038` · `ev-000039`

### 6. 读取浏览器SQLite数据

`T1555.003` · 置信度 **高** · 静态

FUN_1437a57d4 从 SearchIndexerCore.dll 解析 sqlite3_open_v2/prepare_v2/step/column_text/column_bytes/finalize/close，打开本地数据库并读取文本列，符合对浏览器凭据、Cookie 或历史记录的窃取逻辑。

> **证据**：FUN_1437a57d4 @RVA 0xA57D4；SearchIndexerCore.dll 的 sqlite3_* 哈希簇 @文件偏移 0x74FAD-0x75016
> 
> **来源**：`ev-000037` · `ev-000039`

### 7. 解密用户受保护数据

`T1555.003` · 置信度 **中** · 静态

代码解析 CryptUnprotectData、CryptUnprotectMemory 与 BCryptDecrypt/BCryptOpenAlgorithmProvider 等函数，用于还原 DPAPI 保护的用户数据与浏览器密钥材料。

> **证据**：CryptUnprotectData @文件偏移 0xF81F/0x75334/0x76EC7；CryptUnprotectMemory @0xD6D5；BCryptDecrypt @0x1B0B8
> 
> **来源**：`ev-000039`

### 8. WinHTTP外联通道

`T1071.001` · 置信度 **中** · 静态

代码解析全套 WinHttpOpen/WinHttpConnect/WinHttpOpenRequest/WinHttpSendRequest/WinHttpWriteData/WinHttpReceiveResponse/WinHttpReadData/WinHttpCrackUrl，具备构建 HTTP(S) 外联、回传与下载的通道能力。

> **证据**：winhttp.dll 哈希簇 @文件偏移 0x66D02-0x66E98；FUN_1437a27fb 截屏后将图像流传入后续处理链
> 
> **来源**：`ev-000039`

### 9. 沙箱内未触发外联

`T1497.001` · 置信度 **高** · 动态

动态沙箱中样本进程启动后未产生子进程，网络监控日志中没有该 PID 的 DNS/TCP 请求，也没有注入或持久化事件；运行约十秒后结束，与反虚拟化门控提前退出相符。

> **证据**：watch_timeline.json candidate_count=0；网络监控 divert 日志无 PID 2448；系统遥测仅有 1 条该样本的进程创建事件
> 
> **来源**：`ref:0a2f2efa3d` · `ref:c2b30aeee7` · `ref:8c8c05fb89`

### 10. 内存中重建配置

`T1027` · 置信度 **中** · 静态

FUN_1437480c8 将 0x1437fae70 处 0x588 字节缓冲清零后由 FUN_14379c93c 重建，再交给 FUN_143748880 解析；配套的字符串解密函数为配置项与模块名提供明文。

> **证据**：FUN_1437480c8 @RVA 0x180C8；FUN_143748880 @RVA 0x18880；缓冲 0x1437fae70 长度 0x588
> 
> **来源**：`ev-000026` · `ev-000034`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `api_resolution` | `PEB 模块遍历 + 导出名哈希 ((c^h)*0x10006BB ^ 0x6a729436)；模块名哈希 0x1cef013=kernel32.dll、0xefbe0be7=ntdll.dll` | 是 | 静态 |
| `encryption_algo` | `TEA/XTEA delta 0x9E3779B9 常量命中；另含标准 CRC32 表；配置缓冲在 0x1437fae70 处 0x588 字节重建` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 未取得 C2 域名/IP 或成功会话，不能断言样本已实际外联或给出具体 C2 地址。
- 虽然命中 TEA/CRC32 常量并调用 BCrypt/CryptProtect 等加密 API，但未观察到文件加密或勒索行为，不能归类为 ransomware。
- 本次沙箱运行未观测到子进程、注入、文件写入或网络请求，不能把静态解析出的注入/WinHTTP 能力表述为已在运行时发生。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本采用反虚拟化/反调试门控，沙箱内仅完成初始化与系统库加载，未触发后续载荷，因此未观测到 C2、注入、文件写入等运行时行为。
2. 配置与字符串加密（疑似 TEA/XTEA、CRC32）未能完整还原，未提取到 C2、互斥体、安装路径或计划任务。
3. API 能力来自对 .text 中 4 字节哈希立即数的全量匹配并结合反编译调用链核对；个别命中可能是常量碰撞（如 gdi32 的 D3D 相关导出），已按调用链筛选，仍不排除少量误配。
4. 未能确认具体家族归属；family 仅给出候选描述并标记 uncertain。
5. 动态档仅验证了进程启动与模块加载；网络与注入能力均为静态证据，需在去除反虚拟化条件的环境中进一步验证。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120，size=694309 |
| `ev-000007` | 字符串提取 | ASCII 1425 条 / UTF-16 2 条；明文多为混淆词与代码字节，未见 C2/浏览器路径 |
| `ev-000008` | 密码学常量识别 | TEA/XTEA delta 0x9E3779B9 @off 0x52AD；CRC32 多项式与查表项命中 |
| `ev-000012` | decompile.ghidra | entry @RVA 0x6D93C：反分析门控 + 调用 FUN_14379d4dc/FUN_14379d6f4/FUN_1437b2d7c |
| `ev-000014` | decompile.ghidra | FUN_14379d4dc @RVA 0x6D4DC：串联三项环境检查后才返回成功 |
| `ev-000020` | decompile.ghidra | FUN_14373611c @RVA 0x611C：PE 导出表遍历 + 哈希比对 + GetProcAddress |
| `ev-000024` | decompile.ghidra | FUN_143735ec8 @RVA 0x5EC8：API 名哈希函数 ((c^h)*0x10006BB)^0x6a729436 |
| `ev-000031` | decompile.ghidra | FUN_1437baf14：GetProcAddress/LoadLibraryA 哈希表构建 |
| `ev-000032` | decompile.ghidra | FUN_1437bb024：GetModuleHandleA/ExitProcess/Heap* 哈希表构建 |
| `ev-000035` | decompile.ghidra | FUN_14378f264 @RVA 0x8F264：CreateProcessA + 父进程属性 + VirtualAllocEx/WriteProcessMemory 注入链 |
| `ev-000037` | decompile.ghidra | FUN_1437a57d4 @RVA 0xA57D4：SearchIndexerCore.dll sqlite3_* 数据库读取 |
| `ev-000038` | decompile.ghidra | FUN_1437a27fb @RVA 0xA27FB：GDI BitBlt + GDI+ 图像编码截屏 |
| `ev-000039` | evidence.record | 自定义脚本：全量扫描 .text 哈希立即数并与 87972 个 System32 导出名比对，命中 187 个 API |
| `ref:0a2f2efa3d` | 动态分析平台 | 动态沙箱时间线：PID 2448 启动，candidate_count=0，未观测到新进程/注入 |
| `ref:c2b30aeee7` | 动态分析平台 | 网络监控日志：无 PID 2448 的 DNS/TCP 请求 |
| `ref:8c8c05fb89` | 动态分析平台 | 系统遥测：仅 1 条样本进程创建事件，无样本相关注册表/服务变更 |
| `telemetry:725d41dd` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 101 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 21 条 |
| `etw:725d41dd:2448` | 进程事件监控 | 短命进程事件：725d41dd7a98783d54f73db80577fa4c16f008821548444305ade74f85ea3120.exe（pid 2448；MD5=9C1E76B0F8A46B3F1EE85B91E89F626A,SHA256=725D41DD7A98783D54F73DB80577FA4C16F008821548444305ADE74F85EA3120,IMPHASH=00000000000000000000000000000000） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
