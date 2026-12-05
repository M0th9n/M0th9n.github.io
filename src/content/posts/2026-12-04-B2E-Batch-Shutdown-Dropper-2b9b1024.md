---
title: "恶意样本分析：B2E Batch Shutdown Dropper（PE · exe · 2b9b1024）"
listTitle: "B2E Batch Shutdown Dropper · 2b9b1024"
published: 2026-12-04
draft: false
description: "恶意（置信度中）：B2E Batch Shutdown Dropper · dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["B2E Batch Shutdown Dropper", "dropper", "PE"]
family: "B2E Batch Shutdown Dropper"
behaviors: ["dropper"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **B2E Batch Shutdown Dropper**（存疑） · 置信度 **中**
> 
> 别名：Bat To Exe Converter wrapper、Activate & Auto ShutDown PC
> 
> 样本是一个 PE32 图形界面程序，内部封装了批处理投递逻辑：从自身 RCDATA 资源中取出 RC4 加密的批处理，写入 %TEMP% 下的随机三级目录，并用 cmd.exe /c 执行。真实动态分析中观测到样本进程拉起 cmd.exe，随后 cmd 执行释放的 .bat 并拉起 reg.exe 执行 reg add，内存转储中恢复出完整批处理明文：先尝试把 svsvc 服务启动类型改为 0，再执行 shutdown /s /t 0 /f 强制立即关机。该行为未经用户同意修改系统服务配置并强制关机，具有明确的破坏性与可用性影响，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **B2E Batch Shutdown Dropper** · 别名 Bat To Exe Converter wrapper、Activate & Auto ShutDown PC · _存疑_ |
| 置信度 | **中** |
| 行为类 | dropper |
| 难度 | medium |
| 首次出现 | 2026-12-04 15:19:54 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">枚举内嵌资源</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">RC4 解密并解压资源</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">释放批处理并执行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">篡改服务启动类型</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1112</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">强制立即关机</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1529</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf` |
| MD5 | _未记录_ |
| 大小 | 120,320 字节（117.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `5877688b4859ffd051f6be3b8e0cd533` |
| TLSH | _未采集_ |
| 编译时间 | 2019-07-30 08:52:50 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.11（`.rdata`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **6** 条行为，每条都挂了证据；其中 **3** 条静态可得、**3** 条经动态分析取得。

### 1. 枚举内嵌资源

`T1140` · 置信度 **高** · 静态

通过 EnumResourceTypesW/EnumResourceNamesW/FindResourceW 遍历自身 RCDATA(type 10)资源，建立资源名清单并逐个读取。

> **证据**：FUN_00401b8f @0x401b8f 调用 EnumResourceTypesW；FUN_00402e9d @0x402e9d 调用 FindResourceW(hModule, name, 0xa)。
> 
> **来源**：`ref:f3464020b5` · `ref:f4d8981fc2` · `ref:90465c1648`

### 2. RC4 解密并解压资源

`T1027` · 置信度 **高** · 静态

实现标准 RC4：256 字节 S 盒初始化与 KSA 交换，再按 PRGA 生成的密钥流逐字节 XOR 解密资源；部分条目解密后再经 zlib inflate。

> **证据**：FUN_004011de @0x4011de（S 盒初始化/KSA/PRGA）；FUN_0040271b @0x40271b 调用 FUN_004011de 后调用 FUN_0040e7c0 解压。
> 
> **来源**：`ref:c7a06eace2` · `ref:851238c40e`

### 3. 释放批处理并执行

`T1059.003` · 置信度 **高** · 动态

把解密后的批处理写入 %TEMP% 下随机命名的三级目录，并以 cmd.exe /c 方式执行；动态中观测到 cmd.exe 命令行指向 ...\E7E9.tmp\E7FA.tmp\E7FB.bat。

> **证据**：动态 监控组件 进程事件：cmd.exe pid 6380，命令行 "C:\Windows\sysnative\cmd.exe" /c "C:\Users\analyst\AppData\Local\Temp\E7E9.tmp\E7FA.tmp\E7FB.bat C:\dyn\samples\2b9b...exe"；静态路径拼接见 FUN_00403df3 @0x403df3。
> 
> **来源**：`ref:2bacb09bd4` · `ref:2e03bda44c` · `ref:851238c40e`

### 4. 篡改服务启动类型

`T1112` · 置信度 **高** · 动态

批处理执行 reg add，将 HKLM\SYSTEM\CurrentControlSet\Services\svsvc 的 Start 值设为 0（禁用）；动态中 reg.exe 携带该命令行启动，但前后服务快照中 svsvc 的 Start 仍为 3，修改未生效。

> **证据**：reg.exe pid 7380 命令行：reg add "HKLM\SYSTEM\CurrentControlSet\Services\svsvc" /v Start /t REG_DWORD /d 0；服务快照 prep/collect 均为 start=3。
> 
> **来源**：`ref:2bacb09bd4` · `ref:5e505d8479` · `ref:2e03bda44c`

### 5. 强制立即关机

`T1529` · 置信度 **高** · 动态

批处理在 reg add 之后执行 shutdown /s /t 0 /f，尝试强制立即关机；该明文从样本进程的内存转储中恢复，分析窗口内未观测到 shutdown.exe 进程，虚拟机未实际关机。

> **证据**：sample.t0.dmp 偏移 0x17a35d/0x17a3b9 处的明文与 0x278d25 处 UTF-16 明文均包含 shutdown /s /t 0 /f。
> 
> **来源**：`ref:5e505d8479`

### 6. 伪装激活工具

`T1036.005` · 置信度 **中** · 静态

版本信息中的 FileVersion/ProductName/FileDescription/OriginalFileName 全部伪装为 Activate & Auto ShutDown PC，清单文件使用 CompanyName.ProductName.YourApp 模板，掩盖真实用途。

> **证据**：VS_VERSION_INFO 资源与 MANIFEST 资源中的产品名字段；资源 16/24。
> 
> **来源**：`ref:7b35574cc2`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat`（高置信）
- `%TEMP%\<RAND>.tmp\<RAND>.tmp\<RAND>.bat`（高置信）

**注册表**

- `HKLM\SYSTEM\CurrentControlSet\Services\svsvc\Start = 0 (仅观测到写入尝试，服务快照仍为 3，未生效)`（高置信）

**服务**

- `svsvc (尝试将 Start 设为 0/禁用)`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `embedded_batch` | `reg add "HKLM\SYSTEM\CurrentControlSet\Services\svsvc" /v Start /t REG_DWORD /d 0 ; shutdown /s /t 0 /f` | 是 | 动态 |
| `service_target` | `HKLM\SYSTEM\CurrentControlSet\Services\svsvc` | 是 | 动态 |
| `extraction_dir` | `%TEMP%\E7E9.tmp\E7FA.tmp` | 是 | 动态 |
| `encryption_algo` | `RC4 (256-byte S-box KSA + PRGA), optional zlib inflate` | 是 | 静态 |
| `resource_type` | `RCDATA (RT_RCDATA = 10)` | 是 | 静态 |
| `command_shell` | `cmd.exe /c "<extracted .bat> <sample path>"` | 是 | 动态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat`、`%TEMP%\<RAND>.tmp\<RAND>.tmp\<RAND>.bat` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\svsvc\Start = 0 (仅观测到写入尝试，服务快照仍为 3，未生效)`；服务 `svsvc (尝试将 Start 设为 0/禁用)`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为 ransomware 或 wiper：分析窗口内未观察到文件加密、文件擦除、卷影副本删除或勒索信。
- 不能判定为 downloader/backdoor：网络监控中未观察到样本发起的外联或下载请求，也未发现 C2。
- 不能判定为 stealer：未观测到样本读取浏览器凭据或访问 LSASS；分析期间出现的 comsvcs/LSASS 相关转储来自分析工具而非样本。
- 不能声称服务禁用已成功：服务快照显示 svsvc 的 Start 在分析前后均为 3，reg add 很可能因权限或策略未生效。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. svsvc 服务快照在分析前后均为 start=3，说明批处理中的注册表修改未生效；无法确认在管理员权限下是否会造成服务被禁用。
2. 批处理中的 shutdown /s /t 0 /f 仅从内存转储恢复，分析窗口内未观测到 shutdown.exe 启动，虚拟机未关机，因此强制关机的实际效果未取得。
3. RC4 密钥为运行时字符串，未从静态侧提取；批处理明文依赖内存转储获得，静态无法直接解密全部资源。
4. 网络监控仅记录到系统与浏览器的基线流量，未发现样本外联，故 C2 字段为空。
5. 未取得释放 .bat 的落盘文件样本，仅能从进程命令行与内存内容交叉确认其路径与文本。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:26b61f1e7e` | 样本分诊 | sha256=2b9b1024...a578cf, imphash=5877688b4859ffd051f6be3b8e0cd533, 5 个节, 无加壳信号 |
| `ref:b0597b0068` | PE 结构解析 | PE32 I386 GUI, 120320 字节, entry rva 0x1000, image base 0x400000 |
| `ref:f3464020b5` | 导入表解析 | 导入 EnumResourceTypesW/EnumResourceNamesW/FindResourceW/LoadResource/SizeofResource、WriteFile、CreateFileW、ShellExecuteExW 等 |
| `ref:f4d8981fc2` | decompile.function 0x401b8f | 枚举自身资源类型并遍历资源列表 |
| `ref:90465c1648` | decompile.function 0x402e9d | FindResourceW(...,0xa) 读取 RCDATA 并交给解压/解密流程 |
| `ref:c7a06eace2` | disasm.function 0x4011de | RC4 密钥调度与 PRGA XOR 解密循环 |
| `ref:851238c40e` | decompile.function 0x403df3 | 构建 cmd/.bat 路径并进入资源提取与执行流程 |
| `ref:8e5ee457f6` | local-static-decode | .data 0x417088 起按 -(int8) 变换解码出 b2eargs/b2eincfilepath/b2eincfilecount/b2eincfile/Select the extraction path/cmd//c/.bat/extd 等 B2E 运行时字符串 |
| `ref:5e505d8479` | local-memory-forensics | sample.t0.dmp 偏移 0x17a35d/0x17a3b9 恢复批处理明文；0x278d25 处 UTF-16 明文一致 |
| `ref:2bacb09bd4` | local-telemetry-parse | 监控组件 进程事件: cmd.exe pid 6380 执行 %TEMP%\E7E9.tmp\E7FA.tmp\E7FB.bat；reg.exe pid 7380 执行 reg add svsvc Start=0；服务快照 svsvc start=3 |
| `ref:2e03bda44c` | local-telemetry-parse | 进程时间线: 样本 pid 2432 于 17:21:26 启动，cmd.exe 于 17:21:33.334 启动，reg.exe 于 17:21:33.622 启动；无 shutdown.exe |
| `ref:55e5102afd` | 动态分析平台 | 真实动态引爆完成并回滚：目标进程 2432 被转储，时间线与产物已归档 |
| `telemetry:2b9b1024` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 121 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:2b9b1024:2432` | 进程事件监控 | 短命进程事件：2b9b10240175f70692072c2771731861e94985d1031c67043fa3ef3a91a578cf.exe（pid 2432；MD5=73514E20AE781CC2E6E1152A8A254F2A,SHA256=2B9B10240175F70692072C2771731861E94985D1031C67043FA3EF3A91A578CF,IMPHASH=5877688B4859FFD051F6BE3B8E0CD533） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
