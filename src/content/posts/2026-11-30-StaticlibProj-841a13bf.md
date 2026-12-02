---
title: "恶意样本分析：StaticlibProj（PE · exe · 841a13bf）"
published: 2026-11-30
draft: false
description: "恶意（置信度低）：StaticlibProj · loader/dropper/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["StaticlibProj","loader","dropper","downloader","PE"]
family: "StaticlibProj"
behaviors: ["loader","dropper","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **StaticlibProj**（存疑） · 置信度 **低**
> 
> 该样本伪装为 Notepad++ 的 PE 外壳，运行后向用户临时目录释放 sim.dll、ChatGPT.exe 和 98BD.bat，并通过 cmd /c 执行批处理；批处理计划把载荷复制到 %APPDATA%\Microsoft\Runtime，再以 rundll32 调用 DLL 导出函数 Str_int。内嵌的 64 位 DLL 导入 WinHTTP 与 CreateProcessA，内含经 base64 隐藏的 C2 域名 tech1[.]help、路径 /page.php 以及隐藏 PowerShell 命令行，具备投递、隐蔽执行和远程控制能力。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **StaticlibProj** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · dropper · downloader |
| 难度 | medium |
| 首次出现 | 2026-11-30 02:39:22 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装 Notepad++ 元数据</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">枚举资源解密内置文件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">释放三文件到临时目录</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">cmd 执行释放批处理</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">搬运载荷并双启动</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d` |
| MD5 | _未记录_ |
| 大小 | 2,756,608 字节（2.6 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 伪装 Notepad++ 元数据

`T1036.005` · 置信度 **高** · 动态

版本信息资源被伪造为 ProductName/FileDescription/OriginalFilename="Notepad ++"、CompanyName="Tefch Zone Ltd"、FileVersion=2.0.0；进程创建遥测中同样显示该伪装信息，具有明确的文件名与描述伪装意图。

> **证据**：版本资源字符串位于 .rsrc；动态进程创建事件 Description=Notepad ++、Company=Tefch Zone Ltd
> 
> **来源**：`ref:9dcb224fd5` · `ref:c5848cb0d1`

### 2. 枚举资源解密内置文件

`T1140` · 置信度 **高** · 静态

程序以 RCDATA(type=10) 枚举内嵌资源，逐个读取后用 RC4 解密、必要时执行 zlib inflate，将结果作为待释放文件内容；解密函数为标准 RC4 KSA/PRGA。

> **证据**：0x402664 LoadResource/SizeofResource；0x4026c7 遍历资源并调用 0x4011ef(RC4)；0x4011ef 含 256 字节 KSA 与 PRGA 交换
> 
> **来源**：`ev-000016` · `ev-000014` · `ev-000017`

### 3. 释放三文件到临时目录

`T1105` · 置信度 **高** · 动态

运行期间由样本进程创建 %TEMP%\984D.tmp\sim.dll、%TEMP%\984D.tmp\ChatGPT.exe 与 %TEMP%\984D.tmp\987D.tmp\98BD.bat 三个文件，文件名与脚本内容来自内嵌资源。

> **证据**：文件创建遥测：ProcessId 2776 → TargetFilename ...\984D.tmp\sim.dll / ChatGPT.exe / 987D.tmp\98BD.bat
> 
> **来源**：`ref:c5848cb0d1` · `ev-000026`

### 4. cmd 执行释放批处理

`T1059.003` · 置信度 **高** · 动态

样本创建 cmd.exe 子进程，命令行形如 "C:\Windows\sysnative\cmd" /c "...\984D.tmp\987D.tmp\98BD.bat <样本原路径>"，把执行权交给释放出来的批处理。

> **证据**：进程创建遥测：PID 716 cmd.exe /c ...\98BD.bat ...；内存中保存同样的命令行
> 
> **来源**：`ref:c5848cb0d1` · `ev-000026`

### 5. 搬运载荷并双启动

`T1218.011` · 置信度 **高** · 静态

批处理把 sim.dll 与 ChatGPT.exe 复制到 %APPDATA%\Microsoft\Runtime，随后 start ChatGPT.exe，并用 rundll32.exe 调用 sim.dll 的导出函数 Str_int，形成“正常程序 + 旁加载 DLL”的启动组合。

> **证据**：内存转储中恢复的 98BD.bat 明文：copy sim.dll/ChatGPT.exe → start ChatGPT.exe / start rundll32.exe "%EXTRACT_PATH%\sim.dll",Str_int
> 
> **来源**：`ev-000026`

### 6. WinHTTP 回连 C2

`T1071.001` · 置信度 **高** · 静态

载荷 DLL 通过 WinHTTP 连接 tech1[.]help，请求 /page.php，并在查询串中使用 ?tynor= 参数携带主机名/用户名等信息，用于取回后续指令或载荷。

> **证据**：sim.dll .rdata 中 base64 "dGVjaDEuaGVscA=="→tech1[.]help、"L3BhZ2UucGhw"→/page.php、"?tynor="；导入 WinHttpConnect/OpenRequest/SendRequest/ReadData
> 
> **来源**：`ev-000025` · `ev-000027`

### 7. 隐藏 PowerShell 执行

`T1059.001` · 置信度 **中** · 静态

DLL 内置经 base64 隐藏的命令前缀 powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command，并用 CreateProcessA 执行，将服务端返回内容作为命令执行。

> **证据**：sim.dll 中 base64→"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command"；Str_int 中 CreateProcessA 调用链
> 
> **来源**：`ev-000025` · `ev-000027`

### 8. 延迟 5/3 分钟再上线

`T1497.003` · 置信度 **高** · 静态

DLL 首轮 Sleep(300000) 毫秒，后续 Sleep(180000) 毫秒后才采集计算机名/用户名并回连，用于拉长分析窗口、规避沙箱短时监控。

> **证据**：Str_int 反编译：Sleep(300000)；之后 Sleep(180000) 循环，再 GetComputerNameA/GetUserNameA
> 
> **来源**：`ev-000025`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://tech1[.]help/page[.]php` | 80 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `%TEMP%\984D.tmp\sim.dll`
- `%TEMP%\984D.tmp\ChatGPT.exe`
- `%TEMP%\984D.tmp\987D.tmp\98BD.bat`
- `%APPDATA%\Microsoft\Runtime\sim.dll`
- `%APPDATA%\Microsoft\Runtime\ChatGPT.exe`
- `C:\Users\lalu\Desktop\C++ Code\StaticlibProj_6Min_2hours - Copy\x64\Release\StaticlibProj.pdb`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `tech1[.]help` | 是 | 静态 |
| `c2_port` | `80` | 否 | 静态 |
| `c2_uri` | `/page.php` | 是 | 静态 |
| `c2_query_key` | `?tynor=` | 否 | 静态 |
| `user_agent` | `-` | 否 | 静态 |
| `dll_export` | `Str_int` | 是 | 动态 |
| `install_path` | `%APPDATA%\Microsoft\Runtime` | 是 | 静态 |
| `launch_command` | `rundll32.exe "%EXTRACT_PATH%\sim.dll",Str_int` | 是 | 静态 |
| `beacon_delay_ms` | `300000 (首次) / 180000 (后续)` | 否 | 静态 |
| `exec_chain` | `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command` | 是 | 静态 |
| `resource_protection` | `RCDATA(type 10) + RC4 + zlib inflate` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得断言样本具有窃密或勒索行为：未观察到浏览器凭据、钱包或文件加密操作。
- 不得断言已建立持久化：未观察到注册表 Run 键、服务或计划任务写入，批处理中的复制到 %APPDATA% 在本次运行中也未实际成功落盘。
- 不得断言 C2 已实际通信或下载成功：网络监控与系统遥测均未出现对 tech1[.]help 的 DNS/HTTP 请求。
- 不得断言 ChatGPT.exe 的用途或安全性：仅知其被释放到临时目录并被批处理引用，未取得其内容。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `2aff9d5319ffcbac4173465d1e67fea3707c7210dd8045c24d25fd46c412a9c4`） |

**局限与待验证**

1. 载荷 DLL 系从进程内存转储重建，因页边界缺失导致 DOS 头前 6 字节不完整，已按标准 DOS 头补齐；其功能结论基于反汇编，未经独立运行验证。
2. 沙箱中仅观测到释放文件与 cmd 启动，未见 rundll32 或 ChatGPT.exe 进程，故 C2 端口、HTTP 方法及下载内容均未动态确认。
3. C2 的端口按 HTTP 默认 80 记录，实际可能使用 HTTPS 或其他端口，需动态验证。
4. ChatGPT.exe 对应的约 2.57 MB 加密 RCDATA 资源未能解密（资源 RC4 密钥由 stub 运行时生成），其性质未确认。
5. 部分系统遥测事件文本被截断，命令行仅能看到前缀；内存转储中的批处理内容为静态恢复结果。
6. 样本版本信息与“PKCert analyst … authorised testing”诱饵串互相矛盾，不能据此认定其来源或授权性质。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1/imphash 与文件大小 |
| `ref:76f6b006ba` | PE 结构解析 | PE32 i386 GUI 程序，5 个节，.rsrc 2.67MB 高熵，入口 RVA 0x1000 |
| `ref:864281476f` | 导入表解析 | 导入 EnumResourceTypesW/EnumResourceNamesW/FindResourceW/LoadResource/GetTempFileNameW/CreateProcessW/SHGetKnownFolderPath 等 |
| `ev-000009` | 字符串提取 | 字符串含 InputRequester、inflate 1.2.11、Downloads\、sysnative 等 |
| `ref:9dcb224fd5` | decompile.symbols | 版本信息伪装 Notepad ++ / Tefch Zone Ltd / 2.0.0 |
| `ev-000013` | decompile.function | 0x40196c 生成多个临时文件名（GetTempFileNameW/PathRenameExtensionW） |
| `ev-000014` | decompile.function | 0x4026c7 按资源表逐项 FindResourceW(type 10)、解密、写文件并可选执行 |
| `ev-000015` | decompile.function | 0x401511 解析内嵌配置/条目表（b2e 键） |
| `ev-000016` | decompile.function | 0x4011ef 标准 RC4 KSA/PRGA，用于资源解密 |
| `ev-000017` | decompile.function | 0x402664 LoadResource/SizeofResource 复制资源到堆 |
| `ev-000019` | decompile.function | 0x401ba0 LoadLibraryExW + EnumResourceTypesW 枚举资源名 |
| `ev-000025` | decompile.function | sim.dll Str_int：base64 tech1[.]help / page.php、Sleep 300s/180s、GetComputerNameA/GetUserNameA、WinHTTP、CreateProcessA |
| `ev-000027` | evidence.record | 从内存转储重建 sim.dll（sha256 2aff9d…），含 C2、查询键、PDB 路径与诱饵串 |
| `ev-000026` | evidence.record | 内存转储中的明文 98BD.bat：复制 sim.dll/ChatGPT.exe 到 %APPDATA%\Microsoft\Runtime 并双启动 |
| `ref:61edf37079` | 动态分析平台 | 真实动态引爆：样本进程存活，生成 6 份内存转储，未见新子进程候选 |
| `ref:a8aa0dd6d9` | dyn.run | 仿真仅推进到 CRT 初始化（LoadLibraryW/GetProcAddress），未产生文件/网络行为 |
| `telemetry:841a13bf` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 115 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:841a13bf:2776` | 进程事件监控 | 短命进程事件：841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d.exe（pid 2776；MD5=8668D72CCED67886005DF07520AEB2C3,SHA256=841A13BF83CC45EAAA0D090F8F699E494E357F936B156D4CA66381D625C4FE8D,IMPHASH=2C5F2513605E48F2D8EA5440A870CB9E） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
