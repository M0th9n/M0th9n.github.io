---
title: "恶意样本分析：FakeUpdate-Sideloader（PE · exe · a191d805）"
listTitle: "FakeUpdate-Sideloader · a191d805"
published: 2026-12-03
draft: false
description: "恶意（置信度中）：FakeUpdate-Sideloader · dropper/loader/stealer · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["FakeUpdate-Sideloader", "dropper", "loader", "stealer", "PE"]
family: "FakeUpdate-Sideloader"
behaviors: ["dropper", "loader", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **FakeUpdate-Sideloader**（存疑） · 置信度 **中**
> 
> 别名：Fake Google Update、Fake Firefox Update、GoogleCrashHandler 侧加载
> 
> 样本是伪装成 Google Update Setup 的 7z 自解压包，释放签名宿主程序与同目录未签名劫持 DLL；在隔离动态环境中实际观测到 WinRAR 加密打包文档、netstat 主机侦察，以及 curl 将侦察结果以 multipart 形式上送至 hxxps://intranet[.]gov[.]mn/upload.php。静态代码与动态行为一致，属于定向窃密植入体。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **FakeUpdate-Sideloader** · 别名 Fake Google Update、Fake Firefox Update、GoogleCrashHandler 侧加载 · _存疑_ |
| 置信度 | **中** |
| 行为类 | dropper · loader · stealer |
| 难度 | hard |
| 首次出现 | 2026-12-03 10:08:42 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">投放7z自解压包</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">侧加载未签名vmtools</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">侧加载未签名jli</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">载荷复制到公共目录</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">写入Run键持久化</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e` |
| MD5 | _未记录_ |
| 大小 | 4,301,294 字节（4.1 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `a1a66d588dcf1394354ebf6ec400c223` |
| TLSH | `T1A1163300BFBD84FBC4A315711889770A72B2EE996FF45AD7178236074E635D2EA768C0` |
| 编译时间 | 2016-04-02 22:14:34 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.71（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **3** 条静态可得、**8** 条经动态分析取得。

### 1. 投放7z自解压包

`T1027` · 置信度 **高** · 动态

外层是 7z SFX(伪装 Google Update Setup)，将 81 个文件释放到 C:\\Intel\\Packages\\tmp，并按配置执行 GoogleCrashHandler.exe。

> **证据**：scan_strings off=120892 "7z SFX"、off=116444 "InstallPath"；动态事件显示样本进程在 C:\\Intel\\Packages\\tmp 创建 CURL.EXE 等文件
> 
> **来源**：`ref:fcb9d42e5c` · `ref:edfc488719`

### 2. 侧加载未签名vmtools

`T1574.002` · 置信度 **高** · 动态

签名为 VMware 的 vmtoolsd.exe 被改名为 GoogleCrashHandler.exe，加载同目录未签名 vmtools.dll；该 DLL 的 420 个导出全部转发给 vmtools_c.dll 以维持伪装，恶意逻辑在 DLL 加载期静态初始化中执行。

> **证据**：GoogleCrashHandler.exe 导入 vmtools.dll 的 27 个函数(imphash e1ce1b04...)，vmtools.dll 导出为 vmtools_c.* 转发器；动态进程创建 GoogleCrashHandler.exe (pid 7856)
> 
> **来源**：`ref:51fcd660cd` · `ref:2780679583` · `ref:5ecdc6dd4c`

### 3. 侧加载未签名jli

`T1574.002` · 置信度 **高** · 动态

签名为 Sun 的 jconsole.exe 被改名为 FirefoxCrashHandler.exe，加载未签名 x64 jli.dll；jli.dll 导入 DDE 及 VirtualAllocEx/WriteProcessMemory/ReadProcessMemory/CreateToolhelp32Snapshot 等注入 API。

> **证据**：FirefoxCrashHandler.exe 导入 jli.dll 的 9 个 JLI_* 导出；jli.dll 导入表含 DDE 与进程注入 API；动态进程创建 FirefoxCrashHandler.exe (pid 2612)
> 
> **来源**：`ref:ea519a2246` · `ref:6ef34b5f35` · `ref:5ecdc6dd4c`

### 4. 载荷复制到公共目录

`T1074.001` · 置信度 **高** · 动态

执行 cmd 将 iconcaches.mui 复制到 %PUBLIC%\\iconcaches.mui 与 %PUBLIC%\\Videos\\iconcaches.mui，供后续加载。

> **证据**：动态 cmd 进程命令行 "Cmd.exe /C copy C:\\Intel\\Packages\\tmp\\iconcaches.mui ..."；vmtools.dll 内对应字符串 off=0x9ef0 与 0x9f48
> 
> **来源**：`ref:5ecdc6dd4c` · `ref:8251ddeb53`

### 5. 写入Run键持久化

`T1547.001` · 置信度 **中** · 静态

vmtools.dll 代码路径构造 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ 键名并调用 RegSetValueExA 写入自启动项。

> **证据**：vmtools.dll 0x100015e8、0x1000162e push 0x1000b110(Run 键字符串)，导入 RegSetValueExA；动态窗口内未见对应注册表写入事件
> 
> **来源**：`ref:fdc021d71a` · `ref:fb260c6157`

### 6. 加密打包文档

`T1560.001` · 置信度 **高** · 动态

以 KES.EXE(WinRAR 命令行版改名) 对 C/D/E 盘的 *.doc/*.docx/*.pdf/*.xls/*.xlsx/*.ppt/*.pptx/*.pfx 中 2022-03-01 之后修改的文件做密码压缩，输出到 C:\\Intel\\DESKTOP-<计算机名>c.sys/d.sys/e.sys。

> **证据**：动态 16:23:05-07 出现 cmd.exe /C KES.EXE a C:\\Intel\\DESKTOP-7QK4M2P*.sys -r -ta"20220301" -hp"xxxx0xxt@xxxxxxxS" c:/d:/e:\\*.doc ...；并创建 DESKTOP-7QK4M2Pd.sys/e.sys
> 
> **来源**：`ref:1ef6c62cc1` · `ref:e9e890b9cc` · `ref:8251ddeb53`

### 7. netstat侦察落盘

`T1016` · 置信度 **高** · 动态

执行 netstat -ano 并将结果重定向到 C:\\Intel\\Packages\\tmp\\<计算机名>.FLAG。

> **证据**：动态 cmd 进程(pid 7368)命令行 "Cmd.exe /C netstat -ano >C:\\Intel\\Packages\\tmp\\DESKTOP-7QK4M2P.FLAG"
> 
> **来源**：`ref:1ef6c62cc1` · `ref:b8a44919b0`

### 8. curl上传侦察结果

`T1041` · 置信度 **高** · 动态

用随包投递的签名 curl 以 multipart/form-data 将 .FLAG 上传至 hxxps://intranet[.]gov[.]mn/upload.php，并伪造 drive[.]google[.]com 来源、Chrome UA 与固定 Cookie。

> **证据**：动态网络日志：POST /upload.php，Host intranet[.]gov[.]mn，filename DESKTOP-7QK4M2P.FLAG，Content-Length 5904；此前另有 471 字节 WindowsUpdate.log 试探上传
> 
> **来源**：`ref:b8a44919b0` · `ref:46a6fc112b` · `ref:1f0835ce3a`

### 9. 冒用Google更新安装

`T1036.005` · 置信度 **高** · 动态

运行签名 GoogleUpdateSetup.exe 安装 Google Update/Chrome，注册 gupdate/gupdatem 服务，作为掩护。

> **证据**：动态进程创建 GoogleUpdateSetup.exe(pid 980) -> GoogleUpdate.exe(pid 5520)；系统服务安装事件记录 gupdate/gupdatem 指向 C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe
> 
> **来源**：`ref:5ecdc6dd4c` · `ref:edfc488719`

### 10. 反射加载x64载荷

`T1620` · 置信度 **中** · 静态

iconcaches.mui 为带 4 字节长度头的 x64 位置无关加载器 shellcode，在栈上构造 GetModuleHandleA/GetProcAddress/LdrLoadDll 等字符串并手工解析 API，内含 CLR/_CorExeMain 相关数据，用于反射加载后续 .NET 载荷。

> **证据**：disasm.bytes(base=0) 显示 mov [rsp+0x48],0x4d746547("GetM") 等 API 名构造；字符串含 LdrGetProcedureAddress/LdrLoadDll/_CorExeMain；文件首 DWORD=0x896 为长度头
> 
> **来源**：`ref:ce1327f0ae` · `ref:55817f6cbd`

### 11. 植入进程注入能力

`T1055` · 置信度 **中** · 静态

jli.dll 代码对 %PUBLIC%\\Videos 与 %PUBLIC%\\thumtais2.dat 做文件枚举/读写，并结合 DDE 与远程进程内存写入 API，具备将载荷投递进其他进程的能力。

> **证据**：jli.dll 字符串 "c:\\users\\public\\videos\\*."、"c:\\users\\public\\thumtais2.dat"；导入 VirtualAllocEx/WriteProcessMemory/ReadProcessMemory/DdeConnectList；0x180001900 附近函数遍历文件并写入缓冲区
> 
> **来源**：`ref:30f9d81684` · `ref:a75a7056a0` · `ref:6ef34b5f35`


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
| http | `hxxps://intranet[.]gov[.]mn/upload.php` | 443 | exfil | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `C:\\Intel\\Packages\\tmp\\`（高置信）
- `C:\\Intel\\Packages\\tmp\\GoogleCrashHandler.exe`（高置信）
- `C:\\Intel\\Packages\\tmp\\FirefoxCrashHandler.exe`（高置信）
- `C:\\Intel\\Packages\\tmp\\GoogleUpdateSetup.exe`（高置信）
- `C:\\Intel\\Packages\\tmp\\iconcaches.mui`（高置信）
- `C:\\Intel\\Packages\\tmp\\KES.EXE`（高置信）
- `C:\\Intel\\Packages\\tmp\\CURL.EXE`（高置信）
- `%PUBLIC%\\iconcaches.mui`（高置信）
- `%PUBLIC%\\Videos\\iconcaches.mui`（高置信）
- `%PUBLIC%\\thumtais2.dat`（高置信）
- `C:\\Intel\\DESKTOP-<计算机名>.FLAG`（高置信）
- `C:\\Intel\\DESKTOP-<计算机名>c.sys`（高置信）
- `C:\\Intel\\DESKTOP-<计算机名>d.sys`（高置信）
- `C:\\Intel\\DESKTOP-<计算机名>e.sys`（高置信）

**注册表**

- `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\`（高置信）

**服务**

- `gupdate`（高置信）
- `gupdatem`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `intranet[.]gov[.]mn` | 是 | 动态 |
| `c2_port` | `443` | 是 | 动态 |
| `c2_uri` | `/upload.php` | 是 | 动态 |
| `http_method` | `POST multipart/form-data` | 是 | 动态 |
| `upload_field` | `file (Content-Type: image/jpeg)` | 否 | 动态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3487.100 Safari/537.36` | 否 | 静态 |
| `cookie` | `Secure-SSID=5ece19b4-94de-4428-ab5e-d5f22aaf3788` | 否 | 静态 |
| `referer` | `drive[.]google[.]com` | 否 | 静态 |
| `exfil_password` | `xxxx0xxt@xxxxxxxS` | 是 | 静态 |
| `exfil_file_patterns` | `*.doc;*.docx;*.pdf;*.xls;*.xlsx;*.ppt;*.pptx;*.pfx (modified after 2022-03-01)` | 是 | 静态 |
| `archive_tool` | `KES.EXE (WinRAR command-line RAR renamed)` | 是 | 动态 |
| `install_path` | `C:\\Intel\\Packages\\tmp` | 是 | 静态 |
| `run_program` | `GoogleCrashHandler.exe` | 是 | 静态 |
| `persistence_run_key` | `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\` | 否 | 静态 |
| `staging_flag` | `%s%s.FLAG` | 否 | 静态 |
| `stage2_payload` | `iconcaches.mui (x64 PIE 加载器 shellcode)` | 是 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://intranet[.]gov[.]mn/upload.php`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\\Intel\\Packages\\tmp\\`、`C:\\Intel\\Packages\\tmp\\GoogleCrashHandler.exe`、`C:\\Intel\\Packages\\tmp\\FirefoxCrashHandler.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\`；服务 `gupdate`、`gupdatem`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要归类为勒索软件：未见加密/删除用户文件的行为，RAR 仅用于打包窃取文档并设置解压密码。
- 不要把包内签名的 Google/VMware/Sun 程序本身当作恶意载荷：它们是合法签名宿主，恶意性来自同目录未签名的 vmtools.dll 与 jli.dll。
- 不要认定持久化已成功：Run 键写入仅由静态字符串与代码路径证实，动态窗口未见对应注册表写入事件。
- 不要把 netstat 侦察上传当成全部窃密结果：动态窗口只捕获到 WindowsUpdate.log 与 .FLAG 两次上传，加密文档归档未在窗口内被上传。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `e858a7a4e5dd8f127c2049dd67f89c9e608f86229afcd47a036434d395902453`） |

**局限与待验证**

1. 动态窗口内仅捕获到两次上传(WindowsUpdate.log 与 netstat 结果)，未见 c.sys/d.sys/e.sys 加密文档归档被上传，可能因归档耗时或后续阶段未触发。
2. HKCU Run 键持久化仅由静态字符串与代码路径证实，动态遥测未记录对应的注册表写入事件。
3. iconcaches.mui 仅确认是 x64 PIE 加载器 shellcode 且含 CLR 相关数据，内嵌 .NET 载荷未完整还原，其具体功能未展开。
4. jli.dll 的 DDE/注入路径在动态窗口未产生可见子进程，注入目标与 thumtais2.dat 的具体内容未确认。
5. C2 会话来自隔离环境的假网应答，未进行真实外网回连；intranet[.]gov[.]mn 的真实解析与服务器行为未验证。
6. 动态宿主为虚拟化环境，签名 vmtoolsd 宿主在该环境下的行为可能与真实终端存在差异。

## 证据索引

<details>
<summary>展开 26 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:9642db374a` | 样本分诊 | 样本哈希/imphash、4 段低熵、无壳迹象；总大小 4,301,294 字节 |
| `ref:686064b8dd` | PE 结构解析 | PE32 GUI，镜像仅 180KB，存在约 4.1MB 覆盖数据 |
| `ref:224d493846` | 导入表解析 | 外层导入 ShellExecute/COMCTL32/资源 API，符合安装器/SFX |
| `ref:fcb9d42e5c` | 字符串提取 | 外层含 7z SFX、InstallPath、RunProgram 等配置字符串 |
| `ref:51fcd660cd` | 导入表解析 | GoogleCrashHandler.exe 导入 vmtools.dll 的 27 个导出 |
| `ref:2780679583` | pe.exports | vmtools.dll 的 420 个导出全部转发到 vmtools_c.* |
| `ref:ea519a2246` | 导入表解析 | FirefoxCrashHandler.exe 导入 jli.dll 的 9 个 JLI_* 导出 |
| `ref:6ef34b5f35` | 导入表解析 | jli.dll 导入 DDE 与 VirtualAllocEx/WriteProcessMemory 等注入 API |
| `ref:fdc021d71a` | disasm.function | vmtools.dll 0x100012d0 区域引用 Run 键、rar、curl、intranet[.]gov[.]mn 等字符串 |
| `ref:8251ddeb53` | script | 把 vmtools.dll 中 0x1000b*** 引用映射到明文命令字符串 |
| `ref:ce1327f0ae` | disasm.bytes | iconcaches.mui 起始为构造 GetModuleHandleA 等 API 名的 x64 加载器代码 |
| `ref:55817f6cbd` | 字符串提取 | iconcaches.mui 含 LdrLoadDll/_CorExeMain 等 CLR 加载痕迹 |
| `ref:40ff963d03` | script | 签名核验：GoogleCrashHandler.exe=VMware，FirefoxCrashHandler.exe=Sun，KES.EXE=win.rar GmbH；vmtools.dll/jli.dll 未签名 |
| `ref:edfc488719` | dynamic.sandbox | 隔离动态环境引爆完成，取得时间线、内存转储、网络与遥测产物 |
| `ref:0f5f0b5bad` | dynamic.sandbox | 遥测记录样本进程与 GoogleUpdate.exe 子进程及内存转储 |
| `ref:5ecdc6dd4c` | dynamic.sandbox | 进程创建事件：GoogleCrashHandler.exe/vmtools 链、cmd copy、FirefoxCrashHandler.exe |
| `ref:1ef6c62cc1` | dynamic.sandbox | 进程创建事件：netstat、curl、KES.EXE(RAR) 命令行 |
| `ref:e9e890b9cc` | dynamic.sandbox | KES.EXE 创建 DESKTOP-*.sys 并带密码打包 C/D/E 盘文档 |
| `ref:b8a44919b0` | dynamic.sandbox | HTTP 上传体为 netstat 输出，POST /upload.php 至 intranet[.]gov[.]mn |
| `ref:46a6fc112b` | dynamic.sandbox | 网络日志显示 intranet[.]gov[.]mn 解析与 CURL.EXE 的 443 连接 |
| `ref:1f0835ce3a` | dynamic.sandbox | 首次上传 c:\windows\WindowsUpdate.log 的 curl 命令行 |
| `ref:889764f37f` | script | 提取各 stage2 文件的完整 SHA-256 |
| `c2_evidence:a191d805` | 连接证据提取 | 动态网络监控记录到 2 次到 intranet[.]gov[.]mn:443 的连接尝试；未捕获完整会话 |
| `telemetry:a191d805` | 动态遥测 | 动态遥测记录到：新增服务 2 个（gupdatem、gupdate）；监控组件 注册表事件 23 条；监控组件 进程/文件事件 370 条；ETW 短命进程事件 2 条；系统服务事件 2 条；已过滤工具/系统噪声 20 条 |
| `etw:a191d805:6004` | 进程事件监控 | 短命进程事件：a191d8059e93c0ab479de45cdd91c41b985f9bccd7b2cad9f171fea1c5f19e2e.exe（pid 6004；MD5=8270168D2D0D7ADC047E7761B29A4C76,SHA256=A191D8059E93C0AB479DE45CDD91C41B985F9BCCD7B2CAD9F171FEA1C5F19E2E,IMPHASH=A1A66D588DCF1394354EBF6EC400C223） |
| `etw:a191d805:5520` | 进程事件监控 | 短命进程事件：GoogleUpdate.exe（pid 5520；MD5=54A010C60BE10B65EEE5506720FCCABB,SHA256=9A4B728A0B652056CBD312DD917ADC08C72C89B6F666472F4E3D59A1B8039D89,IMPHASH=B696542CADE53789C2CBED09CE287013） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
