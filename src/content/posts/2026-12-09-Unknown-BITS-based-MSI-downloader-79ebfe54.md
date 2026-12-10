---
title: "恶意样本分析：Unknown BITS-based MSI downloader（other · msi · 79ebfe54）"
listTitle: "dropper/downloader · 79ebfe54"
published: 2026-12-09
draft: false
description: "恶意（置信度低）：Unknown BITS-based MSI downloader · dropper/downloader · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["dropper", "downloader", "MSI"]
behaviors: ["dropper", "downloader"]
formats: ["MSI"]
verdict: "恶意"
confidence: "低"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unknown BITS-based MSI downloader**（存疑） · 置信度 **低**
> 
> MSI 安装包以自定义动作释放并运行 Cons.exe；Cons.exe 通过 PEB 遍历与导出名哈希隐藏 API 调用，使用 BITS 组件（CLSID 4991d34b-80a1-4291-83b6-3328366b9097）从 hxxp://139[.]155[.]15[.]230:10004 下载 MicrosoftUpdate.exe 与 msys-2.0.dll 到 C:\Windows\Tasks，再通过 COM 启动下载物，并生成自删除批处理清理痕迹。字符串以自研 PRNG 派生密钥逐字节异或加密，逻辑均由反编译直接证实。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unknown BITS-based MSI downloader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | dropper · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-09 14:49:47 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/79ebfe5431810ff1c8dd68e2fcb9b0d4a79da2b3b3425f2ac17847bdf42c0715/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">MSI 安装后拉起载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">哈希解析隐藏 API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">解密内置 C2 配置</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">探测已落地载荷</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">BITS 后台下载载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1197</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `79ebfe5431810ff1c8dd68e2fcb9b0d4a79da2b3b3425f2ac17847bdf42c0715` |
| MD5 | _未记录_ |
| 大小 | 98,304 字节（96.0 KB） |
| 类型 | other · `msi` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. MSI 安装后拉起载荷

`T1218.007` · 置信度 **高** · 静态

MSI 的 CustomAction LaunchApplication（Type 210，源为已安装文件 ConsExeFile）在 InstallFinalize 后执行，条件为 NOT Installed AND LAUNCHAPP=1，即首次安装即运行 Cons.exe。

> **证据**：MSI CustomAction 表 LaunchApplication=210/ConsExeFile；InstallExecuteSequence 序号 6601
> 
> **来源**：`ref:5b2a82e043`

### 2. 哈希解析隐藏 API

`T1027` · 置信度 **高** · 静态

Cons.exe 不依赖导入表获取敏感 API，而是遍历 PEB 的 InLoadOrderModuleList，解析各模块导出表并对函数名计算自定义哈希，与常量匹配后取函数地址（如 ExitProcess、FindFirstFileA、CoCreateInstance、CoUninitialize）。

> **证据**：FUN_1400010a0 @0x1400010a0 PEB/Ldr 遍历；FUN_140001000 @0x140001000 名称哈希
> 
> **来源**：`ref:814867aeae` · `ref:7213d3dc90` · `ref:48fc01df40`

### 3. 解密内置 C2 配置

`T1027` · 置信度 **高** · 静态

程序用栈上 16 位常量数组配合自研 PRNG 逐字异或，还原出两条下载 URL、落地目录与命令行：hxxp://139[.]155[.]15[.]230:10004/.../MicrosoftUpdate.exe、.../msys-2.0.dll、C:\Windows\Tasks。

> **证据**：main @0x140005760 调用 FUN_140007460/74e0/7560；解密结果见 trace 输出
> 
> **来源**：`ref:59cd7d54f3` · `ref:9ca4dcfb38` · `ref:d85ac40eb5`

### 4. 探测已落地载荷

`T1083` · 置信度 **高** · 静态

使用 FindFirstFileA/FindNextFileA/FindClose 枚举 C:\Windows\Tasks\*，对文件名计算同一哈希，命中两个预置哈希时认为载荷已存在并直接退出，避免重复下载。

> **证据**：FUN_140001450 @0x140001450；hash 0x88dce94d/0x680699eb/0xf52d3a3f 对应 FindFirstFileA/FindNextFileA/FindClose
> 
> **来源**：`ref:da42235f78` · `ref:48fc01df40`

### 5. BITS 后台下载载荷

`T1197` · 置信度 **高** · 静态

通过 CoCreateInstance(CLSID_BackgroundCopyManager, IID_IBackgroundCopyManager) 创建 BITS 任务，任务显示名 BitsDownload，调用 AddFile 将两条 URL 下载到 C:\Windows\Tasks，再 Resume 并轮询 GetState 直到 6（TRANSFERRED）后 Complete。

> **证据**：FUN_140001a20 @0x140001a20；CLSID 4991d34b-80a1-4291-83b6-3328366b9097；内嵌串 BitsDownload
> 
> **来源**：`ref:9853f0710a` · `ref:9ca4dcfb38`

### 6. 伪装微软更新文件

`T1036.005` · 置信度 **高** · 静态

下载物命名为 MicrosoftUpdate.exe 与 msys-2.0.dll，并落在系统任务目录 C:\Windows\Tasks，借助系统目录与微软风格文件名降低怀疑。

> **证据**：解密 URL 末段 MicrosoftUpdate.exe / msys-2.0.dll；落地目录 C:\Windows\Tasks
> 
> **来源**：`ref:9ca4dcfb38` · `ref:a5d825e5e3`

### 7. COM 启动下载载荷

`T1204.002` · 置信度 **中** · 静态

解析命令行后，通过 ole32 加载与哈希解析的 COM 接口创建 ShellWindows 对象（CLSID 9ba05972-f6a8-11cf-a442-00a0c90a8f39 / IID 85cb6900-4d95-11cf-960c-0080c7f4ee85），最终以 "C:\Windows\Tasks\MicrosoftUpdate.exe" ConsoleApplication 形式启动第二段载荷。

> **证据**：FUN_140004250 @0x140004250；CLSID/IID 位于 0x140009b18/0x140009b08；命令行解密于 0x14000660f 后调用
> 
> **来源**：`ref:5476c25db5` · `ref:73b2758737` · `ref:a5d825e5e3`

### 8. 自删除脚本清痕

`T1070.004` · 置信度 **高** · 静态

解密 shell32.dll 与 delself.bat 相关命令（@echo off、timeout /t 2 /nobreak >nul、del "..."、del("%~f0")），将批处理写入临时目录并通过 ShellExecute 执行，删除自身文件。

> **证据**：FUN_140004d20 @0x140004d20；FUN_140006e60/6ee0/7060/70e0/7160/71e0/7260/72e0/7360/73e0 解密串
> 
> **来源**：`ref:ba23d90674` · `ref:5737ab4e45`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/MicrosoftUpdate.exe` | 10004 | download | 静态 | ⏳ 未观测 |
| http | `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/msys-2.0.dll` | 10004 | download | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `C:\Windows\Tasks\MicrosoftUpdate.exe`（高置信）
- `C:\Windows\Tasks\msys-2.0.dll`（高置信）
- `%TEMP%\delself.bat`（高置信）
- `C:\Program Files\YourCompany\Cons\Cons.exe`（高置信）

**注册表**

- `HKCU\Software\YourCompany\Cons\InstallFolder`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `139.155.15[.]230` | 是 | 静态 |
| `c2_port` | `10004` | 是 | 静态 |
| `c2_uri` | `/qwoiruoiusafllqwrou/MicrosoftUpdate.exe;/qwoiruoiusafllqwrou/msys-2.0.dll` | 是 | 静态 |
| `download_path` | `C:\Windows\Tasks` | 是 | 静态 |
| `install_path` | `C:\Program Files\YourCompany\Cons\Cons.exe` | 是 | 静态 |
| `encryption_algo` | `逐字节 XOR，密钥由自定义 PRNG (seed ^ index*0x2c9277b5 经 0x58a2d3eb 混淆后取高位) 派生` | 是 | 静态 |
| `launch_argument` | `ConsoleApplication` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/MicrosoftUpdate.exe`、`hxxp://139[.]155[.]15[.]230:10004/qwoiruoiusafllqwrou/msys-2.0.dll`（端口 10004）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `C:\Windows\Tasks\MicrosoftUpdate.exe`、`C:\Windows\Tasks\msys-2.0.dll`、`%TEMP%\delself.bat` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\YourCompany\Cons\InstallFolder`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得将其判定为勒索软件或窃密程序：反编译中未见文件加密、浏览器凭据/钱包读取、键盘记录等逻辑。
- 不得声称已在动态沙箱中实际观察到 BITS 下载或 C2 会话：本次动态通道超时，未取得时间线与网络日志，所有网络项均为静态还原。
- 不得把 MSI 的 Registry/Shortcut 等常规安装项直接称为持久化后门：它们属于安装器正常写入，真正的执行链是 LaunchApplication 与下载载荷。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**未复现原因**：延迟超过观察窗口。

**局限与待验证**

1. 动态沙箱触发请求超时（-32001），随后产物收集到达任务截止，未取得进程树、网络监控 日志或安装日志，reproduced=false。
2. 因此两条下载 URL 均标记 recoverability=static + pending_dynamic_verify=true；未观测到任何 C2 请求/响应会话。
3. 第二段 MicrosoftUpdate.exe 与 msys-2.0.dll 未取回，无法分析其最终功能。
4. 部分内嵌字符串解密存在单字节漂移（如 shell32.dll 解出首字节偏差、delself.bat 末字节偏差），但上下文与相邻常量可确证语义，未将其作为独立结论依据。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:5b2a82e043` | msilib/table-dump | MSI 表：CustomAction LaunchApplication Type210、File Cons.exe、Media cab1.cab、Registry/Environment |
| `ref:9d0de7d2e6` | PE 结构解析 | Cons.exe PE 画像：AMD64、GUI、6 节、入口 0x7950 |
| `ref:0001a144af` | 导入表解析 | Cons.exe 仅导入 CRT/KERNEL32 少量函数，无网络/进程/文件敏感 API |
| `ref:59cd7d54f3` | decompile.function | main @0x5760：解密 URL/路径/命令行，调用 BITS 下载与后续执行 |
| `ref:da42235f78` | decompile.function | FUN_140001450：枚举 C:\Windows\Tasks 并对文件名哈希比对 |
| `ref:9853f0710a` | decompile.function | FUN_140001a20：IBackgroundCopyManager 创建 BitsDownload 任务并 AddFile/Resume/Complete |
| `ref:814867aeae` | decompile.function | FUN_1400010a0：PEB 模块遍历 + 导出名哈希解析 API |
| `ref:7213d3dc90` | decompile.function | FUN_140001000：导出名/文件名哈希算法 |
| `ref:5476c25db5` | decompile.function | FUN_140004250：ole32/ShellWindows COM 启动下载载荷 |
| `ref:ba23d90674` | decompile.function | FUN_140004d20：写 delself 批处理并 ShellExecute 自删除 |
| `ref:9ca4dcfb38` | script | 按 PRNG 解密 main 内嵌字符串，得到两条 URL 与 C:\Windows\Tasks |
| `ref:a5d825e5e3` | script | 解密命令行：C:\Windows\Tasks\MicrosoftUpdate.exe ConsoleApplication |
| `ref:48fc01df40` | script | 哈希反查：ExitProcess/FindFirstFileA/FindNextFileA/FindClose |
| `ref:5737ab4e45` | script | 解密 ole32.dll/shell32.dll/delself.bat/@echo off 等辅助串 |
| `ref:73b2758737` | script | 读取 GUID：CLSID_ShellWindows 与 IID_IShellWindows |
| `ref:d85ac40eb5` | 字符串提取 | Cons.exe 无可读明文 IOC（配置为加密串） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
