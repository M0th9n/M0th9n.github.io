---
title: "恶意样本分析：ValleyRAT/Winos 系加载器（候选） · （PE · exe · 2d443cae）"
listTitle: "ValleyRAT/Winos 系加载器（候选） · 2d443cae"
published: 2026-12-04
draft: false
description: "恶意（置信度低）：ValleyRAT/Winos 系加载器（候选） · loader · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["ValleyRAT/Winos 系加载器（候选）", "loader", "PE"]
family: "ValleyRAT/Winos 系加载器（候选）"
behaviors: ["loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ValleyRAT/Winos 系加载器（候选）**（存疑） · 置信度 **低**
> 
> 别名：Silver Fox、银狐、Winos 4.0、ValleyRAT loader
> 
> 样本伪装为合法压缩库 libzipw.dll，将全部 zip* 导出代理到同目录的 libzipw_orig.dll；在宿主调用 zipEX 且原始库返回成功后，它会按自身路径上溯三级目录定位 version.dll 与 msc.dat，分别通过 rundll32 执行前者的 Start 导出、通过 cmd.exe 以 silent 参数执行后者。该代理侧载与双载荷启动逻辑由反编译直接可见，属于恶意加载器。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ValleyRAT/Winos 系加载器（候选）** · 别名 Silver Fox、银狐、Winos 4.0、ValleyRAT loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader |
| 难度 | medium |
| 首次出现 | 2026-12-02 06:38:08 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/2d443cae5cb454ee214a6944f703c338e576252cee375bdd62ee93467f9f7b97/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装 ZIP 组件并代理导出</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">缓存载荷根目录</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1083</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">经 rundll32 启动 DLL 载荷</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.011</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">经 cmd 静默启动 msc.dat</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">隐藏子进程窗口</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `2d443cae5cb454ee214a6944f703c338e576252cee375bdd62ee93467f9f7b97` |
| MD5 | _未记录_ |
| 大小 | 138,752 字节（135.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `33a98ad618a47baccb601974cde0ba55` |
| TLSH | `T134D36C1BB3E500BFE177963989A30645E776B81107609BFF0394536A2F237D19E3AB21` |
| 编译时间 | 2026-11-29 05:11:53 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.49（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **6** 条行为，每条都挂了证据，且全部静态可得。

### 1. 伪装 ZIP 组件并代理导出

`T1036.005` · 置信度 **高** · 静态

DLL 以 libzipw.dll 命名并导出 13 个 zip* 函数；每个导出先调用 FUN_180001100，把自身模块路径末段替换成 libzipw_orig.dll 后用 LoadLibraryW 加载，再通过 GetProcAddress 取同名函数转发。

> **证据**：导出表 dll_name=libzipw.dll、13 个 zip* 导出；FUN_180001100 @RVA 0x1100 调用 LoadLibraryW(libzipw_orig.dll) 与 GetProcAddress；zipBuf2File @RVA 0x14D0 转发同名导出
> 
> **来源**：`ref:e38883cfda` · `ref:a916a9c661` · `ref:d4c2cf1fa1`

### 2. 缓存载荷根目录

`T1083` · 置信度 **高** · 静态

DllMain 在 DLL_PROCESS_ATTACH 时取模块完整路径，连续截断三个路径分量后写入全局宽字符缓冲区 DAT_180021ab0，作为后续 version.dll 与 msc.dat 的查找根目录。

> **证据**：FUN_180001000 @RVA 0x1000 三次调用 FUN_1800027c0(路径, 0x5C) 并写零；FUN_1800027c0 @RVA 0x27C0 为宽字符查找函数
> 
> **来源**：`ref:0909825955` · `ref:cc0ab0bad2` · `ref:15e673ea39`

### 3. 经 rundll32 启动 DLL 载荷

`T1218.011` · 置信度 **高** · 静态

若根目录下存在 version.dll，样本拼出 "%SystemRoot%\System32\rundll32.exe" "<version.dll路径>",Start 并调用 CreateProcessW 执行，从中调用 Start 导出。

> **证据**：FUN_180001360 @RVA 0x1360 使用 0x1800163A0 格式串并调用 FUN_180001230；FUN_180001230 @RVA 0x1230 调用 CreateProcessW
> 
> **来源**：`ref:61db1696d0` · `ref:3381919316` · `ref:2bc3184735`

### 4. 经 cmd 静默启动 msc.dat

`T1059.003` · 置信度 **高** · 静态

若根目录下存在 msc.dat，样本拼出 "%SystemRoot%\System32\cmd.exe" /c ""<msc.dat路径>" silent" 并调用 CreateProcessW 执行，以 silent 参数静默运行。

> **证据**：FUN_180001360 @RVA 0x1360 使用 0x1800163F0 格式串并调用 FUN_180001230；字符串 "%s\msc.dat" 与 " silent" 位于 .rdata RVA 0x16380/0x163F0
> 
> **来源**：`ref:61db1696d0` · `ref:3381919316` · `ref:2bc3184735`

### 5. 隐藏子进程窗口

`T1564.003` · 置信度 **高** · 静态

启动两条载荷路径时，CreateProcessW 的 dwCreationFlags 固定为 0x08000000（CREATE_NO_WINDOW），使子进程不显示窗口。

> **证据**：FUN_180001230 @RVA 0x1230 向 CreateProcessW 传入 0x8000000；dwShowWindow 为 0
> 
> **来源**：`ref:3381919316`

### 6. zipEX 成功后触发载荷

`T1574.001` · 置信度 **高** · 静态

只有当宿主调用代理导出 zipEX 且原始库返回 1 时，才调用 FUN_180001360 执行两条载荷启动路径；其余导出仅做函数转发。

> **证据**：zipEX @RVA 0x1660：调用 FUN_180001100 后经函数指针调用原库 zipEX，返回值为 1 时调用 FUN_180001360
> 
> **来源**：`ref:7c57fe4b63` · `ref:a916a9c661` · `ref:61db1696d0`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `..\..\..\version.dll（相对 DLL 所在目录上溯三级）`（高置信）
- `..\..\..\msc.dat（相对 DLL 所在目录上溯三级）`（高置信）
- `libzipw_orig.dll（与 DLL 同目录）`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `proxy_dll` | `libzipw_orig.dll` | 是 | 静态 |
| `trigger_export` | `zipEX` | 是 | 静态 |
| `payload_1` | `<DLL目录上溯三级>\version.dll` | 是 | 静态 |
| `payload_1_export` | `Start` | 是 | 静态 |
| `payload_2` | `<DLL目录上溯三级>\msc.dat` | 是 | 静态 |
| `payload_2_args` | `silent` | 是 | 静态 |
| `launch_flags` | `CREATE_NO_WINDOW (0x08000000)` | 是 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `..\..\..\version.dll（相对 DLL 所在目录上溯三级）`、`..\..\..\msc.dat（相对 DLL 所在目录上溯三级）`、`libzipw_orig.dll（与 DLL 同目录）` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得因导入 IsDebuggerPresent 或代码中出现 cpuid 就判定样本具备反调试/反虚拟机能力；这些痕迹来自 MSVC 运行库初始化与 CPU 特性检测，未见恶意调用链支撑。
- 样本自身不含网络组件与 C2 地址，不能把 version.dll 或 msc.dat 的后续能力、外联地址归因到本文件。
- 不得将 libzipw_orig.dll 代理视为普通库升级或兼容层；代理用于维持宿主调用，同时掩护 zipEX 成功后的载荷启动逻辑。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 样本为 DLL，需要调用 zipEX 的外部宿主程序加载；沙箱直接投放未产生由样本派生的进程或网络行为，未能取得运行时证据。
2. version.dll 与 msc.dat 不在样本内，无法分析其功能、加密方式与真实 C2，也无法确认后续攻击链。
3. 家族归因缺少家族专属字符串、YARA 命中、配置或厂商命名佐证，仅为行为相似的候选判断。
4. 动态窗口内未捕获到样本相关网络连接，网络监控日志中的 cmd.exe 记录来自分析环境自身的 DNS 清理操作。
5. 反调试相关仅见运行库导入和 cpuid 特性检测，未发现主动反调试逻辑。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:2ef20a8fd1` | 样本分诊 | 哈希、段熵、导入面、结构异常与加壳评分 |
| `ref:b1a94f1bae` | PE 结构解析 | 64 位 DLL、入口 RVA 0x1F70、导出 dll_name、导入表 |
| `ref:e38883cfda` | pe.exports | libzipw.dll 的 13 个 zip* 导出 |
| `ref:1acab1f57b` | 导入表解析 | 仅导入 KERNEL32.dll 的 74 个函数 |
| `ref:2bc3184735` | 字符串提取 | 提取 libzipw_orig.dll、version.dll、msc.dat、rundll32 与 cmd.exe 命令模板 |
| `ref:6bdb23ddbb` | 密码学常量识别 | 未发现密码学常量 |
| `ref:a916a9c661` | decompile.function | FUN_180001100 代理加载 libzipw_orig.dll |
| `ref:0909825955` | decompile.function | FUN_180001000 的 DllMain 截断三级目录并缓存 |
| `ref:15e673ea39` | decompile.function | FUN_180001e30 的 DllMainCRTStartup 调用 FUN_180001000 |
| `ref:cc0ab0bad2` | decompile.function | FUN_1800027c0 为宽字符查找函数 |
| `ref:7c57fe4b63` | decompile.function | zipEX 在原始库返回 1 后调用 FUN_180001360 |
| `ref:61db1696d0` | decompile.function | FUN_180001360 构造并执行 version.dll 与 msc.dat 启动命令 |
| `ref:3381919316` | decompile.function | FUN_180001230 使用 CREATE_NO_WINDOW 调用 CreateProcessW |
| `ref:d4c2cf1fa1` | decompile.function | zipBuf2File 代理转发同名导出 |
| `ref:6954df39c7` | dyn.run | 仿真仅见运行库初始化 API，无文件/网络/注册表行为 |
| `ref:c7452bbf0c` | unpack.antidebug | IsDebuggerPresent 导入与 cpuid 特性检测痕迹 |
| `ref:c6c5bb6895` | 动态分析平台 | 动态投放窗口内无样本派生进程、无内存转储候选、无样本相关网络事件 |
| `telemetry:2d443cae` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 103 条；已过滤工具/系统噪声 22 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
