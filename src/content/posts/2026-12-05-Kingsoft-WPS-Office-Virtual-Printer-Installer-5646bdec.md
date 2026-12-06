---
title: "恶意样本分析：Kingsoft WPS Office Virtual Printer Installer（PE · exe · 5646bdec）"
listTitle: "Kingsoft WPS Office Virtual Printer Installer · 5646bdec"
published: 2026-12-05
draft: false
description: "良性（置信度高）：Kingsoft WPS Office Virtual Printer Installer · benign · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["Kingsoft WPS Office Virtual Printer Installer", "PE"]
family: "Kingsoft WPS Office Virtual Printer Installer"
behaviors: []
formats: ["PE"]
verdict: "良性"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!NOTE]
> **判定：良性** · 家族 **Kingsoft WPS Office Virtual Printer Installer** · 置信度 **高**
> 
> 别名：WPS Office 虚拟打印机安装组件、kvpins64.exe、Kvpins
> 
> 样本为金山 WPS Office 的虚拟打印机安装/卸载组件 kvpins64.exe：版本资源声明的公司为 Zhuhai Kingsoft Office Software、产品为 WPS Office，Authenticode 签名校验有效且带 DigiCert 时间戳；反编译可见其命令行仅接受 /i、/u、/f，非管理员时通过 runas 自提升，随后启动 Print Spooler、复制驱动文件、调用 AddPrinterDriverW/AddPrinterW 创建虚拟打印机，并通过内嵌 VBScript 复制或删除 kvpet.exe。未发现网络外联、进程注入、持久化自启动或数据窃取逻辑。动态运行仅观察到加载器初始化，未出现恶意行为。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Kingsoft WPS Office Virtual Printer Installer** · 别名 WPS Office 虚拟打印机安装组件、kvpins64.exe、Kvpins |
| 置信度 | **高** |
| 行为类 | benign |
| 难度 | easy |
| 首次出现 | 2026-12-04 23:34:31 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">执行内嵌 VBScript</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">复制驱动文件到打印目录</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">注册虚拟打印机驱动</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">创建虚拟打印机</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">运行期仅完成加载</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568` |
| MD5 | _未记录_ |
| 大小 | 361,976 字节（353.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `414fa1b73bd09571e84d9fcc476f07e6` |
| TLSH | `T19E74AE56B3A81CE9E837C1388D529A16E7B27C510720D7DF1364876AAF736E0AD3DB10` |
| 编译时间 | 2026-04-23 05:11:53 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 7.63（`.data`） · **高熵** |
| PDB 路径 | `H:\pub_18tol\master_kso_v12\Build\Release_x64\WPSOffice\office6\kvprinter\kvpins64.pdb` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 执行内嵌 VBScript

`T1059.005` · 置信度 **高** · 静态

通过静态导入的 kvpvbsext64.dll!ScriptInterpreter::RunScript 执行内嵌 VBScript；Install 函数把 kvpet.exe 复制到驱动目录，Uninstall 函数删除该文件。

> **证据**：内嵌脚本字符串 off 0x2a793（Function Install）与 off 0x2a8c8（Function Uninstall）；导入表 iat_rva 0x2b400 指向 kvpvbsext64.dll!RunScript；UninstallRoutine @0x140009440 调用 FUN_140001220 执行脚本。
> 
> **来源**：`ref:8a2db14cd5` · `ref:b2a85a1e49` · `ref:2d140bdb26`

### 2. 复制驱动文件到打印目录

`T1543` · 置信度 **高** · 静态

FUN_140005c40 将驱动相关文件复制到 Spooler 驱动目录，覆盖 x64 与 w32x86 分支并处理目标文件占用后的重试。

> **证据**：FUN_140005c40 @0x140005c40 调用 CopyFileW；驱动目录字符串 off 0x29c60（spool\DRIVERS\x64）与 off 0x29c88（spool\DRIVERS\w32x86）。
> 
> **来源**：`ref:0d2013fd17` · `ref:b2a85a1e49` · `ref:a78579a2b7`

### 3. 注册虚拟打印机驱动

`T1543` · 置信度 **高** · 静态

构造 PRINTER_INFO/DRIVER_INFO 数据后调用 AddPrinterDriverW 向 Print Spooler 注册 WinPrint 驱动。

> **证据**：FUN_140005c40 内 AddPrinterDriverW 调用位于 0x14000604b；WINSPOOL.DRV 延迟导入包含 AddPrinterDriverW/GetPrinterDriverDirectoryW。
> 
> **来源**：`ref:0d2013fd17` · `ref:a78579a2b7`

### 4. 创建虚拟打印机

`T1543` · 置信度 **高** · 静态

FUN_140006160 组装 PRINTER_INFO_2W 并调用 AddPrinterW 创建数据格式为 NT EMF 1.006、打印处理器为 WinPrint 的虚拟打印机；已存在时返回错误码 0x70a。

> **证据**：FUN_140006160 @0x140006160 中 L"NT EMF 1.006"、L"WinPrint" 与 AddPrinterW 调用（0x14000645b）。
> 
> **来源**：`ref:4599d75c8c` · `ref:a78579a2b7`

### 5. 启动打印后台服务

`T1543.003` · 置信度 **高** · 静态

通过 OpenSCManagerW/OpenServiceW/StartServiceW 查询并启动 Spooler 服务，再枚举现有打印机以判断是否已安装。

> **证据**：UninstallRoutine 开头调用 FUN_1400031f0 启动打印服务；ADVAPI32 OpenServiceW/StartServiceW 交叉引用位于 0x3244–0x3323。
> 
> **来源**：`ref:8a2db14cd5` · `ref:a78579a2b7`

### 6. 写入金山打印配置

`T1112` · 置信度 **高** · 静态

向 HKLM\SOFTWARE\Kingsoft\Kvp\<product> 写入 virtualprinterversion、installresult 等安装状态值。

> **证据**：注册表路径字符串 off 0x29ce0；RegCreateKeyExW/RegSetValueExW 交叉引用位于 0xeabf、0xc0a5–0xc313；值名 virtualprinterversion/installresult 位于 off 0x2b210/0x2b228。
> 
> **来源**：`ref:b2a85a1e49` · `ref:a78579a2b7`

### 7. 管理员权限自提升

`T1548.002` · 置信度 **高** · 静态

命令行接受 /i、/u、/f；先用 AllocateAndInitializeSid 与 CheckTokenMembership 判断 Administrators 组成员，非管理员时以 ShellExecuteExW + lpVerb="runas" 重新拉起自身并等待退出码。

> **证据**：FUN_140009460 @0x140009460：AllocateAndInitializeSid(0x20,0x220)、CheckTokenMembership、ShellExecuteExW("runas")、WaitForSingleObject。
> 
> **来源**：`ref:2c5fba2e52` · `ref:2d140bdb26`

### 8. 运行期仅完成加载

`T1204.002` · 置信度 **高** · 动态

隔离环境内进程以新 PID 启动后仅加载自身、ntdll、kernel32、KERNELBASE、apphelp 五个模块；未加载 kvpvbsext64.dll，未派生子进程，内存扫描未发现注入、IAT hook 或篡改。

> **证据**：动态时间线记录候选 PID 8136；内存扫描摘要 Total suspicious 0、Hooked 0、Implanted 0；模块列表仅 5 项。
> 
> **来源**：`ref:374a168e43` · `ref:eafec03f79`

### 9. 运行期无网络外联

`T1071` · 置信度 **高** · 动态

网络监控日志中未出现样本 PID 或样本哈希的连接记录，样本自身未发出 DNS/HTTP/TCP 请求；日志中的流量均来自 Windows Update、Edge 等系统进程。

> **证据**：网络监控日志中 8136 与样本哈希的匹配计数为 0；进程事件仅包含启动与两次内存转储，无样本网络行为。
> 
> **来源**：`ref:374a168e43` · `ref:eafec03f79`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%WINDIR%\System32\spool\drivers\x64\3\kvpet<product_postfix>.exe`（高置信）
- `%WINDIR%\System32\spool\drivers\x64\3\kvpdrv.dll`（高置信）
- `%WINDIR%\System32\spool\drivers\x64\3\kvpui.dll`（高置信）

**注册表**

- `HKLM\SOFTWARE\Kingsoft\Kvp\<product>`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print\Printers\<printer>`（高置信）

**服务**

- `Spooler`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `install_path` | `%WINDIR%\System32\spool\drivers\x64\3` | 是 | 静态 |
| `driver_files` | `kvpdrv.dll, kvpui.dll, kvpet.exe` | 是 | 静态 |
| `script_engine` | `kvpvbsext64.dll (ScriptInterpreter::RunScript)` | 是 | 静态 |
| `registry_key` | `HKLM\SOFTWARE\Kingsoft\Kvp\<product>` | 否 | 静态 |
| `printer_datatype` | `NT EMF 1.006 / WinPrint` | 否 | 静态 |
| `command_line` | `/i 安装, /u 卸载, /f 强制; 非管理员时以 runas 重新拉起自身` | 否 | 静态 |
| `encryption_algo` | `none` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%WINDIR%\System32\spool\drivers\x64\3\kvpet<product_postfix>.exe`、`%WINDIR%\System32\spool\drivers\x64\3\kvpdrv.dll`、`%WINDIR%\System32\spool\drivers\x64\3\kvpui.dll` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKLM\SOFTWARE\Kingsoft\Kvp\<product>`、`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print\Printers\<printer>`；服务 `Spooler`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能因 .data 段熵值 7.634 或存在 AddPrinterDriverW/AddPrinterW 就判定为恶意驱动释放器；该段实为内嵌 GIF89a 图片，相关 API 用于安装 WPS 虚拟打印机。
- 不能把 kvpvbsext64.dll 的 RunScript 与内嵌 VBScript 判为脚本木马；脚本仅执行 kvpet.exe 的复制与删除。
- 不能把签名主体 Kingsoft 视为签名盗用或白加黑样本；签名校验为 Valid，证书链到 DigiCert，且含时间戳。
- 不能把网络监控日志中的 Windows Update/Edge 流量归因于样本；日志中不含样本 PID 或哈希。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 隔离环境缺少 WPS 同目录的 kvpvbsext64.dll、kvpet.exe 与驱动文件，样本停留在加载器阶段，未能复现 AddPrinterDriverW/AddPrinterW 与 VBScript 安装流程。
2. 未观测到打印机实际创建、注册表写入或服务启动等安装副作用，相关行为均由反编译与字符串交叉引用得出，标为 static。
3. 未验证驱动二进制本身的签名与行为；本报告仅覆盖当前可执行文件，未包含其复制/加载的外部驱动与脚本组件。
4. 内嵌 GIF 图片导致 .data 段熵值偏高，不能据此推断加密载荷。
5. ATT&CK 编号用于描述通用安装与执行模式，不代表样本具有恶意意图。

## 证据索引

<details>
<summary>展开 22 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568, md5=ce9ae6eb53bedb8e6457f404e574b1cd |
| `ev-000002` | scan.imphash | imphash=414fa1b73bd09571e84d9fcc476f07e6 |
| `ev-000003` | scan.rich | Rich header 16 条 MSVC 工具链记录，richhash=19479e9b883e78c3931847029cab89c7 |
| `ev-000006` | scan.entropy | .data 段熵 7.634（高），后续解析确认为内嵌 GIF89a 图片 |
| `ev-000015` | decompile.function | 反编译 UninstallRoutine @0x140009440：启动打印服务、枚举/删除打印机与驱动、删除端口、执行卸载脚本 |
| `ev-000016` | decompile.function | 反编译 FUN_140005c40 @0x140005c40：复制驱动文件并调用 AddPrinterDriverW |
| `ev-000017` | decompile.function | 反编译 FUN_140006160 @0x140006160：以 NT EMF 1.006/WinPrint 调用 AddPrinterW 创建虚拟打印机 |
| `ev-000018` | decompile.function | 反编译 FUN_140009460 @0x140009460：解析 /i、/u、/f，检查管理员组，非管理员时 runas 自提升 |
| `ev-000019` | decompile.function | 反编译 FUN_14000f710 @0x14000f710：以 Open 动词启动外部程序并等待退出码 |
| `ev-000020` | evidence.record | 解析版本资源、PDB、内嵌 VBScript、.data GIF89a 起始标记 |
| `ev-000021` | evidence.record | 解析动态时间线与内存/网络产物：PID 8136、5 个模块、suspicious=0、无子进程、无样本网络记录 |
| `ev-000022` | evidence.record | capstone 导入 thunk 交叉引用：WINSPOOL/ADVAPI32 打印与注册表调用，无网络与注入 API |
| `34ae3a9d2b` | PE 结构解析 | PE64 GUI 可执行，8 个节区，入口 0x1564c，导出 1 个，导入 2 个 DLL，无结构异常 |
| `2d140bdb26` | 导入表解析 | 静态导入 kvpvbsext64.dll!ScriptInterpreter::RunScript 与 KERNEL32 127 个函数；延迟导入 WINSPOOL/ADVAPI32/SHELL32 等 |
| `1d18c10aa5` | pe.exports | 导出 UninstallRoutine（序号 1，RVA 0x9440），DLL 名 kvpins64.exe |
| `ae3b493989` | 字符串提取 | ASCII 1753 条 / UTF16 486 条；命中仅为字母表序列，非 flag |
| `e673b2ddd3` | 密码学常量识别 | 未发现 AES/SHA/MD5/TEA/CRC/base64 常量 |
| `fcf01657c0` | dyn.run | 仿真仅执行 CRT 初始化与 gdiplus 加载，无文件/网络/注册表行为 |
| `0395cddfd9` | authenticode | Get-AuthenticodeSignature：Status=Valid，签名主体 Zhuhai Kingsoft Office Software Co., Ltd.，颁发者 DigiCert，含时间戳证书 |
| `eafec03f79` | 动态分析平台 | 动态时间线：PID 8136 启动，无子进程；两轮内存转储完成；无 hollows；已回滚 |
| `telemetry:5646bdec` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 110 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:5646bdec:8136` | 进程事件监控 | 短命进程事件：5646bdecee120f0a84b53ba7de1657559ea033fd74bf00116f41df72ddc08568.exe（pid 8136；MD5=CE9AE6EB53BEDB8E6457F404E574B1CD,SHA256=5646BDECEE120F0A84B53BA7DE1657559EA033FD74BF00116F41DF72DDC08568,IMPHASH=414FA1B73BD09571E84D9FCC476F07E6） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
