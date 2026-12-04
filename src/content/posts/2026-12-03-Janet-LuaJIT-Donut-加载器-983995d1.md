---
title: "恶意样本分析：Janet/LuaJIT Donut 加载器（other · bat · 983995d1）"
listTitle: "Janet/LuaJIT Donut 加载器 · 983995d1"
published: 2026-12-03
draft: false
description: "恶意（置信度中）：Janet/LuaJIT Donut 加载器 · loader/dropper · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Janet/LuaJIT Donut 加载器", "loader", "dropper", "Script"]
family: "Janet/LuaJIT Donut 加载器"
behaviors: ["loader", "dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "脚本宿主动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Janet/LuaJIT Donut 加载器**（存疑） · 置信度 **中**
> 
> 别名：JanetLoader、LuaJIT FFI loader、Donut loader
> 
> 批处理脚本经去混淆后呈现完整的恶意加载链：自复制到 %APPDATA%\SystemUpdate\SystemUpdate.bat，写入 HKCU\Environment\UserInitMprLogonScript 实现登录自启，再通过临时 VBS 隐藏重启自身；随后从脚本体内抽取三段 base64，释放 Janet 解释器、Janet 脚本和伪装为 chrome_elf.dll 的 LuaJIT 库，最终解密并内存执行一个 Donut 风格的 .NET 加载器。动态沙箱中已实际观测到文件落地、注册表写入和 cscript 隐藏重启，静态与动态证据一致。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Janet/LuaJIT Donut 加载器** · 别名 JanetLoader、LuaJIT FFI loader、Donut loader · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · dropper |
| 难度 | medium |
| 首次出现 | 2026-12-03 09:00:55 |
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/983995d1244705e312ad774a2fb716eba45adb33bc9e8b33468a086b9df69b7c/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">自复制到AppData</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">写入登录脚本持久化</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1037.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">VBS隐藏重启自身</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">抽取三段内嵌数据</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">释放伪装LuaJIT库</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `983995d1244705e312ad774a2fb716eba45adb33bc9e8b33468a086b9df69b7c` |
| MD5 | _未记录_ |
| 大小 | 2,211,827 字节（2.1 MB） |
| 类型 | other · `bat` |
| TLSH | `T1BFA5C03A8E6B69F91DAC2F4281083D064D1C174703625097FBD054F86FB9E766F2E8B9` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **6** 条静态可得、**3** 条经动态分析取得。

### 1. 自复制到AppData

`T1036.005` · 置信度 **高** · 动态

脚本创建 %APPDATA%\SystemUpdate 目录并把自身复制为 SystemUpdate.bat；沙箱时间线记录到该文件的实际创建事件。

> **证据**：动态时间线 20:09:37.149 文件创建 C:\Users\analyst\AppData\Roaming\SystemUpdate\SystemUpdate.bat；脚本 set DEST_DIR=%APPDATA%\SystemUpdate / copy /y "%~f0" "%DEST_PATH%"
> 
> **来源**：`ref:420fbc85c6` · `ref:efb0a13b79`

### 2. 写入登录脚本持久化

`T1037.001` · 置信度 **高** · 动态

通过 reg add 将 HKCU\Environment\UserInitMprLogonScript 设置为落地副本路径，使登录时自动执行。

> **证据**：动态时间线 20:09:37.560 reg.exe add "HKCU\Environment" /v UserInitMprLogonScript /d "C:\Users\analyst\AppData\Roaming\SystemUpdate\SystemUpdate.bat"；注册表事件 Details 同值
> 
> **来源**：`ref:420fbc85c6` · `ref:efb0a13b79`

### 3. VBS隐藏重启自身

`T1059.005` · 置信度 **高** · 动态

首次运行分支写出 %TEMP%\~run.vbs，内容为 WScript.Shell.Run "cmd /c ""%~f0"" hidden",0,False，并用 cscript //nologo 执行，以隐藏窗口方式重新拉起脚本。

> **证据**：动态时间线 20:09:37.665 创建 ~run.vbs，20:09:37.704 启动 cscript.exe //nologo ...\~run.vbs；脚本 echo CreateObject("WScript.Shell").Run ...
> 
> **来源**：`ref:420fbc85c6` · `ref:efb0a13b79`

### 4. 抽取三段内嵌数据

`T1140` · 置信度 **高** · 静态

使用 :ExtractData 子过程配合 for /f 从脚本自身按 BEGIN_F1/END_F1、F2、F3 标记抽取三段 base64，并以 certutil -decode 或 PowerShell FromBase64String 解码。

> **证据**：去混淆脚本第 37/43/49 行 call :ExtractData ...；第 38 行 certutil -decode，第 40 行 PowerShell [Convert]::FromBase64String
> 
> **来源**：`ref:efb0a13b79`

### 5. 释放伪装LuaJIT库

`T1036.005` · 置信度 **高** · 静态

F3 解压得到 chrome_elf.dll 与 vcruntime140.dll；前者导出表 DLL 名为 LuaJIT.dll，属于借用 Chrome 组件名的伪装，供后续 FFI 调用。

> **证据**：chrome_elf.dll 导出 dll_name=LuaJIT.dll、325 个 lua_* 导出；ZIP 条目 chrome_elf.dll 815616B
> 
> **来源**：`ref:9f26d01a4f` · `ref:efb0a13b79`

### 6. 用Janet执行脚本

`T1059` · 置信度 **高** · 静态

随机命名的 .EXE 实为 janet.exe（导出 436 个 janet_* 符号），脚本以该解释器执行同目录的 .ini（实为 Janet 源码），解释器读取命令行传入的文件路径。

> **证据**：janet.exe 导出表 dll_name=janet.exe, count=436；脚本末尾 "%MY_ZIP%" "%OUT1%" 传 ini 路径
> 
> **来源**：`ref:e245837a64` · `ref:cf77f61daf` · `ref:efb0a13b79`

### 7. 解密Donut加载器

`T1055` · 置信度 **高** · 静态

Janet 脚本经 ffi/context "chrome_elf.dll" 绑定 luaL_newstate/luaL_loadstring/lua_pcall，执行内嵌 Lua；Lua 用 3 字节循环 XOR（18,52,86）解出 92784 字节 shellcode，再 VirtualAlloc(RWX) 并以函数指针调用。

> **证据**：F2 前 7 行 ffi/defbind；Lua 中 embedded_base64 与 y={18;52,86}、t.C.VirtualAlloc(nil,D,0x3000,0x40)、t.cast("void __stdcall*(void)",P)
> 
> **来源**：`ref:efb0a13b79` · `ref:9f26d01a4f`

### 8. 内存执行.NET载荷

`T1620` · 置信度 **中** · 静态

解密后的载荷携带 'ole32;oleaut32;wininet;mscoree;shell32' 模块表与 CLR 版本 v4.0.30319，并含 BYTE*/SIZE_T/VirtualAlloc 类型解析串，属于 Donut 风格的内存反射加载器，用于在进程内加载 .NET 程序集。

> **证据**：shellcode offset 0x249 处模块表字符串；同段含 'v4.0.30319' 与 'PVOID'/'uintptr_t'/'ULONG[1]' 等类型名
> 
> **来源**：`ref:efb0a13b79`

### 9. 清理临时文件

`T1070.004` · 置信度 **中** · 静态

脚本在解码和执行后删除 temp1/temp2/temp3 与 .zip，并用 start /b cmd /c "ping -n 4 127.0.0[.]1 & del ..." 延迟删除 ini 文件。

> **证据**：脚本 del /f /q "%TEMP_DIR%\temp*.txt" 与 start "" /b cmd /c "ping -n 4 127.0.0[.]1 >nul & del /f /q ""%OUT1%"""
> 
> **来源**：`ref:efb0a13b79`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%APPDATA%\SystemUpdate\SystemUpdate.bat`（上下文）
- `%TEMP%\~run.vbs`（高置信）
- `%TEMP%\temp1.txt`（高置信）
- `%TEMP%\temp2.txt`（高置信）
- `%TEMP%\temp3.txt`（高置信）
- `%TEMP%\<20位随机大写字母>.EXE`（高置信）
- `%TEMP%\<20位随机大写字母>.ini`（高置信）
- `%TEMP%\<20位随机大写字母>.zip`（高置信）

**注册表**

- `HKCU\Environment\UserInitMprLogonScript`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `install_path` | `%APPDATA%\SystemUpdate\SystemUpdate.bat` | 是 | 动态 |
| `persistence_registry` | `HKCU\Environment\UserInitMprLogonScript = %APPDATA%\SystemUpdate\SystemUpdate.bat` | 是 | 动态 |
| `loader_executable` | `janet.exe (sha256 3b6dc3deb0255964c04831fbd1008cf79f230c304b32d9f830a0a083224aeb54)` | 是 | 静态 |
| `sidecar_library` | `chrome_elf.dll = LuaJIT.dll (sha256 记录于 provenance)` | 是 | 静态 |
| `encryption_algo` | `内嵌 Lua 载荷使用 3 字节循环 XOR，key = 18,52,86` | 是 | 静态 |
| `payload_loader` | `Donut 风格 shellcode，CLR v4.0.30319，模块 ole32;oleaut32;wininet;mscoree;shell32` | 是 | 静态 |
| `c2_hosts` | `-` | 是 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\~run.vbs`、`%TEMP%\temp1.txt`、`%TEMP%\temp2.txt` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Environment\UserInitMprLogonScript`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为 ransomware/wiper：最终 .NET 载荷未被解密，观测窗口内没有任何加密或破坏文件的行为。
- 不能声称存在已确认的 C2 或外联：网络监控中没有任何来自样本进程的请求或会话，只有系统后台更新流量。
- 不能称为无文件攻击：磁盘上实际落地了 SystemUpdate.bat、~run.vbs、chrome_elf.dll、vcruntime140.dll 等文件。
- 不能把 janet.exe 或 chrome_elf.dll 当作恶意编译产物：二者是合法运行时（Janet / LuaJIT），恶意性在于被改名并用于加载加密载荷。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 脱壳 | 是 |

**局限与待验证**

1. 内嵌数据抽取使用逐行 for /f 处理 2.21MB 脚本，速度很慢；观测窗口内停留在该阶段，未能观察到 janet.exe/LuaJIT/shellcode 的实际执行。
2. 最终 .NET 程序集仍封装在 Donut 加密实例中，未取得明文，因此无法确认其具体功能（窃密、RAT 或其他）。
3. 网络监控中没有任何样本进程的 DNS/HTTP/TCP 会话，C2 地址无法确认，配置中的 c2_hosts 留空。
4. 安全产品遥测中未记录到 Defender/AMSI 告警，无法据此判断查杀结果。
5. 家族名按加载器技术特征命名；由于缺少最终载荷与厂商命名佐证，family.uncertain 为 true。

## 证据索引

<details>
<summary>展开 7 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:cf77f61daf` | 样本分诊 | f1.exe 分诊：sha256 3b6dc3de…、6 个节、无加壳信号、导出 436 个 |
| `ref:9858e7ebbb` | 导入表解析 | f1.exe 导入 15 个 DLL/230 个符号，含 VirtualAlloc/VirtualProtect/LoadLibraryA/CreateProcessA |
| `ref:e245837a64` | pe.exports | f1.exe 导出表 DLL 名为 janet.exe，436 个 janet_* 符号，确认 Janet 运行时 |
| `ref:9f26d01a4f` | pe.exports | chrome_elf.dll 导出表 DLL 名为 LuaJIT.dll，含 luaL_newstate/luaL_loadstring/lua_pcall 等 325 个导出 |
| `ref:420fbc85c6` | 动态分析平台 | 真实沙箱引爆 cmd /c 样本：时间线含 SystemUpdate.bat 创建、reg add UserInitMprLogonScript、~run.vbs 与 cscript 隐藏重启 |
| `ref:efb0a13b79` | evidence.record | 脚本化去混淆与三段 base64 解码：得到 janet.exe/Janet 脚本/LuaJIT ZIP，XOR(18,52,86) 解出 92784B Donut 载荷及哈希 |
| `telemetry:983995d1` | 动态遥测 | 动态遥测记录到：监控组件 注册表事件 1 条；监控组件 进程/文件事件 111 条；已过滤工具/系统噪声 22 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
