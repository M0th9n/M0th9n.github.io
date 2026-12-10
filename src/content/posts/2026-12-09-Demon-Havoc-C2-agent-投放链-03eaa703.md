---
title: "恶意样本分析：Demon （Havoc C2 agent） 投放链（other · msi · 03eaa703）"
listTitle: "Demon (Havoc C2 agent) 投放链 · 03eaa703"
published: 2026-12-09
draft: false
description: "恶意（置信度中）：Demon (Havoc C2 agent) 投放链 · backdoor/loader/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Demon (Havoc C2 agent) 投放链", "backdoor", "loader", "downloader", "MSI"]
family: "Demon (Havoc C2 agent) 投放链"
behaviors: ["backdoor", "loader", "downloader"]
formats: ["MSI"]
verdict: "恶意"
confidence: "中"
analysisMethod: "安装包动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Demon (Havoc C2 agent) 投放链**（存疑） · 置信度 **中**
> 
> 别名：C12 StaticMesh beacon、C12R093、Havox/Demon loader
> 
> 该 MSI 伪装成 Microsoft Edge WebView2 Runtime，实际由 msitools 生成，安装 Python 3.11 与 pywin32 到 %APPDATA%\paldzg8q5le，并通过自定义动作创建计划任务启动 Python 信标。动态沙箱中实际观测到 pythonw.exe 运行 mwktqrxfk.py --install、python.exe 运行 9g24evr9.py、向 Cloudflare Worker 发送 /exec/C12R093 遥测、用 DoH 查询 staticmesh-cdn[.]com，并创建 CiscoWebexUpdateTaskf6b480 计划任务再次拉起信标。信标代码具备远程 PowerShell 执行与反射加载 Demon 载荷能力。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Demon (Havoc C2 agent) 投放链** · 别名 C12 StaticMesh beacon、C12R093、Havox/Demon loader · _存疑_ |
| 置信度 | **中** |
| 行为类 | backdoor · loader · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-07 12:03:17 |
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/03eaa703febbb5fe9f8d8242922220318c164ae9cbdde36f9a99353b9b3c310b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装 WebView2 安装包</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">释放 Python 信标组件</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.006</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">自定义动作拉起信标</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">发送安装遥测请求</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">DoH 隧道轮询 C2</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.004</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `03eaa703febbb5fe9f8d8242922220318c164ae9cbdde36f9a99353b9b3c310b` |
| MD5 | _未记录_ |
| 大小 | 13,501,952 字节（12.9 MB） |
| 类型 | other · `msi` |
| TLSH | `T18ED63395F43B5733D15EBC7BD4E10B29C3112A6A6449186F9E30F86D0CBEAE024EC697` |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **4** 条静态可得、**5** 条经动态分析取得。

### 1. 伪装 WebView2 安装包

`T1036.005` · 置信度 **高** · 静态

MSI 的 SummaryInformation 与 ProductName 均自称 Microsoft Edge WebView2 Runtime，但 Creating Application 为 msitools 0.106，实际安装目录为用户 AppData，而非微软更新组件路径。

> **证据**：MSI Property ProductName=Microsoft Edge WebView2 Runtime; SummaryInformation Name of Creating Application=msitools 0.106; INSTALLDIR=C:\Users\analyst\AppData\Roaming\paldzg8q5le
> 
> **来源**：`ev-000004` · `ref:1fb5409c19` · `ref:7a0b95fce1`

### 2. 释放 Python 信标组件

`T1059.006` · 置信度 **高** · 动态

MSI 向 %APPDATA%\paldzg8q5le 释放 Python 3.11、pywin32 运行时以及 9g24evr9.py、mwktqrxfk.py、dld_qlnblq.py 三个攻击脚本，并写入 python.cat 伪装文件。

> **证据**：msi_install.log: File: C:\Users\analyst\AppData\Roaming\paldzg8q5le\... To be installed; File 表映射 9g24evr9.py/mwktqrxfk.py/dld_qlnblq.py
> 
> **来源**：`ev-000004` · `ref:1fb5409c19` · `ref:460f23cc02`

### 3. 自定义动作拉起信标

`T1053.005` · 置信度 **高** · 动态

InstallExecuteSequence 末尾的自定义动作 A5HXCRIHZHUIB 调用 InstallPLJ0SHVVSB；该 DLL 通过 MsiGetPropertyW 取 INSTALLDIR/UserSID/OriginalDatabase，使用 COM 创建计划任务并执行 pythonw.exe mwktqrxfk.py --install。动态中 pythonw.exe(7844) 随后由任务计划服务拉起。

> **证据**：CustomAction A5HXCRIHZHUIB -> InstallPLJ0SHVVSB @ rva 0x1540; 监控组件 EID 1: pythonw.exe "...\mwktqrxfk.py" --install (parent svchost.exe PID 1252)
> 
> **来源**：`ref:14bcf5c148` · `ref:6325be92cd` · `ref:0de13828a8` · `ref:1fb5409c19`

### 4. 发送安装遥测请求

`T1071.001` · 置信度 **高** · 动态

mwktqrxfk.py 在启动时向 hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093 发送 GET 请求，User-Agent 伪装为 Windows Installer，然后以 DETACHED_PROCESS|CREATE_NO_WINDOW 启动 python.exe 9g24evr9.py。

> **证据**：网络监控: pythonw.exe(7844) TCP 192.0.2[.]123:443 GET /exec/C12R093 Host: nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev; ETW: python.exe 9g24evr9.py parent pythonw.exe
> 
> **来源**：`ref:8cf0c418b3` · `ref:6325be92cd` · `ev-000004`

### 5. DoH 隧道轮询 C2

`T1071.004` · 置信度 **高** · 动态

python.exe(7324) 依次向 1.0.0[.]1、8.8.8[.]8、76.76.2[.]11、76.76.10[.]11、1.1.1[.]1 的 443 端口发送 /dns-query DoH 请求，查询 i<bot>.bC12R093.a3.dC12R093.<hosthex>.staticmesh-cdn[.]com 的 TXT 记录；失败后回退 UDP 8.8.8[.]8:53，并在两分钟后重试。

> **证据**：网络监控: GET /dns-query?dns=... Host: 1.0.0[.]1/8.8.8[.]8/76.76.2[.]11/76.76.10[.]11/1.1.1[.]1 (python.exe PID 7324); UDP TXT request i2be7ea89.bC12R093.a3.dC12R093.4445534b544f502d37514b34.4d3250.staticmesh-cdn[.]com
> 
> **来源**：`ref:8cf0c418b3` · `ev-000003`

### 6. 建立双计划任务持久化

`T1053.005` · 置信度 **高** · 动态

安装阶段写入 Tasks\UserTask_Z8QM4MSEMHXY55；信标第二次轮询时写入 Tasks\CiscoWebexUpdateTaskf6b480，随后任务计划服务在 04:40:29 再次以 pythonw.exe 运行 9g24evr9.py，证明持久化生效。

> **证据**：监控组件 EID 11: svchost.exe(1252) created C:\Windows\System32\Tasks\UserTask_Z8QM4MSEMHXY55 (04:36:20) and Tasks\CiscoWebexUpdateTaskf6b480 (04:38:29); ETW 04:40:29 pythonw.exe 9g24evr9.py parent svchost.exe
> 
> **来源**：`ref:148dcd14a4` · `ref:0de13828a8` · `ref:6325be92cd`

### 7. 远程执行 PowerShell

`T1059.001` · 置信度 **高** · 静态

信标解析 cmd1:CID:TYPE:BASE64 指令，支持 EXEC/CMD 与 KR_EXEC、WIPE/DIE；EXEC 将 base64 内容解码后通过 stdin 交给 powershell -NoProfile -WindowStyle Hidden 执行，WIPE 使用 schtasks/PowerShell 删除计划任务并清理 HKCU Run 键。

> **证据**：9g24evr9.py: _zmeilx Popen powershell -NoProfile -WindowStyle Hidden, stdin=cmd_text; _senbe 接受 EXEC/CMD/KR_EXEC/WIPE; _bcu 删除任务与 Run 值
> 
> **来源**：`ref:2ba7024693` · `ev-000003`

### 8. 反射加载 Demon 载荷

`T1620` · 置信度 **高** · 静态

dld_qlnblq.py 从 zipdl[.]busykifukek2-8psk[.]workers[.]dev 下载 demon_C12R093.dat，跳过 8 字节头后 RC4 解密，修补 @@HAVOX_CF_URL@@ 为 C2 URL，再手动映射节区、修复重定位/导入、VirtualProtect 后直接调用 DllMain。

> **证据**：dld_qlnblq.py: PAYLOAD_URL=.../demon_C12R093.dat; _rc4; patch_cf_url->@@HAVOX_CF_URL@@; reflective_load; VirtualAlloc/VirtualProtect/GetProcAddress; DllMain(base, DLL_PROCESS_ATTACH)
> 
> **来源**：`ref:5f565cc8c5` · `ev-000004`

### 9. 隐藏本机配置与盐值

`T1112` · 置信度 **中** · 静态

信标把 bot_id、seq、通道状态写入安装目录下的 .403af4x6；并按 MachineGuid|COMPUTERNAME|InstallDate 派生 HMAC-SHA256 键，在 HKCU\Software\Classes\CLSID 下生成随机 CLSID 和值名保存 XOR 盐值，避免固定注册表特征。

> **证据**：9g24evr9.py _Cfg(path=.403af4x6), _zvunbu HMAC-SHA256, _bspo 派生 CLSID, _xwwsz/SetValueEx REG_BINARY
> 
> **来源**：`ref:93467ff299` · `ev-000003`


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
| dns | `staticmesh-cdn[.]com` | 53 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://zipdl[.]busykifukek2-8psk[.]workers[.]dev/payloads/demon_C12R093.dat` | 443 | download | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%APPDATA%\paldzg8q5le\`（上下文）
- `%APPDATA%\paldzg8q5le\9g24evr9.py`（上下文）
- `%APPDATA%\paldzg8q5le\mwktqrxfk.py`（上下文）
- `%APPDATA%\paldzg8q5le\dld_qlnblq.py`（上下文）
- `%APPDATA%\paldzg8q5le\.403af4x6`（上下文）
- `%APPDATA%\paldzg8q5le\python.exe`（上下文）
- `%APPDATA%\paldzg8q5le\pythonw.exe`（上下文）
- `%APPDATA%\paldzg8q5le\dld.log`（上下文）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate (持久化回退，值名 EdgeUpdate)`（高置信）
- `HKCU\Software\Classes\CLSID\{<SHA256(MachineGuid|ComputerName|InstallDate|salt) 派生的 CLSID>}\<派生值名> (XOR 盐值存储)`（高置信）

**计划任务**

- `UserTask_Z8QM4MSEMHXY55`（高置信）
- `CiscoWebexUpdateTaskf6b480`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `staticmesh-cdn[.]com; nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev; zipdl[.]busykifukek2-8psk[.]workers[.]dev` | 是 | 静态 |
| `c2_port` | `443 (DoH/HTTPS); 53 (UDP DNS 回退)` | 是 | 静态 |
| `c2_uri` | `/exec/C12R093; /dns-query; /payloads/demon_C12R093.dat` | 是 | 静态 |
| `doh_resolvers` | `1.1.1[.]1, 1.0.0[.]1, 8.8.8[.]8, 8.8.4[.]4, 76.76.2[.]11, 76.76.10[.]11` | 是 | 静态 |
| `build_id` | `C12R093` | 是 | 静态 |
| `install_path` | `%APPDATA%\paldzg8q5le` | 是 | 动态 |
| `config_name` | `.403af4x6` | 否 | 静态 |
| `persistence_task` | `UserTask_Z8QM4MSEMHXY55; CiscoWebexUpdateTaskf6b480; 其他伪装前缀+6 位随机后缀` | 是 | 动态 |
| `persistence_run_key` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate` | 否 | 静态 |
| `encryption_algo` | `RC4 (Demon 载荷); HMAC-SHA256 + XOR (信标本地盐值/配置)` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `staticmesh-cdn[.]com`、`hxxps://nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev/exec/C12R093`、`hxxps://zipdl[.]busykifukek2-8psk[.]workers[.]dev/payloads/demon_C12R093.dat`（端口 53, 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：`%APPDATA%\paldzg8q5le\`、`%APPDATA%\paldzg8q5le\9g24evr9.py`、`%APPDATA%\paldzg8q5le\mwktqrxfk.py` 属受影响/环境路径，仅作排查上下文；结合文件时间与进程树确认是否被利用。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\EdgeUpdate (持久化回退，值名 EdgeUpdate)`、`HKCU\Software\Classes\CLSID\{<SHA256(MachineGuid|ComputerName|InstallDate|salt) 派生的 CLSID>}\<派生值名> (XOR 盐值存储)`；计划任务 `UserTask_Z8QM4MSEMHXY55`、`CiscoWebexUpdateTaskf6b480`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为 MSI 自称 Microsoft Edge WebView2 Runtime 就认定其为合法微软组件；其 msitools 构建信息、AppData 安装路径和实际信标行为均相反。
- 不要把本次分析说成已成功下载或执行 Demon 二级载荷；C2 未下发 KR_EXEC 指令，未取回 demon_C12R093.dat。
- 不要把 PowerShell EXEC 或 WIPE 说成已动态执行；报告中仅有信标源码能力与命令解析证据。
- 不要把 WinDivert1.3 服务或 网络监控 证书写入当作样本行为；它们是分析环境组件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 安装包动态分析 + 静态反编译 |
| 脱壳 | 是 |

**局限与待验证**

1. C2 的 DoH 查询和 Worker GET 请求已在动态沙箱中观测，但 网络监控 未返回有效 TXT/A 指令或业务响应，没有形成完整命令会话；因此 c2 与配置仍标 static + pending_dynamic_verify。
2. 未观察到 Demon 载荷下载、RC4 解密和反射加载全过程；该行为依据 dld_qlnblq.py 源码与字符串推断，需在获得 KR_EXEC 指令后复核。
3. 未观察到 PowerShell EXEC 实际执行、WIPE 或 Run 键回退；这些是信标代码具备的能力，不是本次动态事实。
4. 沙箱采集到 6 个内存转储，但未在本次分析中解析出 Demon 模块；不能据此声称内存中存在 Demon。
5. family 名称与公开 Havoc/Demon 的关系未做外部情报比对；内层载荷缺失导致 uncertain=true。
6. 未使用 YARA 或多引擎扫描，family 置信度为 medium。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000004` | olefile+msilib (script) | 只读解析 MSI Property/CustomAction/File/Directory 表，确认 InstallPLJ0SHVVSB、INSTALLDIR 与三个攻击脚本映射 |
| `ev-000003` | xor-decode (script) | 解码 9g24evr9.py 全部 253 个 _dx 字符串，得到 staticmesh-cdn[.]com、C12R093、.403af4x6、DoH 端点与命令类型 |
| `ev-000001` | decompile.ghidra | 反编译 InstallPLJ0SHVVSB，确认 MsiGetPropertyW/COM/计划任务/pythonw 启动链 |
| `ev-000002` | 字符串提取 | CustomAction DLL 字符串：pythonw.exe、mwktqrxfk.py、UserTask_Z8QM4MSEMHXY55、task XML、--install --relay |
| `ref:6325be92cd` | 动态分析平台 | 动态时间线：msiexec 安装、pythonw(7844)/python.exe(7324) 启动、后续 pythonw(5972) 计划任务重启 |
| `ref:8cf0c418b3` | 网络监控 log | 网络观测：/exec/C12R093 GET、DoH /dns-query 到 5 个解析器、TXT 查询 staticmesh-cdn[.]com |
| `ref:148dcd14a4` | 监控组件 telemetry | 计划任务文件创建 UserTask_Z8QM4MSEMHXY55 与 CiscoWebexUpdateTaskf6b480 |
| `ref:1fb5409c19` | msi_install.log | 安装目录、文件落地、CustomAction 返回 1、安装成功 |
| `ref:460f23cc02` | 7z CAB listing | CAB 包含 348 个文件，含 Python 3.11 运行时、pywin32 与攻击脚本 |
| `c2_evidence:03eaa703` | 连接证据提取 | 动态网络监控记录到 1 次到 nn49e8b1erac[.]lv117wvkvj8ix[.]workers[.]dev:443 的连接尝试；未捕获完整会话 |
| `telemetry:03eaa703` | 动态遥测 | 动态遥测记录到：证书库新增 2 张；监控组件 注册表事件 5 条；监控组件 进程/文件事件 150 条；ETW 短命进程事件 3 条；已过滤工具/系统噪声 34 条 |
| `etw:03eaa703:7844` | 进程事件监控 | 短命进程事件：pythonw.exe（pid 7844；MD5=B7FB4DD9BCDF787D4C1995037257984B,SHA256=D5355E1DE2A5195DCCB1BA524B146AA7705BE71AF18D876819756838251B37B3,IMPHASH=8E1E0D6C8FFE7F2996AB45C2C82CCB07） |
| `etw:03eaa703:7324` | 进程事件监控 | 短命进程事件：python.exe（pid 7324；MD5=36C241133B4DBB462E256E1F71FD3978,SHA256=5F7B89A612C9B8AF1D6456CDFCD1DBE5CA630849E79AEBCED9BEE9A6694952EC,IMPHASH=752594E3AD2FFFFC53E7540C87D44150） |
| `etw:03eaa703:5972` | 进程事件监控 | 短命进程事件：pythonw.exe（pid 5972；MD5=B7FB4DD9BCDF787D4C1995037257984B,SHA256=D5355E1DE2A5195DCCB1BA524B146AA7705BE71AF18D876819756838251B37B3,IMPHASH=8E1E0D6C8FFE7F2996AB45C2C82CCB07） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
