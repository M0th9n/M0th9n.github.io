---
title: "恶意样本分析：ValleyRAT（PE · exe · 76fc9b0b）"
listTitle: "ValleyRAT · 76fc9b0b"
published: 2026-12-02
draft: false
description: "恶意（置信度中）：ValleyRAT · rat/dropper/loader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["ValleyRAT", "rat", "dropper", "loader", "PE"]
family: "ValleyRAT"
behaviors: ["rat", "dropper", "loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ValleyRAT**（存疑） · 置信度 **中**
> 
> 别名：Winos 4.0、Winos、Silver Fox
> 
> 样本是一个 7-Zip 自解压安装包，内含有效 ASUS 签名的正常鼠标代理程序、未签名的同目录 ASUS 业务情报 DLL，以及两个高熵数据文件。动态沙箱中真实引爆后，观察到 SFX 释放并启动 Volt-Synchronizer.exe，进程将整套文件复制到 C:\ProgramData\core_store_v9_rtm 并重启，随后释放并运行冒充 Wondershare PDFelement 的 NeuroA.exe，创建计划任务 web_node_v3_0，且 NeuroA.exe 反复尝试连接 new-label[.]club:3333。该链路具备明确的恶意加载、持久化与远程控制意图。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ValleyRAT** · 别名 Winos 4.0、Winos、Silver Fox · _存疑_ |
| 置信度 | **中** |
| 行为类 | rat · dropper · loader |
| 难度 | medium |
| 首次出现 | 2026-12-02 10:42:08 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">SFX解压执行载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">白加黑侧加载DLL</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">落盘ProgramData</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">创建计划任务持久化</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.005</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">释放运行NeuroA</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d` |
| MD5 | _未记录_ |
| 大小 | 6,684,535 字节（6.4 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `b5a014d7eeb4c2042897567e1288a095` |
| TLSH | _未采集_ |
| 编译时间 | 2010-06-27 07:06:38 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.58（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据；其中 **4** 条静态可得、**8** 条经动态分析取得。

### 1. SFX解压执行载荷

`T1204.002` · 置信度 **高** · 动态

外层 7-Zip 自解压模块将归档释放到 %TEMP% 并自动运行 Volt-Synchronizer.exe，形成无交互执行链。

> **证据**：遥测事件：pid 1232（样本）在 01:30:21 创建 %TEMP%\Volt-Synchronizer.exe；01:30:22 创建子进程 pid 8188。
> 
> **来源**：`ev-000042` · `ev-000041` · `ref:0d59c66d1a`

### 2. 白加黑侧加载DLL

`T1574.002` · 置信度 **高** · 动态

有效 ASUS 签名的 Volt-Synchronizer.exe 从自身目录加载未签名的 AsusBusinessIntelligenceCPPLib.dll，利用 DLL 搜索顺序执行恶意代码。

> **证据**：内存扫描显示 pid 8188/1332 均从 %TEMP% 与 C:\ProgramData\core_store_v9_rtm 加载 AsusBusinessIntelligenceCPPLib.dll；该 DLL 无数字签名，主程序签名有效。
> 
> **来源**：`ev-000042` · `ev-000021` · `ev-000041`

### 3. 落盘ProgramData

`T1036.005` · 置信度 **高** · 动态

进程把自身及同目录 DLL、运行库整体复制到 C:\ProgramData\core_store_v9_rtm，并以该路径重新启动，形成稳定的驻留副本。

> **证据**：遥测事件：pid 8188 于 01:30:35 创建 C:\ProgramData\core_store_v9_rtm\{Volt-Synchronizer.exe, AsusBusinessIntelligenceCPPLib.dll, msvcp_win.dll, ucrtbase.dll}；pid 1332 从该目录启动。
> 
> **来源**：`ev-000042`

### 4. 创建计划任务持久化

`T1053.005` · 置信度 **高** · 动态

驻留副本创建计划任务 web_node_v3_0，写入任务缓存与 .job 文件，用于重启后继续执行。

> **证据**：遥测事件：pid 1332 于 01:31:03 创建 C:\Windows\Tasks\web_node_v3_0.job；随后 svchost 写入 C:\Windows\System32\Tasks\web_node_v3_0。
> 
> **来源**：`ev-000042` · `ev-000044`

### 5. 释放运行NeuroA

`T1204.002` · 置信度 **高** · 动态

驻留副本将 32 位远控载荷写入当前用户目录 %USERPROFILE%\NeuroA.exe 并立即以子进程执行。

> **证据**：遥测事件：pid 1332 于 01:30:56 创建 C:\Users\analyst\NeuroA.exe；01:30:56 创建子进程 pid 2784（镜像 C:\Users\analyst\NeuroA.exe）。
> 
> **来源**：`ev-000042` · `ev-000045`

### 6. 直连C2端口3333

`T1095` · 置信度 **高** · 动态

NeuroA.exe 解析并尝试连接 new-label[.]club，使用非标准 TCP 端口 3333；内存中另有 craft[.]ink、works[.]cc、new-dayz[.]cc 三个备用域名。

> **证据**：网络监控：pid 2784 在 01:31:12—01:32:40 间 5 次请求 TCP 192.0.2[.]123:3333，并出现 new-label[.]club 的 DNS 查询；仅有连接尝试，无完整请求/响应。
> 
> **来源**：`ev-000043` · `ev-000044`

### 7. 内存替换PE头

`T1620` · 置信度 **高** · 动态

载荷在内存中展开后修改 PE 头与入口点，并对代码段打补丁，以规避静态检查。

> **证据**：内存取证：pid 2784 的 0x790000 模块 is_pe_replaced=1、EP/DOS/NT/节表头均被修改；0x770000 模块单节存在 599 处补丁。
> 
> **来源**：`ev-000045`

### 8. 内置UAC与防护削弱

`T1548.002` · 置信度 **中** · 静态

远控载荷内置 UAC 绕过与安全软件干预模块，可提权并尝试关闭 Windows Defender 的实时防护。

> **证据**：内存字符串：modUAC/modUAC64、modWD/modWD64；base64(UTF-16) 解码得到 'Windows Defender(OFF)' 与 '管理员: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.EXE'。
> 
> **来源**：`ev-000044`

### 9. 注入系统进程执行

`T1055` · 置信度 **中** · 静态

载荷包含自定义注入与反向 shell 模块，目标包括 explorer.exe，可在系统进程中执行命令。

> **证据**：内存字符串：%windir%\SysWOW64\explorer.exe、CUSTOMINJECT/CUSTOMINJECTPATH/MINJECTPATH、rshell/rshell64、TinycallProxy/tinystub。
> 
> **来源**：`ev-000044`

### 10. 加密文件藏载荷

`T1027.009` · 置信度 **中** · 静态

SFX 附带 scene-agent.json 与 asset_eng.idx 两个高熵文件，未签名 DLL 静态引用这两个文件名，用于解密/装载后续载荷。

> **证据**：AsusBusinessIntelligenceCPPLib.dll 内含 'scene-agent.json'(0x3029d4) 与 'asset_eng.idx'(0x301e8e)；文件熵分别为 7.96 与 6.79。
> 
> **来源**：`ev-000046` · `ev-000041`

### 11. 伪装PDFelement

`T1036.005` · 置信度 **高** · 动态

远控载荷的版本信息伪装为 Wondershare PDFelement 的 PdfCreator.exe，降低用户与安全产品警觉。

> **证据**：进程元数据：Company=Wondershare、Product=PDFelement、FileDescription=PDF Create Utility、OriginalFileName=PdfCreator、FileVersion=9.1.0.4840。
> 
> **来源**：`ev-000045` · `ev-000042`

### 12. 收集主机与显示信息

`T1082` · 置信度 **中** · 静态

载荷在内存中组织 computer/user/window/monitors 等字段，采集主机名、用户名、系统版本与显示器分辨率/刷新率。

> **证据**：内存字符串：computer、user、window、Windows 10、monitors、name/width/height/rate、\\.\DISPLAY1、主机名 DESKTOP-7QK4M2P。
> 
> **来源**：`ev-000044`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `new-label[.]club` | 3333 | c2 | 静态 | ⏳ 未观测 |
| tcp | `craft[.]ink` | 3333 | c2 | 静态 | ⏳ 未观测 |
| tcp | `works[.]cc` | 3333 | c2 | 静态 | ⏳ 未观测 |
| tcp | `new-dayz[.]cc` | 3333 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\Volt-Synchronizer.exe`（高置信）
- `%TEMP%\AsusBusinessIntelligenceCPPLib.dll`（高置信）
- `%TEMP%\scene-agent.json`（高置信）
- `%TEMP%\asset_eng.idx`（高置信）
- `C:\ProgramData\core_store_v9_rtm\Volt-Synchronizer.exe`（高置信）
- `C:\ProgramData\core_store_v9_rtm\AsusBusinessIntelligenceCPPLib.dll`（高置信）
- `C:\ProgramData\core_store_v9_rtm\msvcp_win.dll`（高置信）
- `C:\ProgramData\core_store_v9_rtm\ucrtbase.dll`（高置信）
- `%USERPROFILE%\NeuroA.exe`（上下文）

**计划任务**

- `web_node_v3_0`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `new-label[.]club;craft[.]ink;works[.]cc;new-dayz[.]cc` | 是 | 静态 |
| `c2_port` | `3333` | 是 | 静态 |
| `install_path` | `C:\ProgramData\core_store_v9_rtm\Volt-Synchronizer.exe` | 是 | 动态 |
| `dropped_payload` | `%USERPROFILE%\NeuroA.exe` | 是 | 动态 |
| `persistence_task` | `web_node_v3_0` | 是 | 动态 |
| `staging_files` | `scene-agent.json;asset_eng.idx` | 是 | 静态 |
| `startup_folder` | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` | 否 | 静态 |
| `module_list` | `modWD;modUAC;modTask;modCreateProcess;modWriteFile;rshell;TinycallProxy;tinyutilitymodule.dll` | 否 | 静态 |
| `masquerade_product` | `Wondershare PDFelement 9.1.0.4840 (PdfCreator)` | 否 | 动态 |
| `candidate_campaign_key` | `WafbPUCHjZA5VJFbTSvfd7FtVN7;2aXFHkqzB1Uczx2J2TWFbkKf56Lo` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `new-label[.]club`、`craft[.]ink`、`works[.]cc`、`new-dayz[.]cc`（端口 3333）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\Volt-Synchronizer.exe`、`%TEMP%\AsusBusinessIntelligenceCPPLib.dll`、`%TEMP%\scene-agent.json` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 计划任务 `web_node_v3_0`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将 Volt-Synchronizer.exe 本身判定为恶意程序：它是有效的 ASUS 签名宿主（ASUS Mouse Agent），被滥用做侧加载。
- 不要称其为勒索软件或加密器：未观察到文件加密、勒索说明或壁纸篡改行为。
- 不要声称已窃取浏览器凭据、钱包或键盘记录：未观察到相关模块或动态数据外传。
- 不要声称实际关闭了 Windows Defender：分析环境基线本身已关闭实时/行为/IOAV 防护，未观测到载荷修改 Defender 配置。
- 不要声称 C2 会话建立成功：仅捕获 DNS 查询与 TCP 连接尝试，没有完整请求/响应或指令交互。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是 |

**局限与待验证**

1. C2 仅有 DNS 查询与 TCP 连接尝试，未捕获完整会话，指令协议与外传能力待进一步验证。
2. 分析环境基线已关闭 Windows Defender 的实时/行为/IOAV 防护，无法区分载荷是否实际执行了关闭防护的动作。
3. 计划任务 web_node_v3_0 的动作命令行未被遥测捕获，仅确认任务文件与任务缓存被创建。
4. scene-agent.json 与 asset_eng.idx 的解密算法未完全还原；NeuroA.exe 仅以内存镜像形式取得，缺少磁盘原始文件哈希。
5. 家族归因基于模块命名、固定安装路径、计划任务名与 C2 形态，与公开 ValleyRAT/Winos 特征相符，但缺少厂商 YARA/多引擎交叉确认。
6. 内存镜像中的模块哈希与磁盘文件哈希可能不完全一致。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | SFX 外层 sha256/md5/sha1/imphash 与文件大小 |
| `ev-000010` | 哈希与指纹 | Volt-Synchronizer.exe (ASUS Mouse Agent) 哈希 |
| `ev-000021` | 哈希与指纹 | AsusBusinessIntelligenceCPPLib.dll 哈希（未签名） |
| `ev-000031` | 哈希与指纹 | 0x790000 NeuroA 内存模块哈希与 Rich 头 |
| `ev-000041` | evidence.record | 7z SFX 配置、归档清单与提取文件哈希/熵 |
| `ev-000042` | evidence.record | 沙箱时间线：进程链、文件落地、计划任务创建 |
| `ev-000043` | evidence.record | 网络监控：new-label[.]club 与 TCP 3333 连接尝试 |
| `ev-000044` | evidence.record | 内存字符串：C2/安装路径/任务名/模块名/Base64 解码字符串 |
| `ev-000045` | evidence.record | 内存取证：PE 头替换/补丁与 PDFelement 伪装元数据 |
| `ev-000046` | evidence.record | DLL 引用 scene-agent.json/asset_eng.idx 的加载链证据 |
| `ref:0d59c66d1a` | 动态分析平台 | 真实动态沙箱引爆与会话产物归档 |
| `telemetry:76fc9b0b` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 145 条；ETW 短命进程事件 3 条；已过滤工具/系统噪声 22 条 |
| `etw:76fc9b0b:1232` | 进程事件监控 | 短命进程事件：76fc9b0b7ccb871239633c5f9214a95f31bdbbbb2005ca58e416ddb9021fab6d.exe（pid 1232；MD5=88E9F5B4BE1ABB4E09CE707A27568EC5,SHA256=76FC9B0B7CCB871239633C5F9214A95F31BDBBBB2005CA58E416DDB9021FAB6D,IMPHASH=B5A014D7EEB4C2042897567E1288A095） |
| `etw:76fc9b0b:8188` | 进程事件监控 | 短命进程事件：Volt-Synchronizer.exe（pid 8188；MD5=1C521B38BD4862F9F288E7133ED112E3,SHA256=705412D5F1215BE59E24A46AE4E8C6698199E61E0EBEC0F5B9EB658C62A34BF4,IMPHASH=C9439B040D57BC0FF8BF514FA9E4B109） |
| `etw:76fc9b0b:1332` | 进程事件监控 | 短命进程事件：Volt-Synchronizer.exe（pid 1332；MD5=1C521B38BD4862F9F288E7133ED112E3,SHA256=705412D5F1215BE59E24A46AE4E8C6698199E61E0EBEC0F5B9EB658C62A34BF4,IMPHASH=C9439B040D57BC0FF8BF514FA9E4B109） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
