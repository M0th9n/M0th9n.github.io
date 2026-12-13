---
title: "恶意样本分析：SEO-Extension-Loader（PE · exe · 62f9b88d）"
listTitle: "SEO-Extension-Loader · 62f9b88d"
published: 2026-12-12
draft: false
description: "恶意（置信度低）：SEO-Extension-Loader · rat/stealer/adware · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["SEO-Extension-Loader", "rat", "stealer", "adware", "PE"]
family: "SEO-Extension-Loader"
behaviors: ["rat", "stealer", "adware"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SEO-Extension-Loader**（存疑） · 置信度 **低**
> 
> 别名：ClientSync-based SEO campaign、Choziosi/ChromeLoader-like SEO loader
> 
> 样本在隔离 Windows 沙箱中真实启动并持续存活；内存取证显示主模块头被替换、代码段被大规模改写（自解密/自修改），并在进程堆中解出 seo-* 域名池与窗口标题/截屏上报数据。代码层面同时具备 VNC(RFB) 远程桌面、SOCKS5 代理、浏览器扩展安装与扩展黑名单清除、Cookie/登录数据路径访问、安全软件进程枚举、Run 键自启动与 elevation_service 提权等能力，具备远程控制与信息窃取复合特征，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SEO-Extension-Loader** · 别名 ClientSync-based SEO campaign、Choziosi/ChromeLoader-like SEO loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | rat · stealer · adware |
| 难度 | hard |
| 首次出现 | 2026-12-11 12:55:27 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">运行时重写自身映像</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.002</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">补丁系统 ntdll 代码</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">初始化外联与解析栈</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内存解出域名池</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">上报窗口与截屏</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f` |
| MD5 | _未记录_ |
| 大小 | 3,688,960 字节（3.5 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `6c309b003fff3ddfcd2899739717b638` |
| TLSH | `T1BD069E23B9818077D7525230CD2CBB1657EDF67807F299E7B7A49DC96A70CC27A26203` |
| 编译时间 | 2016-04-24 07:38:24 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.69（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据；其中 **7** 条静态可得、**5** 条经动态分析取得。

### 1. 运行时重写自身映像

`T1027.002` · 置信度 **高** · 动态

样本进程启动后主模块头部被整体替换（DOS/文件/NT/入口点/节表均修改），扫描时记录 22995 处代码段补丁，属于运行时解密/自修改映像。

> **证据**：内存扫描器 pid 4872：module ec0000 is_pe_replaced=1，dos_hdr_modified/file_hdr_modified/nt_hdr_modified/ep_modified/sec_hdr_modified=1，patches=22995
> 
> **来源**：`ev-000031` · `ref:05cf69b724`

### 2. 补丁系统 ntdll 代码

`T1562.001` · 置信度 **高** · 动态

运行期对 SysWOW64\ntdll.dll 代码段扫描到 3 处补丁，指向用户态钩子/防御规避行为。

> **证据**：内存扫描器 t3 scan_report：code_scan module 774b0000 (ntdll.dll) patches=3
> 
> **来源**：`ev-000031`

### 3. 初始化外联与解析栈

`T1071` · 置信度 **中** · 动态

运行期加载 ws2_32/dnsapi/mswsock/IPHLPAPI/FWPUCLNT 以及 amsi/credui/bcrypt 等模块，表明启动即初始化 DNS 解析、防火墙查询与外联能力。

> **证据**：内存扫描器 模块清单：C:\Windows\SysWOW64\dnsapi.dll、mswsock.dll、IPHLPAPI.DLL、FWPUCLNT.DLL、amsi.dll、credui.dll
> 
> **来源**：`ev-000031`

### 4. 内存解出域名池

`T1008` · 置信度 **高** · 动态

进程堆中出现解密后的域名池 seo-master[.]club/seo-guide[.]club/seo-tricks[.]ink/seo-boost[.]cc/seo-dynamo[.]cc，与明文配置 tag=seo 对应。

> **证据**：minidump pid 4872 偏移 0x44fd12 附近 UTF-16 字符串 "e[.]club;seo-tricks[.]ink;seo-boost[.]cc;seo-dynamo[.]cc"，0x465f2b/0x465f43 处 seo-master[.]club/seo-guide[.]club
> 
> **来源**：`ev-000030`

### 5. 上报窗口与截屏

`T1113` · 置信度 **高** · 动态

协议 JSON 含 window（base64 编码的 UTF-16 窗口标题）与 jpeg/jpeg_width 字段；运行期堆中出现实际窗口标题（powershell.exe 路径），具备截屏与窗口监控能力。

> **证据**：minidump 0x4248f2 / 0x46ff10：{"tt":...,"ut":...,"it":...,"ts":...,"window":"...cABvAHcAZQByAHMAaABlAGwAbAAuAEUAWABFAA==","jpeg":"","jpeg_width":0}
> 
> **来源**：`ev-000030`

### 6. 内置 VNC 远程桌面

`T1219` · 置信度 **高** · 静态

实现 RFB 003.008/VNCAUTH_ 服务端与剪贴板同步（fclipboard/RClipboardWindow），可向攻击者提供交互式远程桌面。

> **证据**：0x306c48 "RFB 003.008"、0x306e70 "VNCAUTH_"、0x307142 "fclipboard thread id = %d"、0x3072da "RClipboardWindow"
> 
> **来源**：`ev-000027` · `ev-000020`

### 7. 安装浏览器扩展

`T1176` · 置信度 **高** · 静态

含 ChromiumExtensionInstaller、CRX3 SignedData、XPI/manifest.json/messages.json 解析，并改写 extension_telemetry_service_blocklist_state/disable_reasons 以规避扩展黑名单。

> **证据**：0x30bb58 "ChromiumExtensionInstaller"、0x30cc2c "extension_telemetry_service_blocklist_state"、0x2bd310 CRX3/XPI 相关串
> 
> **来源**：`ev-000020` · `ev-000027`

### 8. 访问浏览器凭据文件

`T1555.003` · 置信度 **中** · 静态

代码引用 Chromium/Firefox 的 Cookies、Login Data、Web Data、Local Extension Settings、bookmarkbackups 等路径，具备 Cookie 与登录口令窃取能力。

> **证据**：UTF-16 串表 0x2d45ac bookmarkbackups、0x2d46dc Cookies、0x2d46ec Login Data、0x2d4544 Web Data、0x2cc09c Preferences
> 
> **来源**：`ev-000028` · `ev-000020`

### 9. 枚举安全软件进程

`T1518.001` · 置信度 **高** · 静态

内置 AvastSvc.exe、MsMpEng.exe、CSFalconService.exe、CylanceSvc.exe、mcshield.exe 等安全产品进程名单，用于运行环境检测与规避。

> **证据**：0x308bc0-0x309050 连续 UTF-16 进程名单（AvastSvc.exe/MsMpEng.exe/CSFalconService.exe 等）
> 
> **来源**：`ev-000028`

### 10. Run 键持久化

`T1547.001` · 置信度 **中** · 静态

引用 SOFTWARE\Microsoft\Windows\CurrentVersion\Run 并导入 RegSetValueExW，具备登录自启动持久化能力。

> **证据**：0x2ea028 "Software\Microsoft\Windows\CurrentVersion\Run"；IAT RegSetValueExW@0x2b?（advapi32）
> 
> **来源**：`ev-000028` · `ev-000002`

### 11. 借系统服务提权

`T1548.002` · 置信度 **中** · 静态

使用 elevation_service.exe 与 CreateProcessW 组合，属于借 Chrome Elevation Service 的 UAC 绕过路径。

> **证据**：0x304424 "elevation_service.exe"、0x2d90f0 CreateProcessW、0x304450 "LocalService"
> 
> **来源**：`ev-000028`

### 12. 远程命令执行

`T1059.003` · 置信度 **高** · 静态

通过 cmd.exe /q /u 启动命令行并用命名管道回传输出，提供远程 shell 能力。

> **证据**：0x2d6cc2 "cmd.exe /q /u"、0x2d6ce0 "\\.\pipe\%s"、IAT CreateNamedPipeW/PeekNamedPipe
> 
> **来源**：`ev-000028` · `ev-000002`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| dns | `seo-master[.]club` | - | c2 | 静态 | ⏳ 未观测 |
| dns | `seo-guide[.]club` | - | c2 | 静态 | ⏳ 未观测 |
| dns | `seo-tricks[.]ink` | - | c2 | 静态 | ⏳ 未观测 |
| dns | `seo-boost[.]cc` | - | c2 | 静态 | ⏳ 未观测 |
| dns | `seo-dynamo[.]cc` | - | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%ALLUSERSPROFILE%\Jovise`（高置信）
- `%LOCALAPPDATA%\.clientsync`（上下文）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `seo-master[.]club;seo-guide[.]club;seo-tricks[.]ink;seo-boost[.]cc;seo-dynamo[.]cc` | 是 | 静态 |
| `install_path` | `%ALLUSERSPROFILE%\Jovise` | 是 | 静态 |
| `campaign_tag` | `seo` | 是 | 静态 |
| `build_id` | `main` | 否 | 静态 |
| `config_blob` | `{"tag":"seo","buildId":"main","dd":"%ALLUSERSPROFILE%\\Jovise","ef":"Fivutake","sf":"Defuto","kf":"Lonupuvi","c":"Cusak","ab":"craglspahakay","e":true}` | 是 | 静态 |
| `encryption_algo` | `AES（内置 S-box，BCrypt/CALG_AES；另有 base64/CRC32/SHA-256 常量）` | 否 | 静态 |
| `remote_screen_protocol` | `RFB 003.008 / VNCAUTH_（VNC 服务端）` | 否 | 静态 |
| `proxy` | `SOCKS5（含 SOCKS5 握手/域名与 IPv6 请求处理）` | 否 | 静态 |
| `telemetry_fields` | `tt/ut/it/ts/window(base64 UTF-16 窗口标题)/jpeg/jpeg_width` | 否 | 静态 |
| `browser_extension_installer` | `Chromium CRX3 + Firefox XPI，改写 extension_telemetry_service_blocklist_state / disable_reasons` | 否 | 静态 |
| `autostart` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `seo-master[.]club`、`seo-guide[.]club`、`seo-tricks[.]ink`、`seo-boost[.]cc`；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ALLUSERSPROFILE%\Jovise` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，并与主机服务/计划任务基线比对。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能把 seo-* 域名当作已确认可用的 C2：本次网络监控未捕获到该进程的任何完整请求/响应，域名仅来自静态配置与进程内存。
- 不能声称已经发生远程控制、凭据窃取或扩展实际安装：VNC/SOCKS5/shell/凭据路径均为代码与字符串级能力证据，未见对应运行时行为。
- 不能将其归为勒索/擦除类：没有文件加密、分区破坏或勒索提示的证据。
- 不能仅凭 amsi.dll 被加载就断言已完成 AMSI 绕过：未验证 AmsiScanBuffer 是否被补丁。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 网络监控只记录到系统更新流量，未捕获样本进程的完整请求/响应，C2 可用性与协议细节未验证（c2 标 static + pending_dynamic_verify）。
2. 未观测到 VNC 会话、SOCKS5 代理连接、凭据读取或扩展文件落盘，相关能力仅由代码/字符串/内存数据支撑。
3. 沙箱产物中缺少注册表/服务/证书前后状态差分，Run 键与提权行为未做运行时确认。
4. 内存映像虽被转储，但未能还原出完整可独立运行的脱壳体，静态分析仍受自解密 stub 限制。

## 证据索引

<details>
<summary>展开 27 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 |
| `ev-000002` | scan.imphash | imphash=32e12d5ffb9ce14d04391f33269818ca |
| `ev-000003` | scan.rich | Rich header 14 条工具链记录 |
| `ev-000004` | scan.entropy | .text 熵 6.69 |
| `ev-000005` | scan.entropy | .rdata 熵 5.605 |
| `ev-000006` | scan.entropy | .data 熵 6.264 |
| `ev-000007` | scan.entropy | .fptable 熵 0 |
| `ev-000008` | scan.entropy | .reloc 熵 6.635 |
| `ev-000009` | scan.entropy | .pefr 熵 5.443 |
| `ev-000010` | scan.entropy | hjxkp 熵 4.537 |
| `ev-000011` | PE 结构解析 | section '.pefr' 可写可执行 (W^X)，异常 1 项 |
| `ev-000012` | 样本分诊 | 加壳可能性 20%（W^X 段） |
| `ev-000020` | 字符串提取 | ASCII 8062 / UTF-16 550 条字符串样本 |
| `ev-000021` | 密码学常量识别 | AES S-box @0x2bc5a8 |
| `ev-000022` | 密码学常量识别 | SHA-256 轮常量 |
| `ev-000023` | 密码学常量识别 | TEA/XTEA delta 0x9E3779B9 |
| `ev-000024` | 密码学常量识别 | CRC32 多项式 |
| `ev-000025` | 密码学常量识别 | CRC32 查表项 |
| `ev-000026` | 密码学常量识别 | 标准 base64 字母表 |
| `ev-000027` | 字符串提取 | 内嵌 payload DLL 字符串（节名与 Rich） |
| `ev-000028` | 字符串提取 | 内嵌 x64 模块字符串（无明文） |
| `ev-000029` | 字符串提取 | 内存转储映像字符串（无明文） |
| `ev-000030` | evidence.record | minidump 域名池/配置/窗口截屏 JSON 提取 |
| `ev-000031` | evidence.record | 内存扫描器 主映像替换/ntdll 补丁/网络模块加载 |
| `dynamic_plan:62f9b88d` | PE 结构解析 | 纯字节预检类型 pe_exe，建议档位 static_only，反调试分级 high_confidence_evasion |
| `telemetry:62f9b88d` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 127 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:62f9b88d:4872` | 进程事件监控 | 短命进程事件：62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f.exe（pid 4872；MD5=25CF4BF500D8F63C71262B02F8A8E3A8,SHA256=62F9B88D6F8F0022E67A7F3F6C07CA7421C1837ED6CFA21D81749911FADBE80F,IMPHASH=6C309B003FFF3DDFCD2899739717B638） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
