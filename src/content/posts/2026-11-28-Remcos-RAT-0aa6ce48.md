---
title: "恶意样本分析：Remcos RAT（other · vbe · 0aa6ce48）"
published: 2026-11-28
draft: false
description: "恶意（置信度高）：Remcos RAT · rat/stealer/backdoor · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["Remcos","rat","stealer","backdoor","Script"]
listTitle: "Remcos RAT · 0aa6ce48"
family: "Remcos"
behaviors: ["rat","stealer","backdoor"]
formats: ["Script"]
verdict: "恶意"
confidence: "高"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Remcos RAT** · 置信度 **高**
> 
> 别名：Remcos、Remcos Pro、Remcos 7.3.1 Pro、Remote Control System
> 
> 外层文件伪装为 .vbe，实际是明文 VBScript；经 Base64→GZip→AES-256-CBC→Base64+XOR 逐层还原出 .NET 加载器与原生 PE32。最终载荷内含 Remcos 版本横幅、BreakingSecurity.net 版权、RemcosMsgWindowClass，并具备键盘记录、浏览器凭据/Cookie 窃取、屏幕与音视频采集、注册表自启、UAC 绕过和远程控制能力，判定为远控木马。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Remcos RAT** · 别名 Remcos、Remcos Pro、Remcos 7.3.1 Pro、Remote Control System |
| 置信度 | **高** |
| 行为类 | rat · stealer · backdoor |
| 难度 | medium |
| 首次出现 | 2026-11-25 17:39:12 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/0aa6ce489af25425df679df31af8c71a73ee193826266daa4ec68be704c0c094/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">多层载荷解密</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">反射加载.NET程序集</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">借可信宿主执行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内存加载Remcos</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">读取加密SETTINGS</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `0aa6ce489af25425df679df31af8c71a73ee193826266daa4ec68be704c0c094` |
| MD5 | _未记录_ |
| 大小 | 3,401,690 字节（3.2 MB） |
| 类型 | other · `vbe` |

## 行为分析

共 **12** 条行为，每条都挂了证据，且全部静态可得。

### 1. 多层载荷解密

`T1027` · 置信度 **高** · 静态

外层 .vbe 为明文 VBScript，将内嵌 Base64 解码为 PowerShell；该脚本再按 GZip→AES-256-CBC→Base64+XOR 逐层还原 .NET 加载器与原生载荷。

> **证据**：stage1 内嵌 Base64 长 3,397,800 字符；stage1 内 GZipStream/Invoke-AesDecrypt；stage2 ConvertFrom-MaskedBlob 使用 XOR 密钥 WWaDazKR6@@^^
> 
> **来源**：`ref:e5061c066b` · `ref:412f36d3e1` · `ref:4cba42412d` · `ev-000006`

### 2. 反射加载.NET程序集

`T1620` · 置信度 **高** · 静态

通过 [Reflection.Assembly]::Load 加载内存中的托管程序集，并以类型 MACHINEE.WHORE、方法 LAUNCHER 反射调用。

> **证据**：stage2 Invoke-InMemoryAssembly 调用 Assembly.Load/GetMethod/Invoke；TypeName 'MACHINEE.WHORE'，MethodName 'LAUNCHER'
> 
> **来源**：`ref:b64c600fec` · `ref:024bf496b4`

### 3. 借可信宿主执行

`T1218` · 置信度 **高** · 静态

以 C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe 作为宿主启动，并把原生载荷字节作为参数传入，规避普通命令行特征。

> **证据**：stage2 $hostExe = 'C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe'；$callArgs=@($hostExe,$extraData)
> 
> **来源**：`ref:b64c600fec`

### 4. 内存加载Remcos

`T1055` · 置信度 **高** · 静态

.NET LAUNCHER 将 537,600 字节原生 PE 映射进内存并跳转执行，落盘形态为 Remcos 7.3.1 Pro 客户端。

> **证据**：stage3_assembly.dll 含 nativeEntry/nativeSizeOfCode/shellcode/targetPath 字段；stage3_extradata.bin 为 PE32 GUI，大小 537600，入口 RVA 0x3ec04
> 
> **来源**：`ref:2d9d0ff0f7` · `ref:024bf496b4` · `ref:458d80c849`

### 5. 读取加密SETTINGS

`T1140` · 置信度 **高** · 静态

运行期通过 FindResourceA/LoadResource/LockResource 读取 RCDATA "SETTINGS"（0x4d3 字节），随后在内存中解析配置。

> **证据**：仿真调用 FindResourceA(0x400000,"SETTINGS",0xa)，SizeofResource 返回 0x4d3；0x1fa84 处资源加载例程
> 
> **来源**：`ref:96b1d853b8` · `ref:ef90681e2d` · `ref:e2c4784e2c`

### 6. 键盘记录

`T1056.001` · 置信度 **高** · 静态

安装键盘钩子并记录按键，支持在线与离线两种模式，并把窗口标题与按键写入日志。

> **证据**：导入 SetWindowsHookExA/GetKeyboardState/ToUnicodeEx；字符串 Offline/Online Keylogger Started、[BckSp]/[Enter]
> 
> **来源**：`ref:f421510179` · `ref:69b8ccd5cb`

### 7. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

枚举 Chrome/Edge/Brave/Yandex/Opera/Firefox 用户目录，读取 Login Data、Cookies、logins.json、key3.db、cookies.sqlite。

> **证据**：字符串 \Login Data、\Network\Cookies、\Mozilla\Firefox\Profiles\、\logins.json、StoredLogins
> 
> **来源**：`ref:86b098058c` · `ref:06724a1433`

### 8. 采集屏幕与音视频

`T1113/T1123/T1125` · 置信度 **高** · 静态

使用 GDI/GDI+ 截屏并编码为 JPEG/PNG，调用 waveIn* 采集麦克风，并通过摄像头相关接口获取画面。

> **证据**：导入 BitBlt/CreateCompatibleBitmap/GdipSaveImageToStream/waveInOpen/PlaySoundW；字符串 image/jpeg、image/png、wnd_/time_ 文件名模板
> 
> **来源**：`ref:f421510179` · `ref:06724a1433`

### 9. 监控剪贴板

`T1115` · 置信度 **高** · 静态

读取并改写剪贴板内容，记录复制与粘贴的文本，附加 [Text copied to clipboard]/[Text pasted from clipboard] 标记。

> **证据**：导入 OpenClipboard/GetClipboardData/SetClipboardData；字符串 [End of clipboard]、[Text pasted from clipboard]
> 
> **来源**：`ref:f421510179` · `ref:69b8ccd5cb`

### 10. 注册表Run键持久化

`T1547.001` · 置信度 **高** · 静态

向 HKCU/HKLM 的 Run 以及 Policies\Explorer\Run 写入启动项，实现开机自启。

> **证据**：字符串 Software\Microsoft\Windows\CurrentVersion\Run\、...\Policies\Explorer\Run\
> 
> **来源**：`ref:06724a1433`

### 11. UAC提权绕过

`T1548.002` · 置信度 **中** · 静态

通过 COM 接口 {3E5FC7F9-9A51-4367-9063-A120244FBEC7} 与 Elevation:Administrator!new: 触发 ICMLuaUtil 提权。

> **证据**：字符串 'Elevation:Administrator!new:' 与 CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
> 
> **来源**：`ref:06724a1433`

### 12. 看门狗与自删除

`T1070.004` · 置信度 **中** · 静态

以 aspnet_compiler 为哨兵进程轮询，进程退出后重启载荷；并通过临时 VBS 脚本延时删除自身与释放文件。

> **证据**：stage2 Start-WatchLoop 哨兵 aspnet_compiler；字符串 Remcos restarted by watchdog!、h.vbs、update.vbs、fso.DeleteFile(Wscript.ScriptFullName)
> 
> **来源**：`ref:b64c600fec` · `ref:69b8ccd5cb` · `ref:06724a1433`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

**落地路径**

- `C:\Temp\<8位随机大写字母>.ps1`
- `%TEMP%\h.vbs`
- `%TEMP%\update.vbs`
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Login Data`
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\<profile>\Network\Cookies`
- `%APPDATA%\Mozilla\Firefox\Profiles\<profile>\logins.json`
- `%TEMP%\sysinfo.txt`

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<值名>`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\<值名>`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\<值名>`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `-` | 是 | 静态 |
| `mutex` | `-` | 否 | 静态 |
| `encryption_algo` | `AES-256-CBC/PKCS7；Base64+重复密钥 XOR；SHA-256 完整性校验` | 否 | 静态 |
| `loader_host` | `C:\Windows\Microsoft[.]NET\Framework\v4.0.30319\aspnet_compiler.exe` | 是 | 静态 |
| `watchdog_sentinel` | `aspnet_compiler` | 否 | 静态 |
| `settings_resource` | `RCDATA "SETTINGS"（1235 字节，已加密）` | 是 | 静态 |
| `ip_geo_lookup_url` | `hxxps://pro.ip-api[.]com/line/?key=QPVvv1rHQJD2pd2&fields=25948155` | 否 | 静态 |
| `product_version` | `Remcos 7.3.1 Pro` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭出现 AES/SHA-256 常量判定为勒索软件：这些算法用于载荷与配置保护，未发现文件加密循环或勒索信。
- 未从加密的 SETTINGS 资源恢复出主控地址，不得声称具体 C2 域名、IP 或端口。
- 本次未在真实主机引爆，仿真仅覆盖初始化与资源读取，不能声称已观测到真实网络连接、持久化写入或数据外传。
- aspnet_compiler.exe 是系统自带 .NET 组件，被用作宿主并不代表样本行为良性。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 是（stage2 `e3e3469bb6ccef5c3232eaa642c1c415e9704fea289cab4808c09f14471bd49a`） |

**局限与待验证**

1. 本次为纯静态分析与安全仿真，未启用真实动态通道，样本未在真实主机引爆，故无网络会话、内存转储或持久化落地的运行时证据。
2. RCDATA "SETTINGS"（1235 字节，熵 7.83）使用非公开/编译期密钥加密，尝试常见 RC4/XOR/AES 密钥假设均未还原，C2 与 mutex 未能恢复。
3. .NET 反编译引擎未能解析该程序集（返回函数列表为空），LAUNCHER 的加载细节依据其字符串、PowerShell 调用链和原生载荷结构推断。
4. ip-api 查询地址仅来自静态 UTF-16 字符串，未观测到实际请求；不能将其等同于主控服务器。

## 证据索引

<details>
<summary>展开 19 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000006` | evidence.record | 静态解包链：VBScript→Base64→PowerShell→GZip+AES→stage2→Base64+XOR→.NET 加载器+原生 PE，含各级 SHA-256 |
| `ref:710e0a7299` | bash | 读取 .vbe 头部，确认为明文 VBScript（Option Explicit / CreateObject） |
| `ref:e5061c066b` | bash | 提取并 Base64 解码内嵌 payload，得到 stage1 PowerShell（sha256 5fc2...） |
| `ref:412f36d3e1` | bash | stage1 脚本逻辑：GZip + AES-256-CBC 解密，含 key/iv/sha256 常量 |
| `ref:4cba42412d` | bash | AES 解密 stage2 成功（sha256 29ed...） |
| `ref:b64c600fec` | bash | stage2 逻辑：XOR 解码、反射加载 MACHINEE.WHORE::LAUNCHER、aspnet_compiler 宿主、看门狗 |
| `ref:2d9d0ff0f7` | bash | 还原 .NET 加载器（53760B, PE32 .NET）与原生载荷（537600B, PE32 GUI） |
| `ref:872963178b` | PE 结构解析 | .NET 加载器结构：PE32 DLL，1 个导入 DLL，入口 RVA 0xe5ee |
| `ref:458d80c849` | PE 结构解析 | 原生载荷结构：PE32 GUI，5 段，入口 RVA 0x3ec04，含 TLS/资源/重定位 |
| `ref:f421510179` | 导入表解析 | 导入面：键盘钩子、剪贴板、GDI/GDI+ 截屏、waveIn 录音、WinINet/urlmon、注册表、进程/线程操作 |
| `ev-000004` | 字符串提取 | 原生载荷字符串：Remcos 横幅、BreakingSecurity.net、浏览器路径、Run 键、UAC 绕过、自删除脚本 |
| `ref:69b8ccd5cb` | bash | 字符串区细节：Remcos v / 7.3.1 Pro / BreakingSecurity.net / RemcosMsgWindowClass / SETTINGS / 看门狗 |
| `ref:86b098058c` | bash | UTF-16 字符串：浏览器用户数据目录、Login Data/Cookies/logins.json、ip-api 查询地址 |
| `ref:06724a1433` | bash | UTF-16 字符串：UAC CLSID、Run 键、h.vbs/update.vbs、sysinfo、屏幕/音频文件名模板 |
| `ref:ef90681e2d` | bash | 资源目录：RCDATA 名称 SETTINGS，RVA 0x8a5cc，大小 1235 |
| `ref:e2c4784e2c` | addr.translate | SETTINGS 字符串 off 0x75354 → RVA 0x76754（.rdata） |
| `ref:96b1d853b8` | dyn.run | 安全仿真：FindResourceA("SETTINGS",0xa)/LoadResource/LockResource/SizeofResource=0x4d3，随后进入配置解析；无网络事件 |
| `ev-000005` | 密码学常量识别 | 原生载荷中识别到 SHA-256 轮常量（完整性校验用途） |
| `ref:024bf496b4` | bash | .NET 加载器字符串：MACHINEE、WHORE、LAUNCHER、nativeEntry、nativeSizeOfCode、shellcode、targetPath |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
