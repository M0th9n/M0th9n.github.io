---
title: "恶意样本分析：QANAKIRAT（PE · exe · 5acb73a6）"
published: 2026-12-01
draft: false
description: "恶意（置信度中）：QANAKIRAT · stealer/spyware · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["QANAKIRAT","stealer","spyware","PE"]
family: "QANAKIRAT"
behaviors: ["stealer","spyware"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **QANAKIRAT** · 置信度 **中**
> 
> 别名：QANAKIRAT Stealer、QANAKIRAT V1.5
> 
> 反编译确认该程序内置完整的浏览器/游戏平台凭据窃取、键盘记录、屏幕与摄像头采集、Discord Webhook 外传及锁屏功能；沙箱中样本进程成功执行，运行时内存可见其外泄模板与 Roblox Cookie 查询语句。功能与意图均直接指向窃密与破坏性骚扰，非正常软件。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **QANAKIRAT** · 别名 QANAKIRAT Stealer、QANAKIRAT V1.5 |
| 置信度 | **中** |
| 行为类 | stealer · spyware |
| 难度 | medium |
| 首次出现 | 2026-12-01 13:39:13 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">请求管理员权限</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1548.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">写入开机自启动</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1547.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">安装键鼠钩子</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1056.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">禁用任务管理器</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">沙箱内执行常驻</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b` |
| MD5 | _未记录_ |
| 大小 | 3,026,944 字节（2.9 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **14** 条行为，每条都挂了证据；其中 **12** 条静态可得、**2** 条经动态分析取得。

### 1. 请求管理员权限

`T1548.002` · 置信度 **高** · 静态

启动时检查当前进程是否属于管理员组（BUILTIN\Administrators），若不是则用 ShellExecuteExW 以 runas 动词重新拉起自身并退出，尝试完成提权。

> **证据**：0x14000259e：ShellExecuteExW(lpVerb=L"runas", lpFile=自身路径)；0x1400024dd：AllocateAndInitializeSid/CheckTokenMembership 检查管理员组
> 
> **来源**：`ev-000040` · `ev-000038`

### 2. 写入开机自启动

`T1547.001` · 置信度 **高** · 静态

将自身路径写入 HKCU\Software\Microsoft\Windows\CurrentVersion\Run 的 SystemUpdate 值，并调用 schtasks 创建名为 SystemUpdate 的登录时以最高权限运行的计划任务。

> **证据**：0x140008359：RegSetValueExW(...,L"SystemUpdate",...,local_2a8) 与 _wsystem("schtasks /create /tn \"SystemUpdate\" /tr ... /sc onlogon /rl highest /f")
> 
> **来源**：`ev-000033`

### 3. 安装键鼠钩子

`T1056.001` · 置信度 **高** · 静态

在工作线程中调用 SetWindowsHookExW 安装 WH_KEYBOARD_LL(13) 与 WH_MOUSE_LL(14) 全局钩子并进入消息循环，另有看护线程每 2 秒检查并在钩子丢失时重新安装。

> **证据**：0x1400018a3：SetWindowsHookExW(0xd,...)/SetWindowsHookExW(0xe,...)；0x1400019cd：钩子丢失后 CreateThread 重装
> 
> **来源**：`ev-000036` · `ev-000037`

### 4. 禁用任务管理器

`T1562.001` · 置信度 **高** · 静态

将 DisableTaskMgr 与 DisableCMD 策略值设为 1，并枚举进程终止 taskmgr.exe、cmd.exe、powershell.exe；与关闭 Defender 的函数在同一初始化链中调用。

> **证据**：0x140006985：RegSetValueExW(DisableTaskMgr=1)/(DisableCMD=1)，Process32FirstW/_wcsicmp/OpenProcess/TerminateProcess；0x14000833c 调用链
> 
> **来源**：`ev-000045` · `ev-000030`

### 5. 关闭Defender与恢复

`T1562.001` · 置信度 **高** · 静态

执行 sc stop/config WinDefend 禁用杀毒服务，打开 HKLM\SOFTWARE\Policies\Microsoft\Windows Defender 写入 DisableAntiSpyware，并执行 bcdedit /set {default} recoveryenabled No 关闭系统恢复。

> **证据**：0x140006bff：system("sc stop WinDefend ...")、RegSetValueExW(DisableAntiSpyware)、system("bcdedit /set {default} recoveryenabled No ...")
> 
> **来源**：`ev-000032`

### 6. 循环禁用键盘驱动

`T1562.001` · 置信度 **高** · 静态

独立线程每 5 秒反复执行 sc stop i8042prt 与 sc config i8042prt start= disabled，尝试持久停用 PS/2 键盘驱动。

> **证据**：0x140001a94：do{ system("sc stop i8042prt >nul 2>&1"); system("sc config i8042prt start= disabled >nul 2>&1"); Sleep(5000);}while(true)
> 
> **来源**：`ev-000029`

### 7. 窃取Roblox Cookie

`T1539` · 置信度 **高** · 静态

定位 Chrome/Edge/Brave 的 Cookies SQLite 库，复制到临时路径后用 sqlite3 查询 name='ROBLOSECURITY' 的 encrypted_value，经本地解密后加入外泄数据，并删除临时数据库副本。

> **证据**：0x14000444a：sqlite3_prepare_v2("SELECT encrypted_value FROM cookies WHERE name='ROBLOSECURITY'")、sqlite3_step/column_blob、DeleteFileW(临时 Cookies 副本)
> 
> **来源**：`ev-000042`

### 8. 解密平台令牌

`T1555.003` · 置信度 **高** · 静态

读取 Discord、Discord PTB/Canary 及 Chrome/Edge/Brave/Opera 的 Local Storage leveldb，解析 Local State 中 encrypted_key 并调用 CryptUnprotectData 解密；同时读取 Minecraft 系启动器 accounts.json/auth.json 中的 accessToken/token。

> **证据**：0x140004ac7：CryptStringToBinaryA + CryptUnprotectData 处理 "encrypted_key"；0x140005e84：解析 .minecraft/.sklauncher/.tlauncher 的 "accessToken"/"token"
> 
> **来源**：`ev-000051` · `ev-000052`

### 9. 截屏与摄像头拍照

`T1113` · 置信度 **高** · 静态

用 GDI BitBlt/GetDIBits 抓取全屏并写成 infz_shot.bmp；用 Media Foundation 枚举首个摄像头、以 640x480 抓帧写成 infz_web.bmp，随后把两张图作为附件外传并删除本地文件。

> **证据**：0x140003504：GetDC/CreateCompatibleBitmap/BitBlt/GetDIBits 写 BMP；0x14000390c：MFEnumDeviceSources/MFCreateSourceReaderFromMediaSource/640x480；0x140007c52 调用两者并构造 files[0]
> 
> **来源**：`ev-000047` · `ev-000048` · `ev-000044`

### 10. Discord外传数据

`T1041` · 置信度 **高** · 静态

通过 api[.]ipify[.]org 获取公网 IP，将 IP、Roblox Cookie、Discord Token、Minecraft Token、登录数据存在性等拼成 Discord embed JSON，连同截图/摄像头 BMP 以 multipart/form-data 发送到内置 Webhook。

> **证据**：0x140007c52：拼接 files[0] 与 payload_json，调用上传函数；0x1400031b0：InternetOpenUrlW(L"hxxp://api[.]ipify[.]org")；0x14000a506：Webhook URL 初始化
> 
> **来源**：`ev-000044` · `ev-000049` · `ev-000031`

### 11. 锁定全屏窗口

`T1491.001` · 置信度 **高** · 静态

创建类名 INFZ_LOCK 的全屏黑色窗口，绘制土耳其语标语 "Bidaha Kimseye guvenme" 与 "herkes seni izliyor"，屏蔽 Alt+Tab/Esc 等按键；另一线程反复 ShellExecuteW 打开 YouTube 链接并把锁屏窗口置顶。

> **证据**：0x140008359：RegisterClassW(L"INFZ_LOCK")/CreateWindowExW/ShowWindow；0x140007694：WM_PAINT 绘制标语并拦截按键；0x140007b75：ShellExecuteW(YouTube) + SetForegroundWindow
> 
> **来源**：`ev-000033` · `ev-000039` · `ev-000035`

### 12. 写入垃圾文件

`T1499` · 置信度 **中** · 静态

在桌面目录循环创建 INFZ_<序号>.dat 与 MASAUSTU_<序号>.dat 并写入随机数据，形成大量垃圾文件（函数名 FastFileSpam 亦出现在 RTTI 中）。

> **证据**：0x140006cbe：拼接 L"INFZ_" + 序号 + L".dat" 并循环写入；0x140006fa0：拼接 L"\\MASAUSTU_" + 序号 + L".dat"
> 
> **来源**：`ev-000043` · `ev-000050`

### 13. 沙箱内执行常驻

`T1204.002` · 置信度 **高** · 动态

样本在隔离 Windows 沙箱中由投放器启动后持续运行超过两分钟，被两次内存转储捕获，进程映像与模块均正常加载，说明其主逻辑已进入执行阶段。

> **证据**：动态时间线：pid 7964 于 02:54:00 出现并存活至采集结束；ETW 进程创建事件记录同一 PID 与样本 SHA256；t0/t3 两次内存转储
> 
> **来源**：`ref:96e9eaf9f6` · `ref:f1ccb62b7b` · `ref:6a776e14b4`

### 14. 运行时载入窃密配置

`T1555.003` · 置信度 **高** · 动态

运行时内存转储中可直接检索到 Webhook 地址、ROBLOSECURITY 查询语句、SystemUpdate 与 QANAKIRAT 消息模板，证明窃密与外泄配置已在进程内初始化。

> **证据**：sample.t0.dmp 偏移 0x2620c8 附近为 Roblox Cookie 查询语句，0x2620xx 处为 QANAKIRAT 模板、discord[.]com、api[.]ipify[.]org、SystemUpdate；同时加载 mf.dll/MFReadWrite/mfplat/wininet/crypt32/gdi32
> 
> **来源**：`ref:0f91293353` · `ref:e186b75134` · `ref:474f578f9d`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/1572239111694196796/UMFTrAcxFAves45WSfhd08l-fgewMKirH4j8dwAxjuAfqp_kMithPoe8vPOkOJTOoUtb` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cookies`
- `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data`
- `%APPDATA%\discord\Local Storage\leveldb`
- `%APPDATA%\discordptb\Local Storage\leveldb`
- `%APPDATA%\discordcanary\Local Storage\leveldb`
- `%APPDATA%\.minecraft\launcher_accounts.json`
- `%APPDATA%\.sklauncher\accounts.json`
- `%APPDATA%\.tlauncher\accounts.json`
- `%USERPROFILE%\Desktop\infz_shot.bmp`
- `%USERPROFILE%\Desktop\infz_web.bmp`
- `%USERPROFILE%\Desktop\INFZ_<n>.dat`
- `%USERPROFILE%\Desktop\MASAUSTU_<n>.dat`

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemUpdate`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableTaskMgr`
- `HKCU\Software\Policies\Microsoft\Windows\System\DisableCMD`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`

**服务**

- `WinDefend（sc stop / start= disabled）`
- `i8042prt（sc stop / start= disabled，循环执行）`

**计划任务**

- `SystemUpdate（onlogon，最高权限）`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `discord[.]com/api/webhooks/1572239111694196796/UMFTrAcxFAves45WSfhd08l-fgewMKirH4j8dwAxjuAfqp_kMithPoe8vPOkOJTOoUtb` | 是 | 静态 |
| `exfil_transport` | `Discord Webhook multipart/form-data：payload_json + data.bin` | 是 | 静态 |
| `ip_lookup_url` | `hxxp://api[.]ipify[.]org` | 否 | 静态 |
| `persistence_name` | `SystemUpdate` | 是 | 静态 |
| `install_path` | `HKCU Run 键与计划任务均指向样本自身路径` | 是 | 静态 |
| `encryption_algo` | `Windows DPAPI（CryptUnprotectData）解密 Chromium Local State 与 Discord 令牌` | 是 | 静态 |
| `locker_window_class` | `INFZ_LOCK` | 否 | 静态 |
| `campaign_id` | `QANAKIRAT V1.5` | 否 | 静态 |
| `webcam_capture` | `Media Foundation 枚举摄像头，采集 640x480 BMP` | 否 | 静态 |
| `screenshot_format` | `GDI BitBlt/GetDIBits 全屏 BMP` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要将其归类为勒索软件：样本未加密用户文件，也未出现勒索说明或赎金要求；锁屏与垃圾文件创建不等同于勒索。
- 不要声称已观察到成功的 C2 回传或持久化落地：沙箱观测窗口内未捕获到 Discord/ipify 的网络会话，遥测中也未出现 SystemUpdate 自启动项或计划任务的实际写入。
- 不要将其描述为具备远程控制能力的后门/APT：代码中没有命令下发、远程 Shell 或模块加载通道，核心能力是凭据窃取、监视与锁屏骚扰。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 沙箱观测窗口内未捕获到 discord[.]com 与 api[.]ipify[.]org 的 DNS/HTTP 会话，Webhook 的实际可达性与回传成功性未能运行时确认，C2 项按静态证据记录并标记待动态验证。
2. 运行时注册表/计划任务遥测未显示 SystemUpdate 的写入，可能因 UAC 提权未完成或样本在采集窗口内未走到持久化分支；持久化结论来自反编译而非动态观测。
3. 虚拟化环境无可用摄像头，Media Foundation 采集路径未能产出实际图像，摄像头相关行为仅由代码路径与运行时模块加载佐证。
4. 浏览器数据库窃取路径未见实际产物（沙箱用户目录缺少对应 Cookie/Login Data 文件），SQLite 查询与 DPAPI 解密由反编译确认。
5. 样本为单一自包含 PE，未发现可提取的二级载荷；资源段内 1.7MB JPEG 仅作为锁屏背景图使用。

## 证据索引

<details>
<summary>展开 31 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 3,026,944 字节 |
| `ev-000002` | scan.imphash | imphash=9a59dab3e74f03d3d5cea0a71f996980 |
| `ev-000003` | 样本分诊 | 21 个节，.rsrc 熵 7.952，无壳信号；导入 sqlite3/WinINET/MF/GDI 等 |
| `ev-000024` | 字符串提取 | 字符串扫描（ASCII/UTF-16）与 flag 命中为 0 |
| `ev-000031` | decompile.ghidra | 0x14000a506 初始化 Webhook、YouTube 与标语字符串 |
| `ev-000032` | decompile.ghidra | 0x140006bff 禁用 WinDefend、写 DisableAntiSpyware、关闭恢复 |
| `ev-000033` | decompile.ghidra | 0x140008359 写 Run 键/计划任务、启动线程、创建 INFZ_LOCK 窗口 |
| `ev-000035` | decompile.ghidra | 0x140007b75 循环打开 YouTube 并置顶锁屏窗口 |
| `ev-000036` | decompile.ghidra | 0x1400018a3 安装 WH_KEYBOARD_LL/WH_MOUSE_LL 全局钩子 |
| `ev-000039` | decompile.ghidra | 0x140007694 全屏绘制标语并拦截按键 |
| `ev-000040` | decompile.ghidra | 0x14000259e 以 runas 重新拉起自身请求管理员权限 |
| `ev-000042` | decompile.ghidra | 0x14000444a SQLite 查询 ROBLOSECURITY 并删除临时数据库 |
| `ev-000043` | decompile.ghidra | 0x140006cbe 循环创建 INFZ_<n>.dat |
| `ev-000044` | decompile.ghidra | 0x140007c52 汇总截屏/摄像头/Cookie/令牌并以 files[0] 外传 |
| `ev-000045` | decompile.ghidra | 0x140006985 写 DisableTaskMgr/DisableCMD 并终止系统工具进程 |
| `ev-000047` | decompile.ghidra | 0x140003504 GDI 全屏截图写 BMP |
| `ev-000048` | decompile.ghidra | 0x14000390c Media Foundation 摄像头采集 640x480 BMP |
| `ev-000049` | decompile.ghidra | 0x1400031b0 访问 api[.]ipify[.]org 获取公网 IP |
| `ev-000050` | decompile.ghidra | 0x140006fa0 循环创建 MASAUSTU_<n>.dat |
| `ev-000051` | decompile.ghidra | 0x140004ac7 解析 leveldb/Local State 并用 CryptUnprotectData 解密 Discord 令牌 |
| `ev-000052` | decompile.ghidra | 0x140005e84 读取 Minecraft 系启动器 accessToken/token |
| `ref:96e9eaf9f6` | 动态分析平台 | 沙箱投放：pid 7964 启动，两次内存转储，时间线/网络/遥测打包 |
| `ref:f1ccb62b7b` | 动态分析平台 | watch_timeline.json：首见 02:54:00，存活至 02:56:21，转储 6 个文件 |
| `ref:6a776e14b4` | 动态分析平台 | etw_events.jsonl：样本 PID 7964 进程创建事件，含样本哈希 |
| `ref:474f578f9d` | 动态分析平台 | 内存扫描报告：加载 mf.dll/MFReadWrite/mfplat/wininet/crypt32/gdi32，未见注入/钩子异常 |
| `ref:0155b6c8fe` | 动态分析平台 | 遥测差分：无新增 Run 键、无 SystemUpdate 计划任务，仅有分析工具自身服务/证书变化 |
| `ref:12b3265e95` | 动态分析平台 | 网络监控日志：未见 discord[.]com/api[.]ipify[.]org 请求，仅有系统更新/证书检查流量 |
| `ref:0f91293353` | 动态分析平台 | 内存转储字符串：QANAKIRAT、discord、api[.]ipify[.]org、SystemUpdate、schtasks、ROBLOSECURITY 均存在 |
| `ref:e186b75134` | 动态分析平台 | 内存转储偏移 0x2620c8 命中 Roblox Cookie 查询语句 |
| `telemetry:5acb73a6` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 109 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:5acb73a6:7964` | 进程事件监控 | 短命进程事件：5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b.exe（pid 7964；MD5=FAB7979462C09AFF89237040F181D2CA,SHA256=5ACB73A6BA0EDDAA69E3B0138FFDE6917D830E063F7458D2EB4BB1E7CE0E584B,IMPHASH=9A59DAB3E74F03D3D5CEA0A71F996980） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
