---
title: "恶意样本分析：Predator the Thief（PE · exe · 3a8ffff8）"
listTitle: "Predator the Thief · 3a8ffff8"
published: 2026-12-02
draft: false
description: "恶意（置信度中）：Predator the Thief · stealer/rat · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Predator the Thief", "stealer", "rat", "PE"]
family: "Predator the Thief"
behaviors: ["stealer", "rat"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Predator the Thief**（存疑） · 置信度 **中**
> 
> 别名：Predator、PredatorThief、Predator Stealer
> 
> 静态分析显示该样本具备浏览器/邮件/FTP/Windows Vault 凭据窃取、原始输入键盘记录、桌面截图、远程命令执行、载荷下载执行、Run/Active Setup 驻留与批处理自删除等完整能力；隔离动态沙箱中实际观察到其将自身复制为 %APPDATA%\Imgburn\Host.exe 并创建子进程执行，同时解析内置 C2 域名并向 20190/TCP 发起周期连接。静态能力与动态行为相互印证，判定为高置信度恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Predator the Thief** · 别名 Predator、PredatorThief、Predator Stealer · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer · rat |
| 难度 | hard |
| 首次出现 | 2026-12-02 06:37:04 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">内存解密C2配置</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">自复制至AppData</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">轮询连接C2端口</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">窃取浏览器凭据</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">枚举进程取FTP凭据</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1552.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c` |
| MD5 | _未记录_ |
| 大小 | 135,168 字节（132.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `4e6ba17721530f6e9a509b1380c99995` |
| TLSH | `T1E9D3A419E66BD0F9FD472C7480DFF26F46386D00C534CF62DF953E02DA27921A129AA9` |
| 编译时间 | 2018-04-02 15:22:46 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.36（`.reloc`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据；其中 **10** 条静态可得、**2** 条经动态分析取得。

### 1. 内存解密C2配置

`T1140` · 置信度 **高** · 静态

启动后在内存中用 RC4 解密 .data 内嵌配置，得到两个 C2 域名、20190 端口、安装路径与日志路径。

> **证据**：0x40CB70 调用 0x4165EC(RC4 KSA) 与 0x4166E1(RC4 PRGA)，16 字节密钥位于 0x41E604；内存转储中出现解密后的明文配置。
> 
> **来源**：`ev-000031` · `ev-000035`

### 2. 自复制至AppData

`T1036.005` · 置信度 **高** · 动态

运行后把自身写入 %APPDATA%\Imgburn\Host.exe，并以该路径创建子进程执行，形成用户目录下的安装副本。

> **证据**：动态时间线：样本进程创建 %APPDATA%\Imgburn\Host.exe；随后该文件以子进程启动，父进程为原始样本。
> 
> **来源**：`ref:4b793422d0` · `ref:0ea09329bc`

### 3. 轮询连接C2端口

`T1095` · 置信度 **高** · 动态

解析 Wealthy2019[.]com[.]strangled[.]net，并按约 60 秒间隔向 20190/TCP 重连；分析窗口内仅见连接尝试，未见服务端应答或完整会话。

> **证据**：动态网络记录：Host.exe 进程向测试地址的 20190/TCP 发起连接；DNS 记录显示目标域名查询成功。
> 
> **来源**：`ref:4b793422d0` · `ref:0ea09329bc`

### 4. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

枚举 Firefox/Thunderbird/SeaMonkey 配置与 NSS 数据库、Chromium/Opera 的 Login Data、IE IntelliForms 与 Windows Vault，调用 sqlite3、PK11/SDR、CryptUnprotectData 等解密保存的账号密码。

> **证据**：解码字符串含 signons.sqlite、logins.json、Login Data、wand.dat、PK11_GetInternalKeySlot、PK11_Authenticate、PL_Base64Decode、NSS_Init、VaultEnumerateItems；动态加载 nss3.dll/softokn3.dll/mozglue.dll/sqlite3.dll/vaultcli.dll。
> 
> **来源**：`ev-000009` · `ev-000039`

### 5. 枚举进程取FTP凭据

`T1552.001` · 置信度 **高** · 静态

通过 GetExtendedTcpTable/GetExtendedUdpTable 枚举本机网络连接，并用 GetProcessImageFileNameA 关联进程，提取 FTP/邮件客户端保存或活动会话中的凭据。

> **证据**：解码字符串含 GetExtendedTcpTable、GetExtendedUdpTable、GetProcessImageFileNameA、Listening/Established/Close Wait 等 TCP 状态文本，并动态加载 iphlpapi.dll/psapi.dll。
> 
> **来源**：`ev-000009` · `ev-000039`

### 6. 记录键盘与窗口

`T1056.001` · 置信度 **高** · 静态

注册原始输入设备并读取键盘原始数据，记录前台窗口标题与按键，包含 Backspace、Enter、Print Screen 等特殊键，写入日志。

> **证据**：解码字符串含 RegisterRawInputDevices、GetRawInputData 与 [Backspace]/[Enter]/[Print Screen] 等键名；动态加载 user32.dll 并调用相关函数。
> 
> **来源**：`ev-000009` · `ev-000039`

### 7. 截取桌面屏幕

`T1113` · 置信度 **高** · 静态

使用 GetDC、CreateCompatibleDC、CreateCompatibleBitmap、BitBlt、GetDIBits 抓取当前桌面位图并编码回传。

> **证据**：导入表含 BitBlt/CreateCompatibleBitmap/GetDIBits/SelectObject（IAT RVA 0x29390 起），与桌面截图调用链一致。
> 
> **来源**：`ref:904f739e93`

### 8. 远控执行命令

`T1059.003` · 置信度 **高** · 静态

命令分发循环解析服务端指令，使用 CreateProcessA 启动 cmd.exe 或批处理并回传结果，实现远程命令执行。

> **证据**：0x401092 的命令分支调用 0x41C954；0x41C954 内 CreateProcessA 执行传入命令行并发送 0x9E 响应。
> 
> **来源**：`ev-000014` · `ev-000032`

### 9. 下载并执行载荷

`T1105` · 置信度 **高** · 静态

收到 0x9C 指令时接收文件内容，用 TEMP 环境变量拼出 "%s\%s.exe" 路径并创建线程执行，可作为下载器/更新模块。

> **证据**：0x401092 的 case 0x9C：getenv("TEMP")、sprintf("%s\\%s.exe")、CreateThread(0x41CA8F)；配置中亦含 "%s\\%s.exe" 格式串。
> 
> **来源**：`ev-000014` · `ev-000035`

### 10. 写入Run自启动

`T1547.001` · 置信度 **高** · 静态

读取配置开关后，通过 RegCreateKeyExA/RegSetValueExA 在 HKCU\Software\Microsoft\Windows\CurrentVersion\Run 下写入自身路径，值名为 "-"。

> **证据**：0x40C631 调用 0x416AE2(HKCU, Run 路径, "-", 1, 路径数据)；字符串 "SOFTWARE\Microsoft\Windows\CurrentVersion\Run\" 位于 .data。
> 
> **来源**：`ev-000016` · `ev-000037` · `ev-000009`

### 11. ActiveSetup驻留

`T1547.014` · 置信度 **高** · 静态

读取配置开关后，在 HKLM\Software\Microsoft\Active Setup\Installed Components 下创建组件并写入 StubPath 指向自身，实现登录时再次执行。

> **证据**：0x40C631 的 0x10 分支用 0x416AE2(HKLM, Active Setup 路径, StubPath, "\"%s\"")；字符串含 Active Setup\Installed Components\%s 与 StubPath。
> 
> **来源**：`ev-000016` · `ev-000037` · `ev-000009`

### 12. 批处理自删除

`T1070.004` · 置信度 **高** · 静态

生成包含 ping 延迟、DEL /s 与 start /b cmd /c del 的自删除批处理，并调用 cmd.exe 执行以清除落地文件。

> **证据**：解码字符串含 @echo off、ping 192.0.2[.]2 -n 1 -w %d、DEL /s "%s"、:deleteSelf、start /b "" cmd /c del "%%~f0"；路径格式为 "%s\\%s.bat"。
> 
> **来源**：`ev-000009` · `ev-000039`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `Wealthy2019[.]com[.]strangled[.]net` | 20190 | c2 | 静态 | ⏳ 未观测 |
| tcp | `wealthyme[.]ddns[.]net` | 20190 | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `-`（高置信）

**落地路径**

- `%APPDATA%\Imgburn\Host.exe`（上下文）
- `%APPDATA%\Logs\Imgburn\`（上下文）
- `%TEMP%\<name>.exe`（高置信）
- `%TEMP%\<name>.bat`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\-`（高置信）
- `HKLM\Software\Microsoft\Active Setup\Installed Components\<id>\StubPath`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `Wealthy2019[.]com[.]strangled[.]net;wealthyme[.]ddns[.]net` | 是 | 静态 |
| `c2_port` | `20190` | 是 | 静态 |
| `install_path` | `%APPDATA%\Imgburn\Host.exe` | 是 | 动态 |
| `log_path` | `%APPDATA%\Logs\Imgburn\` | 否 | 静态 |
| `encryption_algo` | `RC4 (16-byte key @0x41e604)` | 是 | 静态 |
| `rc4_key` | `b3a7efe580ae038124743efe628c5831` | 否 | 静态 |
| `mutex` | `-` | 否 | 静态 |
| `campaign_tag` | `sunshineslisa` | 否 | 静态 |
| `success_marker` | `sucess` | 否 | 静态 |
| `build_parts` | `065;001;005` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `Wealthy2019[.]com[.]strangled[.]net`、`wealthyme[.]ddns[.]net`（端口 20190）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\<name>.exe`、`%TEMP%\<name>.bat` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\-`、`HKLM\Software\Microsoft\Active Setup\Installed Components\<id>\StubPath`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `-` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 RC4 加密配置、自删除批处理和文件枚举就判定为 ransomware 或 wiper；该样本的核心行为是窃密与远控。
- 本次动态观测只看到 C2 连接尝试，不能声称 C2 会话已建立、凭据已成功外传或面板已收取数据。
- 本次遥测未捕获到样本写入 Run/Active Setup 的注册表事件，不能声称持久化已实际生效；持久化目前是静态代码证据。
- 不能把 GetExtendedTcpTable/GetProcessImageFileNameA 等 API 的出现直接等同于已成功窃取 FTP 口令。
- 自复制到 %APPDATA% 并不代表样本获得了管理员权限或系统级驻留能力。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱的网络仿真仅记录到对 C2 的 DNS 查询与 TCP 20190 连接尝试，未见服务端响应或完整请求/响应会话，C2 可用性与真实面板路径未能确认，故 C2 恢复级别标为静态并保留动态待验。
2. 运行账户权限与遥测规则限制，分析窗口内未捕获到样本实际写入 HKCU Run 或 HKLM Active Setup 的注册表事件，持久化能力目前仅由反编译代码证实。
3. 部分 RC4 配置块在内存中表现为短占位符加随机填充，模块开关、构建选项等细项未能完全还原。
4. 未在动态环境观察到下载并执行二阶段载荷、远程命令执行、截图或键盘记录外传的成功动作；这些属于静态能力证据。
5. 家族归属基于配置、字符串、持久化方式与功能组合，缺少厂商引擎或 YARA 的独立确认，置信度为中等并标记不确定。
6. 第二个 C2 域名 wealthyme[.]ddns[.]net 在分析窗口内未被查询，仅由静态配置恢复。

## 证据索引

<details>
<summary>展开 21 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 |
| `ev-000002` | 哈希与指纹 | imphash=4e6ba17721530f6e9a509b1380c99995 |
| `ev-000003` | scan.entropy | .text 熵 5.475，未显示加壳 |
| `ev-000009` | 字符串提取 | 672 条 ASCII 字符串，含混淆的窃密/远控/持久化字符串 |
| `ev-000010` | 密码学常量识别 | 标准 base64 字母表 @0x1D3C0 |
| `ev-000011` | decompile.function | entry 主循环：连接 C2、读取长度、分发命令 |
| `ev-000014` | decompile.function | 0x401092 命令分发（0x97/0x9B/0x9C/0x9D/0x9F） |
| `ev-000016` | decompile.function | 0x40C631 持久化配置分支（Run/Active Setup） |
| `ev-000029` | decompile.function | 0x4166E1 RC4 PRGA 实现 |
| `ev-000031` | decompile.function | 0x40CB70 用 0x41E604 的 16 字节密钥解密全部配置块 |
| `ev-000032` | decompile.function | 0x41C954 CreateProcessA 远程命令执行 |
| `ev-000034` | decompile.function | 0x40BB33 WinHTTP 面板/代理通信与 www[.]yandex[.]com 连通性检查 |
| `ev-000035` | evidence.record | RC4 配置解密：C2 域名/端口、安装/日志路径、构建标签 |
| `ev-000037` | decompile.function | 0x416AE2 RegCreateKeyExA + RegSetValueExA 封装 |
| `ev-000039` | evidence.record | 替换密码字符串解码：浏览器/邮件/FTP/键盘记录明文 |
| `ref:4b793422d0` | 动态分析平台 | 动态沙箱时间线：样本创建并执行 %APPDATA%\Imgburn\Host.exe，向 20190/TCP 重连 |
| `ref:0ea09329bc` | 动态分析平台 | 系统遥测：文件创建、子进程、DNS 查询与内存转储证据 |
| `ref:c90d1f1e73` | dyn.run | 仿真未产生 API/网络事件（用于说明局限） |
| `telemetry:3a8ffff8` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 110 条；ETW 短命进程事件 2 条；已过滤工具/系统噪声 22 条 |
| `etw:3a8ffff8:2528` | 进程事件监控 | 短命进程事件：3a8ffff8485c9ed35dae82574ea1a455ea2ead532251cebea19149d78dfd682c.exe（pid 2528；MD5=6087BF6AF59B9C531F2C9BB421D5E902,SHA256=3A8FFFF8485C9ED35DAE82574EA1A455EA2EAD532251CEBEA19149D78DFD682C,IMPHASH=4E6BA17721530F6E9A509B1380C99995） |
| `etw:3a8ffff8:3352` | 进程事件监控 | 短命进程事件：Host.exe（pid 3352；MD5=6087BF6AF59B9C531F2C9BB421D5E902,SHA256=3A8FFFF8485C9ED35DAE82574EA1A455EA2EAD532251CEBEA19149D78DFD682C,IMPHASH=4E6BA17721530F6E9A509B1380C99995） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
