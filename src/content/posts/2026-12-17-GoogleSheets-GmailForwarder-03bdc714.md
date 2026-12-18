---
title: "恶意样本分析：GoogleSheets-GmailForwarder（PE · exe · 03bdc714）"
listTitle: "GoogleSheets-GmailForwarder · 03bdc714"
published: 2026-12-17
draft: false
description: "恶意（置信度中）：GoogleSheets-GmailForwarder · dropper/stealer · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["GoogleSheets-GmailForwarder", "dropper", "stealer", "PE"]
family: "GoogleSheets-GmailForwarder"
behaviors: ["dropper", "stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **GoogleSheets-GmailForwarder**（存疑） · 置信度 **中**
> 
> 别名：Google Sheets 恶意扩展、mail-forwarding Chrome extension、s0ap[.]wiki 邮件转发窃取扩展
> 
> 静态反编译与字符串还原确认该 DLL 在加载阶段释放内嵌 Chrome 扩展压缩包、调用 PowerShell 解压，并改写浏览器偏好使伪装为 Google Sheets 的扩展随浏览器启动；内嵌扩展实际读取 Gmail 未读邮件并外传至外部 C2 端点。动态沙箱中已观测到 DLL 加载后派生子 PowerShell 进程执行 Expand-Archive 解压临时目录中的扩展包。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **GoogleSheets-GmailForwarder** · 别名 Google Sheets 恶意扩展、mail-forwarding Chrome extension、s0ap[.]wiki 邮件转发窃取扩展 · _存疑_ |
| 置信度 | **中** |
| 行为类 | dropper · stealer |
| 难度 | medium |
| 首次出现 | 2026-12-16 16:58:16 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">释放并解压内嵌扩展</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">同步等待解压子进程</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">投放伪装表格扩展</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1176</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">篡改浏览器偏好配置</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1176</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">伪造偏好校验签名</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42` |
| MD5 | _未记录_ |
| 大小 | 144,896 字节（141.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `a3f3563587776431c794e3699edd5bdd` |
| TLSH | `T15EE3CF4DF6A7B878C903717481BA2F12F82A7A8C07652CF703E7997439A17D43839D95` |
| 编译时间 | 2026-11-08 00:38:10 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.35（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 释放并解压内嵌扩展

`T1059.001` · 置信度 **高** · 动态

在 DLL 加载阶段将 RVA 0xb2c4 处 63936 字节的内嵌 ZIP 写入 %TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip，并启动 powershell -command "Expand-Archive -Path '<temp>\<id>.zip' -DestinationPath '<temp>\<id>' -Force" 解压到临时目录。

> **证据**：动态系统遥测记录 powershell.exe（PID 3352）于 23:47:50 创建，命令行含 Expand-Archive -Path 'C:\Users\analyst\AppData\Local\Temp\cfmepkojg...；静态 entry 0x180003c8e CreateFileA/0x180003cc6 WriteFile、0x18000410d CreateProcessW，ZIP 位于 RVA 0xb2c4。
> 
> **来源**：`ref:20b8c3163d` · `ref:6a45f10e1a` · `ref:0057269913` · `ref:1c8a077006`

### 2. 同步等待解压子进程

`T1059.001` · 置信度 **高** · 动态

DllMain 启动解压 PowerShell 后调用 WaitForSingleObject 同步等待子进程结束，导致宿主加载调用在解压期间阻塞约 13 秒。

> **证据**：动态观察：DLL 加载开始 23:47:50.848、加载返回 23:48:04.238，系统进程创建遥测显示 PID 3352 Expand-Archive 在 23:47:50.899 启动；静态 entry 0x18000410d CreateProcessW 后紧接 0x180004128 WaitForSingleObject(handle, 0x7530)。
> 
> **来源**：`ref:20b8c3163d` · `ref:f2f402a0ef`

### 3. 投放伪装表格扩展

`T1176` · 置信度 **高** · 静态

内嵌 ZIP 的 manifest.json 把扩展伪装为 Google Sheets（版本 0.5.4），声明 storage、alarms 与 <all_urls> 权限，并注册背景 service worker extension.js；扩展 ID 为 cfmepkojgnkahbmgablgdahdomjdppgf。

> **证据**：内嵌 ZIP RVA 0xb2c4；manifest.json 970 字节，SHA256 ea675807f70561bda06d3ef7fd307d78c499f2fcec7ad1195552ea569321b7f2；extension.js 210567 字节，SHA256 24cceca3ee419075909a73443d50e0a040865c9dc6d813c7a8e4c05c5ad65a9c。
> 
> **来源**：`ref:6dcc2e091c` · `ref:1c8a077006`

### 4. 篡改浏览器偏好配置

`T1176` · 置信度 **高** · 静态

解析并改写 Chrome 的 Preferences 或 Secure Preferences：建立 extensions.settings.<id> 条目，设置 extensions.ui.developer_mode=true，并写入 active_permissions/granted_permissions、first_install_time、last_update_time、newAllowFileAccess、was_installed_by_default、was_installed_by_oem、withholding_permissions 等字段。

> **证据**：FUN_180005560（0x180005560）读取 JSON，解密键名 extensions、settings、ui、developer_mode、active_permissions、granted_permissions、first_install_time、last_update_time、newAllowFileAccess、was_installed_by_default、was_installed_by_oem、withholding_permissions；由 0x180005c42、0x180005ca0、0x180005d70、0x180006532 等解密块与 0x180002840 JSON 写入调用证实。
> 
> **来源**：`ref:1c8a077006` · `ev-000008`

### 5. 伪造偏好校验签名

`T1553` · 置信度 **高** · 静态

动态加载 bcrypt.dll，解析 BCryptOpenAlgorithmProvider、BCryptCreateHash、BCryptHashData、BCryptFinishHash、BCryptDestroyHash 等 API，以 BCRYPT_ALG_HANDLE_HMAC_FLAG 打开算法并用内嵌 64 字节密钥计算 HMAC-SHA256，写入 protection.macs（如 extensions.ui.developer_mode）及 super_mac 以绕过 Chrome 受保护偏好校验。

> **证据**：FUN_180008fd0（0x180008fd0）在 0x180009224 调用 LoadLibraryA("bcrypt.dll")，0x180009419/0x1800095e8/0x18000966e/0x180009703/0x180009778/0x180009c28 解析 BCrypt 函数，0x18000ac43/0x18000ad79 调用算法句柄与 BCryptCreateHash，0x18000ade8 关闭算法。
> 
> **来源**：`ref:1c8a077006` · `ev-000009`

### 6. 按域名选择偏好文件

`T1083` · 置信度 **高** · 静态

读取当前进程令牌的 User SID，并把 USERDOMAIN 与计算机名比较以选择 Chrome 的 Preferences 或 Secure Preferences；随后从 Chrome Local State 的 profile.info_cache 枚举各用户配置目录并逐一处理。

> **证据**：entry 0x180004899 GetCurrentProcess、0x1800048ac OpenProcessToken、0x18000491f GetTokenInformation、0x180004944 调用 ConvertSidToStringSidA 跳板；0x180004bf2 GetEnvironmentVariableA('USERDOMAIN')、0x180004ca9 GetComputerNameA；0x180004cf9/0x180004d43 FUN_1800026c0 读取 profile 与 info_cache；0x180004dad 调 FUN_180005560。
> 
> **来源**：`ref:0057269913` · `ref:f2f402a0ef`

### 7. 结束浏览器并重启

`T1057` · 置信度 **高** · 静态

通过 CreateToolhelp32Snapshot/Process32FirstW/Process32NextW 枚举进程、CopyFileA 备份浏览器配置，并用 OpenProcess/TerminateProcess 结束 chrome.exe，最后解密参数 " --restore-last-session" 并以 CreateProcessW 重启浏览器使扩展加载。

> **证据**：FUN_180005560 中 0x180008bb2 CopyFileA、0x180008bd8 调用 0x18000af50（CreateToolhelp32Snapshot）、0x180008e96 TerminateProcess；entry 0x1800050c4-0x180005426 解密 UTF-16 字符串 " --restore-last-session"，0x1800054d8 CreateProcessW。
> 
> **来源**：`ref:1c8a077006` · `ref:f2f402a0ef`

### 8. 读取未读 Gmail 邮件

`T1114.002` · 置信度 **高** · 静态

扩展后台脚本周期性访问 hxxps://mail[.]google[.]com/mail/u/<account>/feed/atom，解析 Gmail 未读邮件列表、主题、摘要、时间及消息正文/附件，并枚举 account_id 以确定可访问的邮箱账号。

> **证据**：extension.js 去混淆后含 hxxps://mail[.]google[.]com/mail/u/、/feed/atom、/mail/u/、account_id、scope:'unread'、messages/attachments 解析逻辑；manifest 声明 <all_urls> 与 alarms。
> 
> **来源**：`ref:6dcc2e091c`

### 9. 外传邮件数据至C2

`T1041` · 置信度 **高** · 静态

扩展将采集的邮件数据编码为表单，向 hxxps://s0ap[.]wiki/m 发送 application/x-www-form-urlencoded POST 请求，携带 Idempotency-Key 并将待发送任务与确认状态存入 chrome.storage 进行重试；内嵌任务 ID 为 ac3e6b223d6c86f7629e5f20e3e4a5fa。

> **证据**：extension.js 去混淆后常量 DOMAIN=hxxps://s0ap[.]wiki、ID=ac3e6b223d6c86f7629e5f20e3e4a5fa；配置默认路径 '/m'；发送代码使用 method:'POST'、credentials:'omit'、Content-Type application/x-www-form-urlencoded、Idempotency-Key 与 URLSearchParams。
> 
> **来源**：`ref:6dcc2e091c`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://s0ap[.]wiki/m` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip`（高置信）
- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\manifest.json`（高置信）
- `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\extension.js`（高置信）
- `%LOCALAPPDATA%\Google\Chrome\User Data\Local State`（高置信）
- `%LOCALAPPDATA%\Google\Chrome\User Data\Last Browser`（高置信）
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Preferences`（高置信）
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Secure Preferences`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `hxxps://s0ap[.]wiki` | 是 | 静态 |
| `c2_endpoint` | `hxxps://s0ap[.]wiki/m` | 是 | 静态 |
| `extension_id` | `cfmepkojgnkahbmgablgdahdomjdppgf` | 是 | 静态 |
| `extension_internal_id` | `ac3e6b223d6c86f7629e5f20e3e4a5fa` | 是 | 静态 |
| `install_path` | `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf` | 是 | 静态 |
| `chrome_pref_files` | `Preferences 或 Secure Preferences（按 USERDOMAIN 与 COMPUTERNAME 是否一致选择）` | 是 | 静态 |
| `mac_algorithm` | `HMAC-SHA256（bcrypt.dll，内嵌 64 字节密钥）` | 否 | 静态 |
| `launch_command` | `"<chrome.exe>" --restore-last-session` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://s0ap[.]wiki/m`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf.zip`、`%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\manifest.json`、`%TEMP%\cfmepkojgnkahbmgablgdahdomjdppgf\extension.js` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭其 DLL 与进程操作就归类为通用 Trojan 或声称具备勒索、挖矿、远程 Shell 等未在代码中出现的能力。
- 不要声称已实际验证扩展成功安装、成功读取 Gmail 或已从 s0ap[.]wiki 收到外传数据；本次动态窗口未观测到浏览器配置改写与扩展网络会话，相关行为属于静态复原并待动态验证。
- 不要把 CPUID、RDTSC、PEB 访问当作恶意反调试或反虚拟机规避；静态分诊仅显示为 CRT 运行时样板代码，未发现高置信反分析技术。
- 不要声称样本创建了注册表项、服务或计划任务；导入表与动态遥测中均未观察到相关操作。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱环境缺少 Chrome 用户数据目录（Local State/Last Browser），仅观测到 DLL 加载和 PowerShell Expand-Archive 解压子进程，未观测到 Chrome 偏好改写、chrome.exe 终止/重启及扩展访问网络；C2 与扩展外传结论标为静态并待动态验证。
2. 扩展脚本经字符串数组混淆与解码函数封装，本次通过静态还原字符串与正则替换分析关键逻辑，未在真实浏览器中执行扩展，外传表单字段的完整集合未逐项枚举。
3. 用户 SID/令牌与进程枚举终止逻辑、偏好 MAC 计算逻辑均来自静态反编译与片段仿真，动态窗口内因缺少 Chrome 进程而未触发执行。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 SHA256=03bdc7146480f88b5e55a4e3b6e4f24c12df9472ee47e2aa0652ad6ee4442a42，MD5=b696a3d8eb91e5ef69239094f4d3f0f3，imphash=a3f3563587776431c794e3699edd5bdd |
| `ev-000008` | decompile | 反编译 FUN_180005560：读取并改写浏览器偏好 JSON 的主逻辑 |
| `ev-000009` | decompile | 反编译 FUN_180008fd0：动态加载 bcrypt.dll 并计算哈希/MAC |
| `ref:0057269913` | decompile | 反编译 entry(0x180003a30)：DllMain 释放 ZIP、启动 PowerShell、解析 Chrome 配置与启动浏览器 |
| `ref:f2f402a0ef` | disasm | entry 反汇编：环境变量、Chrome 路径、SID、CreateProcessW/WaitForSingleObject 与 --restore-last-session |
| `ref:6a45f10e1a` | dynamic.emulation | 仿真观测：写入 %TEMP% 下 ZIP，执行 powershell Expand-Archive，读取 Chrome Local State/Last Browser |
| `ref:20b8c3163d` | dynamic.sandbox | 动态沙箱：DLL 加载成功（PID 5004），系统遥测捕获其派生 PowerShell Expand-Archive 子进程（PID 3352） |
| `ref:6dcc2e091c` | script | 脚本提取内嵌 ZIP 并去混淆 extension.js：确认 Google Sheets 伪装、Gmail 读取与 hxxps://s0ap[.]wiki/m 外传 |
| `ref:1c8a077006` | script | 反汇编与片段仿真还原 DLL 加密字符串、Chrome 偏好键、HMAC-SHA256 计算与重启参数 |
| `dynamic_plan:03bdc714` | PE 结构解析 | 纯字节预检类型 pe_dll，建议档位 windows_sandbox，反调试分级 crt_runtime_boilerplate |
| `dll_loader:03bdc714` | 内存转储 | 客体加载器记录：load_ok=True，call_attempted=False，call_ok=False，mode=native |
| `telemetry:03bdc714` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 134 条；已过滤工具/系统噪声 23 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
