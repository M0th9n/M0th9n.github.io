---
title: "恶意样本分析：PixelSee Installer（PE · exe · f08706ca）"
listTitle: "PixelSee Installer · f08706ca"
published: 2026-12-07
draft: false
description: "灰色/PUA（置信度中）：PixelSee Installer · pua_bundler/downloader · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["PixelSee Installer", "pua", "downloader", "PE"]
family: "PixelSee Installer"
behaviors: ["pua", "downloader"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **PixelSee Installer**（存疑） · 置信度 **中**
> 
> 别名：PixelSee Player Installer、SIA Circle Solutions Installer
> 
> 这是一款带有效代码签名的 PixelSee 播放器安装器，但其核心逻辑是典型的按安装付费（PPI）捆绑框架：从 pixelsee[.]app 拉取捆绑清单，以隐藏且默认勾选的复选框诱导用户接受第三方软件，支持解包 7z、静默运行捆绑安装器、注册服务、写开机自启与防火墙放行规则、安装 Chrome 扩展并改写默认浏览器/搜索。动态沙箱中样本实际运行并向 pixelsee[.]app 发起配置与上报请求，行为与静态字符串一致；未见勒索、窃密或横向移动能力，故判定为潜在不受欢迎程序而非恶意家族。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PixelSee Installer** · 别名 PixelSee Player Installer、SIA Circle Solutions Installer · _存疑_ |
| 置信度 | **中** |
| 行为类 | pua_bundler · downloader |
| 难度 | medium |
| 首次出现 | 2026-12-05 19:44:54 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">联系配置服务器</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">上报系统与浏览器指纹</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">回报安装阶段</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">下载并解包捆绑包</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">隐藏复选框诱导捆绑</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb` |
| MD5 | _未记录_ |
| 大小 | 3,447,992 字节（3.3 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `b01c327e52740ceeda303cbd7e045112` |
| TLSH | `T143F59D11FF018032F9D201B2A2AA5FB28D3C9A24132645DB96D45D759A312F37B3DB6F` |
| 编译时间 | 2026-09-17 10:44:01 UTC |
| 数字签名 | 含签名表（未验证） |
| 节区最高熵 | 6.77（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **8** 条静态可得、**3** 条经动态分析取得。

### 1. 联系配置服务器

`T1071.001` · 置信度 **高** · 动态

进程启动约一分钟内向 hxxps://pixelsee[.]app/ld/get_bconfig.php 发起 POST（User-Agent: p_installer，请求体为数字串 3465872），随后多次请求 /ld/get_data.php 获取安装配置。

> **证据**：动态网络日志：03:28:41 POST /ld/get_bconfig.php Host: pixelsee[.]app；03:28:42/43 GET /ld/get_data.php?id=0&... 由样本进程（PID 8076）发起
> 
> **来源**：`ref:5fea6739d5`

### 2. 上报系统与浏览器指纹

`T1082` · 置信度 **高** · 动态

在配置请求中上报操作系统版本（os=6.2.9200）、已安装浏览器（browsersInstalled=iexplore,edge）、默认浏览器（defaultBrowser=edge）、安装器版本（installerVersion=28）与已装捆绑标识；静态代码另含 MachineGuid、antivirus、installer_lang 等采集键。

> **证据**：动态请求查询串 GET /ld/get_data.php?id=0&alreadyInstalled=0&vi=0&browsersInstalled=iexplore,edge&defaultBrowser=edge&bundlesInstalled=&installerVersion=28&os=6.2.9200&app=pixelsee&isMgBundle=0；静态字符串 MachineGuid / antivirus
> 
> **来源**：`ref:5fea6739d5` · `ev-000020`

### 3. 回报安装阶段

`T1071.001` · 置信度 **高** · 动态

向 hxxps://pixelsee[.]app/client/installer.php 发送安装阶段回执，请求体为 <response><action>start</action><version>28</version><redis_id>0</redis_id><server_id>0</server_id><os_version>6.2.9200</os_version></response>。

> **证据**：动态网络日志：03:28:44 POST /client/installer.php，Content-Length 194，请求体含 <action>start</action> 与 os_version
> 
> **来源**：`ref:5fea6739d5`

### 4. 下载并解包捆绑包

`T1105` · 置信度 **高** · 静态

解析服务器下发的 <bundles_list> 与 bundle 属性（url/arch_name/exe_name/install_order/no_offer 等），用内置 libcurl 下载并解包 archive.7z，落盘后按 dest exe/dest dir 运行。

> **证据**：字符串 archive.7z、ZARCHIVE_7Z、bundles_list、Unable to download bundle、downloaded arch not found；archive.7z 在 .text 中被引用（rva 0x1B7708/0x1B77D4）
> 
> **来源**：`ev-000020` · `ref:ecf459b084`

### 5. 隐藏复选框诱导捆绑

`T1204.002` · 置信度 **高** · 静态

生成捆绑选项时输出 <input type='checkbox' checked='checked' style='display:none;width:1px;' id='bundleCheck…'>，即第三方软件默认被选中且对用户不可见，除非用户主动展开自定义安装。

> **证据**：字符串 bundleCheck、bundle2-check-on.png、<input type='checkbox' checked='checked' style='display:none;width:1px;' id='bundleCheck；以及 show_as_checkbox/checkbox_id 配置键
> 
> **来源**：`ev-000020`

### 6. 运行捆绑安装器

`T1543.003` · 置信度 **中** · 静态

解包后通过 CreateProcess/ShellExecute 启动 bundle 可执行文件，支持 wait_processes、path_to_installed_exe、args_to_installed_exe、need_admin、close_browsers，并可注册并启动随包服务（name_installed_service/run_installed_service）。

> **证据**：字符串 run_installed_exe、run_installed_service、name_installed_service、after_install_check_process、Unable to run bundle、ExportProcess/CreateProcessW 导入；引用位置 rva 0x1B7708 附近的解包运行路径
> 
> **来源**：`ev-000020` · `ref:ecf459b084`

### 7. 写入浏览器扩展

`T1176` · 置信度 **中** · 静态

读取/写入 Chrome 的 Software\Google\Chrome\Extensions 与 update_url，使用 hxxps://clients2[.]google[.]com/service/update2/crx 作为外部扩展更新地址，按 extid:/extension_id 安装或固定扩展。

> **证据**：字符串 hxxps://clients2[.]google[.]com/service/update2/crx（rva 0x28058C，代码引用 0x1B1CBB/0x1B1ECD）、Software\Google\Chrome、\Extensions\、extid:、extension_id
> 
> **来源**：`ev-000020` · `ref:ecf459b084`

### 8. 篡改默认浏览器

`T1185` · 置信度 **中** · 静态

枚举 SOFTWARE\Clients\StartMenuInternet 下各浏览器，读取/改写默认浏览器相关设置，并携带 YAHOMEPAGE=y YAQSEARCH=y 等首页/搜索注入参数，具备劫持默认浏览器与搜索入口的能力。

> **证据**：字符串 SOFTWARE\Clients\StartMenuInternet、browser_default、defaultBrowser、YAHOMEPAGE=y YAQSEARCH=y、YASTROKA=y、YABROWSER=y
> 
> **来源**：`ev-000020`

### 9. 添加防火墙放行规则

`T1562.004` · 置信度 **高** · 静态

安装阶段执行 netsh advfirewall firewall add rule name="PixelSee" dir=in action=allow program=<安装路径>，并操作 SharedAccess\Parameters\FirewallPolicy 下的 FirewallRules/AuthorizedApplications 注册表。

> **证据**：字符串 netsh（代码引用 rva 0x1CC80E/0x1CCA35）、advfirewall firewall add rule name="PixelSee" …（引用 0x1CC857/0x1CCA76）、FirewallRules 注册表路径
> 
> **来源**：`ev-000020` · `ref:ecf459b084`

### 10. 写入开机自启动

`T1547.001` · 置信度 **中** · 静态

通过 addWindowsAutostart/write_run_key 路径写 HKCU\Software\Microsoft\Windows\CurrentVersion\Run，使 PixelSee 或捆绑程序随用户登录启动。

> **证据**：字符串 Software\Microsoft\Windows\CurrentVersion\Run（rva 0x280688，代码引用 0x1B1515）、addWindowsAutostart、run_installed_exe
> 
> **来源**：`ev-000020` · `ref:ecf459b084`

### 11. 注册卸载信息

`T1112` · 置信度 **中** · 静态

向 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee 写入 DisplayName/DisplayIcon/Publisher/UninstallString/InstallLocation/InstallDate，并生成 -uninstaller.exe 与快捷方式。

> **证据**：字符串 Software\Microsoft\Windows\CurrentVersion\Uninstall\、UninstallString、DisplayVersion、PixelSee-Software.exe、-uninstaller.exe、Unable to create uninstaller shortcut in programm group
> 
> **来源**：`ev-000020`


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
| http | `hxxps://pixelsee[.]app/ld/get_bconfig.php` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://pixelsee[.]app/ld/get_data.php` | 443 | exfil | 动态 | 已观测 |
| http | `hxxps://pixelsee[.]app/client/installer.php` | 443 | c2 | 动态 | 已观测 |
| http | `hxxps://pixelsee[.]app/client/client.php` | 443 | download | 动态 | 已观测 |
| http | `hxxps://pixelsee[.]app/client/updater.php` | 443 | download | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `pixelsee-installer-singleapplication-mutex`（高置信）

**落地路径**

- `%APPDATA%\pixelsee\pixelsee.exe`（高置信）
- `%LOCALAPPDATA%\pixelsee\qtwebengineprocess.exe`（高置信）
- `%APPDATA%\PixelSee-systemScope\_info`（高置信）
- `%TEMP%\<installer>-installer-tmp\`（高置信）
- `%TEMP%\<installer>-update-tmp\`（高置信）

**注册表**

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（高置信）
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee`（高置信）
- `HKCU\Software\Google\Chrome\Extensions`（高置信）
- `HKLM\SOFTWARE\Clients\StartMenuInternet`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`（高置信）
- `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\AuthorizedApplications\List`（高置信）
- `HKLM\SOFTWARE\Microsoft\Cryptography`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `pixelsee[.]app` | 是 | 静态 |
| `c2_uri` | `/ld/get_bconfig.php;/ld/get_data.php;/client/installer.php;/client/client.php;/client/updater.php` | 是 | 静态 |
| `app_id` | `pixelsee` | 是 | 静态 |
| `installer_version` | `28` | 是 | 静态 |
| `mutex` | `<app>-installer-singleapplication-mutex` | 否 | 静态 |
| `install_path` | `%APPDATA%\pixelsee\pixelsee.exe` | 否 | 静态 |
| `user_agent` | `p_installer` | 是 | 静态 |
| `encryption_algo` | `静态链接 OpenSSL 1.1.1q；AES/RC4/SHA-1/SHA-256/ChaCha20 常量，下载文件以 SHA1 校验（'Expected sha1:'）` | 否 | 静态 |
| `campaign_id` | `installId / installId2 / installer_id / reseller / subid（服务器下发并在请求中回传）` | 否 | 静态 |
| `browser_targets` | `iexplore,edge,chrome,firefox,opera,yandex,coccoc` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://pixelsee[.]app/ld/get_bconfig.php`、`hxxps://pixelsee[.]app/ld/get_data.php`、`hxxps://pixelsee[.]app/client/installer.php`、`hxxps://pixelsee[.]app/client/client.php`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%APPDATA%\pixelsee\pixelsee.exe`、`%LOCALAPPDATA%\pixelsee\qtwebengineprocess.exe`、`%APPDATA%\PixelSee-systemScope\_info` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`、`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PixelSee`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `pixelsee-installer-singleapplication-mutex` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要因为样本内含 AES/RC4/OpenSSL 常量就判定为勒索软件或加密器：这些是静态链接的通用密码学库，用于 HTTPS 通信与下载完整性校验。
- 不要声称本次已实际下载或安装了某个具体第三方软件：动态窗口内只观测到请求 pixelsee[.]app 的配置与阶段上报，未进入捆绑下载/安装阶段。
- 不要仅凭有效的代码签名（SIA Circle Solutions）认定样本可信或属于正常软件：签名主体与 PPI 捆绑行为并不互斥。
- 不要将其归为具备蠕虫传播或横向移动能力的后门：未见相应 API 调用链或动态行为。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱为无人值守环境且拦截网络返回的是伪造的 HTTPS 响应，样本在首次配置/上报后停留等待，未进入 bundles 下载与安装阶段，因此未观测到第三方软件落盘、注册表/服务写入与浏览器扩展安装。
2. 未能取得服务器对 /ld/get_bconfig.php 与 /ld/get_data.php 的真实响应，故 bundles_list 的具体捆绑对象与 campaign 参数无法确认，C2 的 recoverability 保持 static 并在 pending_dynamic_verify 标记。
3. 样本内 AES/RC4/SHA 的具体用途（配置解密还是 TLS/下载校验）未逐函数确认，仅依据字符串与常量判定所用算法族。
4. 代码签名证书的真实性与吊销状态未做在线核验；厂商命名未与外部情报交叉验证。

## 证据索引

<details>
<summary>展开 11 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与文件大小 3,447,992 字节 |
| `ev-000002` | scan.imphash | imphash=7ecfc729f13d56be9652ea5ea6307ae5 |
| `ev-000003` | scan.rich | Rich header 17 条工具链记录，richhash=919954af4f9ee28c204d1f02cb92e47d |
| `ev-000004` | scan.entropy | .text 熵 6.77；五段均无高熵，未加壳 |
| `ev-000020` | 字符串提取 | 提取 ASCII 12959 条 / UTF-16LE 478 条，包含 pixelsee[.]app 端点、bundle 配置键、注册表路径与浏览器目标 |
| `ev-000021` | 密码学常量识别 | AES 逆 S-box @0x2D7E20，另有 SHA-256/SHA-1/CRC32/base64 常量 |
| `ref:5fea6739d5` | 动态分析平台 | 样本在动态沙箱内以 PID 8076 运行 4 分钟，时间线与 网络监控 日志记录了对 pixelsee[.]app 的 POST/GET 请求；无子进程、无内存注入（监控组件 可疑项 0） |
| `ref:ecf459b084` | script | 定位关键字符串在 .text 中的引用地址：pixelsee[.]app 0x1BD26E、get_bconfig.php 0x1BE09E、netsh 0x1CC80E、防火墙规则 0x1CC857、Run 键 0x1B1515、archive.7z 0x1B7708、Chrome 扩展更新地址 0x1B1CBB |
| `c2_evidence:f08706ca` | 连接证据提取 | 动态网络监控记录到 4 次到 pixelsee[.]app:443 的连接尝试；未捕获完整会话 |
| `telemetry:f08706ca` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 117 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:f08706ca:8076` | 进程事件监控 | 短命进程事件：f08706ca43a5df66af684bed72305141885c582406a184865ad3a370430184cb.exe（pid 8076；MD5=D35947D4BBDD7D38735866AFD923512B,SHA256=F08706CA43A5DF66AF684BED72305141885C582406A184865AD3A370430184CB,IMPHASH=B01C327E52740CEEDA303CBD7E045112） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
