---
title: "恶意样本分析：SourceUse HVNC（PE · exe · fbe23807）"
listTitle: "SourceUse HVNC · fbe23807"
published: 2026-12-03
draft: false
description: "恶意（置信度中）：SourceUse HVNC · rat/backdoor · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["SourceUse HVNC", "rat", "backdoor", "PE"]
family: "SourceUse HVNC"
behaviors: ["rat", "backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SourceUse HVNC**（存疑） · 置信度 **中**
> 
> 别名：sourceuse、SU-HVNC、WinUpdate HVNC
> 
> 样本为 Go/cgo 构建的 HVNC 远控植入体：内置配置在文件末尾以 SRCUSECFG1 魔数+8字节密钥异或封装，解密后得到四个 C2 服务器、32 位共享密钥与 agent_id；代码包含屏幕采集（BitBlt/GetDIBits+WebP）、隐藏桌面（CreateDesktopW/winsta0\default）、键鼠注入、UIA 点击/取文本、剪贴板读取、会话0重启到用户桌面、自删除与结束任务管理器等能力。真实动态中该进程持续向配置中的四个 C2 发起 WebSocket Upgrade 请求并携带 X-SU-Secret，属于明确的远控通信行为。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SourceUse HVNC** · 别名 sourceuse、SU-HVNC、WinUpdate HVNC · _存疑_ |
| 置信度 | **中** |
| 行为类 | rat · backdoor |
| 难度 | medium |
| 首次出现 | 2026-12-02 06:36:31 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置配置</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">WebSocket 回连 C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">轮询多组服务器</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1008</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">隐藏桌面采集屏幕</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">创建隐藏桌面运行浏览器</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270` |
| MD5 | _未记录_ |
| 大小 | 6,813,984 字节（6.5 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `9b5884549c7a85969e1781bb9f3329f4` |
| TLSH | `T137665A07FCA569E9C0AED1308A769122BB317C491B2127E71B90F7382F76BD06D79358` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.29（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **9** 条静态可得、**2** 条经动态分析取得。

### 1. 解密内置配置

`T1027` · 置信度 **高** · 静态

在自身文件末尾查找魔数 SRCUSECFG1，读取其前 4 字节长度，再用 8 字节密钥 su5x0r7Q 按位循环异或，解出 JSON 配置（服务器列表、secret、agent_id、salt、心跳间隔）。

> **证据**：0x14024250a 异或循环（movzx r8d,[rcx+rdx] / movzx r9d,[key+r10] / xor r8d,r9d / mov [rax+rcx],r8b），密钥表 @0x140400664 = 'su5x0r7Q'；文件尾 0x112 长度 + 'SRCUSECFG1'
> 
> **来源**：`ref:cca50fcf1d` · `ref:8a1770bead` · `ref:40a107068f`

### 2. WebSocket 回连 C2

`T1071.001` · 置信度 **高** · 动态

向配置中的服务器发起 WebSocket 升级请求：GET /ws/agent-hvnc?aid=c08a4920，携带 Connection: Upgrade、Upgrade: websocket、Sec-WebSocket-Key 及鉴权头 X-SU-Secret。

> **证据**：动态沙箱网络日志：4548 进程 GET /ws/agent-hvnc?aid=c08a4920 HTTP/1.1；Host: copperlark[.]cyou:80；X-SU-Secret: 2560e8219851aadbdd52c3d2bd307aca
> 
> **来源**：`ref:6991c99673` · `ref:888d55cba8`

### 3. 轮询多组服务器

`T1008` · 置信度 **高** · 动态

在约 3 到 5 秒内轮流连接 copperlark[.]cyou:80、copperlark[.]cyou:443、93.152.221[.]172:7777、driftwillow[.]cyou:443，形成多通道回连与故障切换。

> **证据**：动态沙箱网络日志中四个 Host 均出现；系统事件遥测记录进程 4548 对 copperlark[.]cyou、driftwillow[.]cyou 的 DNS 查询（02:30:16 起）
> 
> **来源**：`ref:888d55cba8` · `ref:27bf35963f` · `ref:97042b42c8`

### 4. 隐藏桌面采集屏幕

`T1113` · 置信度 **高** · 静态

使用 GDI 抓屏（BitBlt/StretchBlt/GetDIBits）获取窗口画面，以 chai2010/webp 编码为 WebP 帧后经 WebSocket 发送；采集对象包括 Chrome/Edge/Brave/Opera/Vivaldi/Firefox 等浏览器窗口。

> **证据**：符号 main.(*capturer).grab/wallLoop、main.(*webpFrameEncoder).encode；字符串 BitBlt/StretchBlt/GetDIBits/PatBlt 与 github[.]com/chai2010/webp@v1.4.0
> 
> **来源**：`ref:a14bd68c9a` · `ref:6eac364fdf` · `ref:80cc79420d`

### 5. 创建隐藏桌面运行浏览器

`T1564.003` · 置信度 **高** · 静态

调用 CreateDesktopW 创建隐藏桌面，SetThreadDesktop 切换后以 --user-data-dir 方式启动浏览器，并在 winsta0\default 上投递窗口，使被控端看不到浏览会话。

> **证据**：字符串 CreateDesktopW/SetThreadDesktop/winsta0\default/--user-data-dir/hvnc-browser/hvnc-stealth-；函数 main.createHiddenDesktop/spawnOnDesktop
> 
> **来源**：`ref:d5c4e0a077` · `ref:6eac364fdf`

### 6. 注入键鼠与 UIA 操作

`T1219` · 置信度 **高** · 静态

通过 SendInput、MapVirtualKeyW、ScreenToClient 等模拟鼠标键盘；并通过 UIA 接口（uiaClickAt/uiaClickInWindow/uiaCopyText/uiaTextSelection）远程点击控件与读取控件文本。

> **证据**：函数 main.sendMouseButton/handleInput/inputThread/uiaClickAt/uiaCopyText；字符串 SendInput/MapVirtualKeyW/ScreenToClient
> 
> **来源**：`ref:80cc79420d` · `ref:a14bd68c9a`

### 7. 读取剪贴板文本

`T1115` · 置信度 **高** · 静态

打开剪贴板并读取文本内容，配合 UIA 文本选择把被控端复制内容回传。

> **证据**：函数 main.readClipboard/main.uiaTextSelection；字符串 OpenClipboard/GetClipboardData/CloseClipboard/copytext/getclip
> 
> **来源**：`ref:d5c4e0a077` · `ref:80cc79420d`

### 8. 会话0重启到用户桌面

`T1134.002` · 置信度 **高** · 静态

检测到运行在非交互会话时，使用 WTSQueryUserToken 获取控制台用户令牌，再以该令牌在交互会话中重新启动自身，并清理 USERPROFILE 等环境变量。

> **证据**：字符串 session 0: respawned from user temp %s (pid %d)、session 0: WTSQueryUserToken failed、env sanitized；函数 main.reexecInUserSession/sanitizeUserEnv
> 
> **来源**：`ref:d5c4e0a077` · `ref:80cc79420d`

### 9. 结束任务管理器与浏览器

`T1562.001` · 置信度 **高** · 静态

枚举窗口与进程，结束 Taskmgr.exe、清理残留浏览器进程与孤儿模块，降低被察觉概率。

> **证据**：函数 main.killTaskmgr/killChildren/killOrphanModules/killbrowsers；字符串 Taskmgr.exe、tasklist、taskkill、robocopy、profiles
> 
> **来源**：`ref:80cc79420d` · `ref:919bcdebe1`

### 10. 自删除与旧模块清理

`T1070.004` · 置信度 **高** · 静态

运行或退出时删除自身文件、清理旧版本模块与临时文件，减少落地痕迹。

> **证据**：函数 main.selfDelete/main.cleanOldModules/main.sameFile；调用 os.RemoveAll/filepath.Glob
> 
> **来源**：`ref:80cc79420d`

### 11. 支持 SOCKS5 代理

`T1090` · 置信度 **中** · 静态

使用 gorilla/websocket 的 SOCKS5 代理拨号实现，可经代理连接 C2。

> **证据**：符号 github[.]com/gorilla/websocket.proxy_SOCKS5/(*proxy_socks5).Dial；字符串 socks5
> 
> **来源**：`ref:a14bd68c9a` · `ref:80cc79420d`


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
| http | `hxxp://copperlark[.]cyou:80` | 80 | c2 | 动态 | 已观测 |
| http | `hxxps://copperlark[.]cyou:443` | 443 | c2 | 动态 | 已观测 |
| http | `hxxp://93[.]152[.]221[.]172:7777` | 7777 | c2 | 动态 | 已观测 |
| http | `hxxps://driftwillow[.]cyou:443` | 443 | c2 | 动态 | 已观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%USERPROFILE%\hvnc.log`（高置信）
- `%APPDATA%\hvnc-browser-*`（高置信）
- `%TEMP%\hvnc-stealth-*`（高置信）
- `%TEMP%\hvnc-note-*`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `copperlark[.]cyou; driftwillow[.]cyou; 93[.]152[.]221[.]172` | 是 | 静态 |
| `c2_ports` | `80, 443, 7777` | 是 | 静态 |
| `c2_uri` | `/ws/agent-hvnc?aid=c08a4920` | 是 | 静态 |
| `auth_header` | `X-SU-Secret: 2560e8219851aadbdd52c3d2bd307aca` | 是 | 静态 |
| `agent_id` | `c08a4920` | 是 | 静态 |
| `interval` | `15` | 否 | 静态 |
| `config_encoding` | `尾部 10 字节魔数 SRCUSECFG1；其前 4 字节为明文长度；正文与 8 字节密钥 su5x0r7Q 循环异或` | 是 | 静态 |
| `salt` | `6cf898642a67bf14` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxp://copperlark[.]cyou:80`、`hxxps://copperlark[.]cyou:443`、`hxxp://93[.]152[.]221[.]172:7777`、`hxxps://driftwillow[.]cyou:443`（端口 80, 443, 7777）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%USERPROFILE%\hvnc.log`、`%APPDATA%\hvnc-browser-*`、`%TEMP%\hvnc-stealth-*` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭 AES S-box/SHA-256 常量判定载荷使用 AES 加密：这些常量来自 Go 标准库 TLS/crypto，样本未显示自定义 AES 载荷封装。
- 未观察到注册表 Run 键、服务或计划任务写入，不能声称样本具备持久化。
- 未观察到浏览器口令、Cookie、钱包或文件批量窃取，不能归类为 stealer。
- 未观察到横向移动或勒索加密行为，不能报 worm/ransomware。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. C2 地址、端口、URI、secret 与 agent_id 来自内置配置的静态解密；动态中虽观察到完整的 WebSocket Upgrade 请求，但未记录到服务器响应，故 C2 成功会话未确认，相关条目按 static 记录并保留 pending_dynamic_verify。
2. 动态运行窗口内未观察到注册表 Run 键、服务、计划任务或自启动目录写入，持久化能力无法确认。
3. 样本已在交互会话中运行，未触发会话0重启路径；该能力由静态代码与字符串推断。
4. 反调试片段（rdtsc 计时、int 2Dh、cpuid、GetThreadContext）未做调用链确认，未作为行为结论。
5. 沙箱基线中 Defender 实时/行为监控处于关闭状态（环境预设），不能据此推断样本修改了安全软件。
6. 未观察到 winupdate.json/sourceuse.json 落盘，相关文件名仅作为内置命名字符串出现。

## 证据索引

<details>
<summary>展开 25 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:a1f59d7ca0` | 样本分诊 | sha256/imphash/12 节区/熵/导入导出统计，无加壳信号 |
| `ref:c1d6726a93` | PE 结构解析 | AMD64 GUI PE，12 节，导出 _cgo_stub_export，imagebase 0x140000000 |
| `ref:a65cc8c585` | 导入表解析 | 112 个导入符号，KERNEL32 + CRT；网络 API 经字符串动态加载 |
| `ref:28523a63b5` | pe.exports | 唯一导出 _cgo_stub_export（DLL 名 a.out.exe），提示 cgo 构建 |
| `ref:a14bd68c9a` | 字符串提取 | 18069 条 ASCII 字符串，含 HVNC/浏览器/剪贴板/反调试相关文本 |
| `ref:190972ccdd` | 密码学常量识别 | AES/SHA-256/CRC32/base64 常量（来自 Go 标准库与 TLS） |
| `ref:795d301e48` | unpack.detect | 无壳信号 |
| `ref:e4f3fb8f76` | unpack.antidebug | 静态命中 GetThreadContext/rdtsc/int 2Dh/cpuid（未验证调用链） |
| `ref:22b7b2e47b` | script | 解析 Go buildinfo：go1.26.4，path sourceuse/hvnc，mod sourceuse，依赖 webp v1.4.0/gorilla-websocket v1.5.3，CGO_ENABLED=1 |
| `ref:40a107068f` | script | 识别 288 字节覆盖层：278 字节数据 + 10 字节 SRCUSECFG1 魔数 |
| `ref:8a1770bead` | script | 反汇编 0x140242500 区域，定位 8 字节循环异或解密循环与密钥表地址 0x140400664 |
| `ref:cca50fcf1d` | script | 以 su5x0r7Q 解密内置配置，得到 server(s)/secret/agent_id/salt/interval 的 JSON |
| `ref:d5c4e0a077` | 字符串提取 | 上下文命中 CreateDesktopW/winsta0/hvnc-browser/SRCUSECFG1/winupdate.json/X-SU-Secret 等 |
| `ref:919bcdebe1` | 字符串提取 | 上下文命中 /ws/agent-hvnc?aid=、tasklist/taskkill/robocopy/profiles/findapps 等命令串 |
| `ref:80cc79420d` | 字符串提取 | Go 符号表：main.(*capturer)/webpFrameEncoder/uia*/readClipboard/reexecInUserSession/selfDelete 等 |
| `ref:6eac364fdf` | script | 解密配置逐字段输出，并命中浏览器/剪贴板/键盘相关关键词 |
| `ref:8ffed7f0ae` | 动态分析平台 | 真实动态投递：样本 PID 4548 启动，采集 2 个时间点内存转储，收集网络与遥测后回滚 |
| `ref:97042b42c8` | 动态分析平台 | 时间线：02:30:06 样本创建，02:33:05 收口，无子进程候选 |
| `ref:888d55cba8` | 动态分析平台 | 网络日志：四个 C2 的 DNS/HTTP 记录，含 GET /ws/agent-hvnc?aid=c08a4920 与 X-SU-Secret |
| `ref:6991c99673` | 动态分析平台 | WebSocket Upgrade 请求完整头部样本（Host copperlark[.]cyou:80） |
| `ref:27bf35963f` | 动态分析平台 | 系统事件遥测：PID 4548 对 copperlark[.]cyou/driftwillow[.]cyou 的 DNS 查询 |
| `ref:3960387611` | 动态分析平台 | 进程遥测：仅分析工具/系统 rundll32，无样本派生子进程 |
| `c2_evidence:fbe23807` | 连接证据提取 | 动态网络监控记录到 227 次到 93.152.221[.]172:7777, copperlark[.]cyou:443, copperlark[.]cyou:80, driftwillow[.]cyou:443 的连接尝试；未捕获完整会话 |
| `telemetry:fbe23807` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 271 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:fbe23807:4548` | 进程事件监控 | 短命进程事件：fbe2380741fb39db648fa3254702c3ade2bfb722fdd34fddebdb3c680e2a5270.exe（pid 4548；MD5=4EDE02125CDB941619A747804E6B1B41,SHA256=FBE2380741FB39DB648FA3254702C3ADE2BFB722FDD34FDDEBDB3C680E2A5270,IMPHASH=9B5884549C7A85969E1781BB9F3329F4） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
