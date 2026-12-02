---
title: "恶意样本分析：PhantomStealer（PE · exe · ed198c2f）"
published: 2026-11-28
draft: false
description: "恶意（置信度高）：PhantomStealer · stealer/loader/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Phantom","stealer","loader","injector","PE"]
family: "Phantom"
behaviors: ["stealer","loader","injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PhantomStealer** · 置信度 **高**
> 
> 别名：Phantom Stealer、PhantomStealer4
> 
> 样本以 .NET 养牛模拟程序（Highland Droving）作为伪装，启动时从内嵌位图解码数据并经反射加载。动态沙箱中父进程自派生同名子进程，内存取证在子进程中取得注入的 PhantomStealer4 窃密模块；网络监控记录其解析 ftp.quebradaputique[.]cl 并连接 21 端口。解密后的载荷配置启用了密码、Cookie、信用卡、键盘记录、剪贴板与 FTP 回传功能。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PhantomStealer** · 别名 Phantom Stealer、PhantomStealer4 |
| 置信度 | **高** |
| 行为类 | stealer · loader · injector |
| 难度 | hard |
| 首次出现 | 2026-11-27 16:53:51 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/ed198c2f3df273ecf6fad7fa3ce5fde56191f8cda578941e87297a8a522d6fc9/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装养牛管理程序</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">位图隐写藏载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">反射加载内存程序集</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">自派生同名子进程</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">注入窃密载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `ed198c2f3df273ecf6fad7fa3ce5fde56191f8cda578941e87297a8a522d6fc9` |
| MD5 | _未记录_ |
| 大小 | 2,665,984 字节（2.5 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **11** 条行为，每条都挂了证据；其中 **8** 条静态可得、**3** 条经动态分析取得。

### 1. 伪装养牛管理程序

`T1036` · 置信度 **高** · 静态

以 Highland Droving 养牛模拟 WinForms 界面作为外壳，程序集版本 1.0.0[.]0、内部名 IfVQ.exe，启动即进入载荷逻辑而非正常业务功能。

> **证据**：PE 元数据 Highland Droving/IfVQ.exe；.text 熵 7.91、无导入表；UI 资源与大位图
> 
> **来源**：`ref:6b26cd245f` · `ref:b0577d8704` · `ref:f71644dbc2`

### 2. 位图隐写藏载荷

`T1027.003` · 置信度 **高** · 静态

从 Grok 位图资源按像素通道解码数据（myP 调用 JPh.EPV，长度 71680），写入字段 Tyq 供后续加载。

> **证据**：IL: LT7.QTh.myP -> Resources.get_Grok -> JPh.EPV(71680) -> stfld Tyq；JPh.EPV 按 slot/3 取像素、slot%3 选 B/G/R 通道
> 
> **来源**：`ref:bed3f40d3c` · `ref:6d461d0c6f`

### 3. 反射加载内存程序集

`T1620` · 置信度 **高** · 静态

通过 Type.InvokeMember 调用 Assembly.Load(byte[]) 加载解码后的程序集，再以 GetExportedTypes[1] 与 Activator.CreateInstance 实例化执行，载荷不落盘。

> **证据**：IL: LT7.QTh.uyy -> InvokeMember('System.Reflection.Assembly','Load') -> GetExportedTypes[1] -> Activator.CreateInstance
> 
> **来源**：`ref:bed3f40d3c`

### 4. 自派生同名子进程

`T1055` · 置信度 **高** · 动态

父进程运行约 50 秒后以相同镜像路径创建子进程；内存取证在子进程中检测到被植入的 PE。

> **证据**：动态事件：pid 2600 创建 pid 1236（同名 ed198...exe）；内存取证报告 Implanted PE=1，注入模块基址 0x140000000
> 
> **来源**：`ref:48775c415e` · `ref:c76f549d17`

### 5. 注入窃密载荷

`T1055` · 置信度 **高** · 动态

子进程内存中的植入模块为 PhantomStealer4 窃密器（416 个类型、1748 个方法），包含密码/Cookie/信用卡/键盘记录/RunPE/配置解密等组件。

> **证据**：0x140000000 内存转储 sha256=c83058a0...；TypeDef 命名空间 PhantomStealer4；Config/Passwords/Cookies/Keylogger/RunPE 类型
> 
> **来源**：`ref:c76f549d17` · `ref:2fe1d6af65` · `ref:b4105f6365`

### 6. 解析并连接FTP

`T1071.002` · 置信度 **高** · 动态

运行时解析域名 ftp.quebradaputique[.]cl，并向 21 端口发起 TCP 连接；网络监控显示 FTP 会话建立后立即断开，未取得认证后的命令/响应。

> **证据**：动态事件：DNS A 查询 ftp.quebradaputique[.]cl；ed198...exe(1236) requested TCP 192.0.2[.]123:21；FTP session opened/closed
> 
> **来源**：`ref:48775c415e`

### 7. 解密FTP回传配置

`T1140` · 置信度 **高** · 静态

Config.InitialDecrypt 对 .cctor 内 Base64+AES-256-CBC/PKCS7 密文解密，得到 FTP 主机、账号 Admin@quebradaputique[.]cl、口令 NewPass#2024 以及互斥体名。

> **证据**：Config..cctor 三个 Base64 密文 + Decrypt.DecryptConfig/AesDecrypt；早期内存转储中可见解密后的主机与账号明文
> 
> **来源**：`ref:af352db936` · `ref:2fe1d6af65`

### 8. 窃取浏览器凭据

`T1555.003` · 置信度 **高** · 静态

载荷具备 Chromium/Gecko 浏览器密码、Cookie、信用卡数据恢复能力，并通过内嵌 chromelevator.exe 与 RunPE 读取浏览器数据库。

> **证据**：PhantomStealer4 ChromiumRecovery/Cookies/CreditCard/GeckoRecovery；字符串 'chromelevator.exe'、'passwords.json'、'cookies.sqlite'
> 
> **来源**：`ref:b4105f6365` · `ref:2fe1d6af65`

### 9. 收集加密钱包

`T1555` · 置信度 **高** · 静态

枚举并复制浏览器扩展钱包与桌面钱包（Exodus、Electrum、Atomic、MetaMask、TrustWallet 等）数据，准备回传。

> **证据**：字符串 Exodus\exodus.wallet、Ethereum\keystore、MetaMask\IndexedDB、TrustWallet 等；DesktopWallets/BrowserWallets 类型
> 
> **来源**：`ref:b4105f6365` · `ref:2fe1d6af65`

### 10. 记录键盘输入

`T1056.001` · 置信度 **高** · 静态

配置启用键盘记录组件，持续捕获按键并生成日志文件，具备经 FTP/Discord/Telegram/SMTP 回传的实现。

> **证据**：Config..cctor KeyloggerCheckBox=1；字符串 'Keylogger file uploaded to FTP successfully'、'UploadKeyToFtpAsync'
> 
> **来源**：`ref:b4105f6365` · `ref:2fe1d6af65`

### 11. 监控窃取剪贴板

`T1115` · 置信度 **高** · 静态

配置启用剪贴板监控，累计复制内容（字符串提示每 20 次保存）并生成回传报告。

> **证据**：Config..cctor ClipboardCheckBox=1；字符串 'Clipboard logger started. Will save and send every 20 copies.'
> 
> **来源**：`ref:b4105f6365` · `ref:2fe1d6af65`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `ftp[.]quebradaputique[.]cl` | 21 | exfil | 静态 | ⏳ 未观测 |

### 主机

**互斥体**

- `5ZUUGV91LMAFT11D81DY`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `ftp[.]quebradaputique[.]cl` | 是 | 静态 |
| `c2_port` | `21` | 是 | 静态 |
| `ftp_user` | `Admin@quebradaputique[.]cl` | 是 | 静态 |
| `ftp_password` | `NewPass#2024` | 是 | 静态 |
| `exfil_protocol` | `FTP` | 是 | 静态 |
| `mutex` | `5ZUUGV91LMAFT11D81DY` | 是 | 静态 |
| `encryption_algo` | `AES-256-CBC/PKCS7（Base64 封装，双层密钥派生）` | 否 | 静态 |
| `enabled_features` | `passwords,cookies,credit_cards,keylogger,clipboard,screenshots,ftp` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不是勒索软件：载荷虽包含 Ransomware/RansomNote 类与 RansomCheckBox 字段，但配置为关闭，未观察到文件加密或勒索行为。
- 不是交互式 RAT/后门：当前行为为单向信息窃取与 FTP 回传，未发现远程指令控制或交互式 shell 通道。
- 未观察到自启动持久化：AutoRunCheckBox 为 0，动态窗口内未发现注册表 Run 键写入；不能据此判定已持久化。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 是（stage2 `c83058a003675371539c138a94f3e39e1edeb72585035b4a861107a26782b491`） |

**局限与待验证**

1. 动态窗口内只捕获到 FTP 多次连接建立后立即断开，未取得认证后的命令/响应或上传成功证据，因此 C2/回传通道按静态配置记录并保留待动态确认。
2. 完整子进程内存转储在收集阶段超时截断，已用完整早期转储与模块转储交叉验证载荷身份与配置。
3. 未观察到落盘文件、注册表 Run 键或计划任务；配置中 AutoRun/Melt/Defender 相关开关为 0，这些能力仅为静态可见。
4. 位图解码得到的 71680 字节数据与内存中 2,007,040 字节 PhantomStealer 模块之间的完整拼接关系尚未完全还原，最终执行载荷身份已由内存取证确认。
5. 动态执行仅在离线隔离沙箱中完成，未进行真实外网回连；FTP 凭据来自载荷配置解密，未用于实际登录。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 原始样本 sha256=ed198c2f...、md5=ad9caf16... |
| `ev-000004` | 样本分诊 | 原始样本加壳可能性 0.6：.text 熵 7.91、导入符号 0 |
| `ev-000005` | 字符串提取 | 原始样本字符串：Highland Droving、Grok/eGPY、HighlandDrovingRoad 资源 |
| `ev-000006` | 密码学常量识别 | 原始样本 MD5 T-table 常量 |
| `ev-000007` | 哈希与指纹 | 内存载荷 sha256=c83058a0... |
| `ev-000009` | 样本分诊 | 载荷 .text 熵 7.48、无导入（.NET 内存模块） |
| `ev-000022` | 字符串提取 | 载荷字符串：Phantom 标识、Discord/FTP/chromelevator/浏览器路径等 |
| `ev-000023` | evidence.record | AES 配置解密：FTP host/user/pass、mutex |
| `ev-000024` | evidence.record | dnfile 解析载荷命名空间 PhantomStealer4 与关键类型 |
| `ev-000025` | evidence.record | dncil 反汇编 stager：位图解码、Assembly.Load、CreateInstance |
| `ref:48775c415e` | 动态分析平台 | 动态：pid 2600 -> 1236 自派生、注入 PE 转储、DNS/TCP 连接 ftp[.]quebradaputique[.]cl:21 |
| `ref:af352db936` | evidence.record | 配置解密证据（同 ev-000023） |
| `ref:2fe1d6af65` | evidence.record | PhantomStealer4 元数据证据（同 ev-000024） |
| `ref:bed3f40d3c` | evidence.record | stager 反汇编证据（同 ev-000025） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
