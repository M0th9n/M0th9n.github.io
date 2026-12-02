---
title: "恶意样本分析：PowerShell JSE Downloader（other · jse · 3c8706da）"
published: 2026-11-27
draft: false
description: "恶意（置信度低）：PowerShell JSE Downloader · downloader/dropper · 难度 easy · 纯静态分析"
tags: ["JSE","downloader","dropper"]
behaviors: ["downloader","dropper"]
formats: ["JSE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PowerShell JSE Downloader**（存疑） · 置信度 **低**
> 
> 别名：JSE Dropper、PowerShell Stager
> 
> 完整源码可读（非 JScript.Encode 加密的明文 .jse），逐行可见“建目录→HTTPS 下载远程 PowerShell 脚本→随机文件名落地 C:\Temp→隐藏窗口以 -nop -ep bypass 启动 powershell.exe -file”的完整链路，属于典型的脚本下载器/投放器：自身不含业务功能，唯一目的就是把远端脚本取回并在本机静默执行。未在隔离环境中引爆，故运行时行为（二阶段内容、外联结果）不计入定级依据。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PowerShell JSE Downloader** · 别名 JSE Dropper、PowerShell Stager · _存疑_ |
| 置信度 | **低** |
| 行为类 | downloader · dropper |
| 难度 | easy |
| 首次出现 | 2026-11-24 15:45:45 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/3c8706da6172c8bb31a54e68e5a51d1a5d3556ffda5ce51db944b5472599f79b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">创建 C:\Temp 落地目录</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1074.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">下载远程 PowerShell 脚本</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">用 Web 协议出网</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">随机文件名落盘</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">隐藏窗口执行脚本</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `3c8706da6172c8bb31a54e68e5a51d1a5d3556ffda5ce51db944b5472599f79b` |
| MD5 | _未记录_ |
| 大小 | 3,724 字节（3.6 KB） |
| 类型 | other · `jse` |

## 行为分析

共 **7** 条行为，每条都挂了证据，且全部静态可得。

### 1. 创建 C:\Temp 落地目录

`T1074.001` · 置信度 **高** · 静态

通过 Scripting.FileSystemObject 的 FolderExists/CreateFolder 检查并创建 C:\Temp，作为后续脚本的落地目录。

> **证据**：off 790 ctx.fs.FolderExists / off 846 ctx.fs.CreateFolder（scan.strings 命中）
> 
> **来源**：`ev-000001`

### 2. 下载远程 PowerShell 脚本

`T1105` · 置信度 **高** · 静态

使用 MSXML2.XMLHTTP 以同步 GET 方式请求 hxxps://dbulyakov[.]ru/.../7KMK7.ps1，状态码为 200 时取 responseText 作为载荷，失败最多重试 3 次。

> **证据**：off 1254 ctx.http.open('GET', ctx.address, false) / off 1347 status===200 / off 533 URL 字面量
> 
> **来源**：`ev-000001`

### 3. 用 Web 协议出网

`T1071.001` · 置信度 **高** · 静态

载荷获取仅走 HTTP(S)（MSXML2.XMLHTTP，默认 User-Agent），不依赖自建 TCP/UDP 通道。

> **证据**：off 424 new ActiveXObject('MSXML2.XMLHTTP') / off 533 hxxps:// URL
> 
> **来源**：`ev-000001`

### 4. 随机文件名落盘

`T1036` · 置信度 **高** · 静态

以 Math.random.toString(36) 生成 8 位大写字母数字后缀，拼接为 C:\Temp\<随机>.ps1 后用 CreateTextFile 覆盖写入下载内容。

> **证据**：off 1879 Math.random.toString(36).substring(2,10).toUpperCase / off 1960 scriptPath / off 2034 CreateTextFile
> 
> **来源**：`ev-000001`

### 5. 隐藏窗口执行脚本

`T1059.001` · 置信度 **高** · 静态

调用 WScript.Shell.Run 启动 powershell.exe，传入 -nop -ep bypass -file "<落盘路径>"，窗口样式 0（隐藏）并等待进程结束。

> **证据**：off 2198 'powershell.exe -nop -ep bypass -file "' + scriptPath / off 2276 窗口样式 0 / off 2296 waitOnReturn=true
> 
> **来源**：`ev-000001`

### 6. 绕过执行策略限制

`T1562.001` · 置信度 **高** · 静态

通过 -nop（不加载用户配置）与 -ep bypass（绕过执行策略）抑制警告横幅并允许未签名脚本执行。

> **证据**：off 2198 命令行参数串 '-nop -ep bypass'
> 
> **来源**：`ev-000001`

### 7. 暴露可重配执行接口

`T1059.007` · 置信度 **高** · 静态

把 run/config/reset 三个方法组成 api 对象挂到全局 this.ScriptAPI，宿主或后续脚本可改写 address/directory/maxAttempts 后再次执行同一链路。

> **证据**：off 3692 this.ScriptAPI = api; / off 3329 config(key,value)
> 
> **来源**：`ev-000001`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://dbulyakov[.]ru/wp-includes/Text/1zquynx/atrxgsh/gufzwrv/7KMK7[.]ps1` | 443 | download | 静态 | ⏳ 未观测 |
| dns | `dbulyakov[.]ru` | 443 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `C:\Temp\`
- `C:\Temp\<8位随机大写字母数字>.ps1`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `dbulyakov[.]ru` | 是 | 静态 |
| `download_url` | `hxxps://dbulyakov[.]ru/wp-includes/Text/1zquynx/atrxgsh/gufzwrv/7KMK7[.]ps1` | 是 | 静态 |
| `install_path` | `C:\Temp\<random>.ps1` | 是 | 静态 |
| `execution_command` | `powershell.exe -nop -ep bypass -file "<scriptPath>"` | 是 | 静态 |
| `retry_count` | `3（attempt 0..2，maxAttempts=2）` | 否 | 静态 |
| `encryption_algo` | `none（明文 JScript，无 JScript.Encode）` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称已观测到二阶段 7KMK7.ps1 的实际能力（窃密、勒索、远控等）——该脚本未取回，内容未知。
- 不得声称存在注册表、服务、计划任务或启动项持久化——源码中没有任何相关操作。
- 不得断言 dbulyakov[.]ru 为攻击者自有基础设施——其路径位于 /wp-includes/ 下，形态更像被入侵的 WordPress 站点。
- 不得声称该 JSE 使用了加密/混淆载荷——文件为明文 JScript，不含 JScript.Encode 标记。
- 不得把运行时网络行为描述为已证实——本次未执行样本，C2 仅来自静态源码。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**局限与待验证**

1. 本次为纯静态档位，隔离环境未提供该格式的动态执行通道，样本未被运行，无进程、文件、注册表或网络行为的运行时观测。
2. 二阶段 7KMK7.ps1 未取回（默认无网），其下载地址、加密方式与最终载荷能力均无法确认，故 C2 与配置统一标记为静态恢复并待动态复核。
3. 无厂商引擎命中与 YARA 规则结果可用，家族命名仅为基于代码形态的候选，存在较高的命名偏差风险。
4. 样本为脚本而非可执行映像，导入表、节表、熵、CFG 等 PE/ELF 分析维度不适用，未作为证据使用。
5. C2 域名当前可达性、是否仍托管载荷未验证，IOC 可能随时间失效。

## 证据索引

<details>
<summary>展开 2 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 抽取 104 条 ASCII 字符串（0 条 UTF-16LE），完整还原脚本逻辑：ActiveX 组件、下载 URL、C:\Temp 目录、powershell.exe -nop -ep bypass -file 命令行，含各字符串文件偏移。 |
| `ev-000002` | evidence.record | 字节级核对：3724 字节、ASCII+CRLF、无 BOM/非 ASCII、无 JScript.Encode 标记；正则定位唯一 URL（off 562）与落地目录字面量（off 619），无其它网络或持久化字面量。 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
