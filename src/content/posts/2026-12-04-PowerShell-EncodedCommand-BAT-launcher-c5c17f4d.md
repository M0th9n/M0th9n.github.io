---
title: "恶意样本分析：PowerShell EncodedCommand BAT launcher（other · bat · c5c17f4d）"
listTitle: "PowerShell EncodedCommand BAT launcher · c5c17f4d"
published: 2026-12-04
draft: false
description: "恶意（置信度低）：PowerShell EncodedCommand BAT launcher · dropper/loader · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["PowerShell EncodedCommand BAT launcher", "dropper", "loader", "Script"]
family: "PowerShell EncodedCommand BAT launcher"
behaviors: ["dropper", "loader"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "脚本宿主动态分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **PowerShell EncodedCommand BAT launcher**（存疑） · 置信度 **低**
> 
> 别名：BatLoader-like launcher、payload.exe dropper stub
> 
> 这是一个仅 806 字节的批处理启动器：先用 -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand 拉起 PowerShell，解码后的脚本定位同目录 payload.exe，若为 .msi 则以 msiexec /i /qn /norestart 静默安装，否则用 Start-Process 直接执行，随后删除自身。动态沙箱中真实观测到 cmd.exe /c 执行该 .bat，并随即生成命令行完全对应的隐藏 PowerShell 子进程，符合投放/装载阶段的典型手法。由于样本未随附 payload.exe/payload.msi，最终载荷与家族无法确认。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **PowerShell EncodedCommand BAT launcher** · 别名 BatLoader-like launcher、payload.exe dropper stub · _存疑_ |
| 置信度 | **低** |
| 行为类 | dropper · loader |
| 难度 | easy |
| 首次出现 | 2026-12-02 07:30:09 |
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c5c17f4d3de4cb59bd96257a93e56ad3c91341f6b7d7081c27ff43a17d1f4bc0/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">隐藏拉起PowerShell</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001; T1564.003; T1027.010</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">解码内嵌启动脚本</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">静默安装MSI载荷</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1218.007</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">执行同目录payload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1204.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">删除自身批处理</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1070.004</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c5c17f4d3de4cb59bd96257a93e56ad3c91341f6b7d7081c27ff43a17d1f4bc0` |
| MD5 | _未记录_ |
| 大小 | 806 字节 |
| 类型 | other · `bat` |
| TLSH | `T1DA012635EA27F8C492AF36F08499369731AB17A36BB0A664C4D048631952358DF692CC` |

## 行为分析

共 **6** 条行为，每条都挂了证据；其中 **4** 条静态可得、**2** 条经动态分析取得。

### 1. 隐藏拉起PowerShell

`T1059.001; T1564.003; T1027.010` · 置信度 **高** · 动态

批处理以隐藏窗口、绕过执行策略的方式启动 powershell.exe 并传入 Base64 编码命令，避免弹出控制台与脚本被拦截。

> **证据**：动态进程创建事件 20:09:47.485：powershell.exe pid 1592，命令行含 -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand JABsA…；静态扫描在 off 21 命中同一命令行。
> 
> **来源**：`ev-000001` · `ev-000003`

### 2. 解码内嵌启动脚本

`T1027.010` · 置信度 **高** · 静态

对 EncodedCommand 做 Base64→UTF-16LE 解码，得到用 Join-Path $PSScriptRoot 'payload.exe' 定位同目录载荷并按扩展名分支的脚本。

> **证据**：scan.strings 命中完整编码串（off 21）；解码结果为 $localFile = Join-Path $PSScriptRoot 'payload.exe' 及 if ($localFile.EndsWith('.msi')) 分支。
> 
> **来源**：`ev-000001` · `ev-000002`

### 3. 静默安装MSI载荷

`T1218.007` · 置信度 **高** · 静态

当载荷路径以 .msi 结尾时，调用 msiexec.exe 以 /i、/qn、/norestart 参数静默安装并 -Wait 等待结束。

> **证据**：解码脚本：Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i', $localFile, '/qn', '/norestart' -Wait。
> 
> **来源**：`ev-000002`

### 4. 执行同目录payload

`T1204.002` · 置信度 **中** · 静态

当载荷为可执行文件时，用 Start-Process -FilePath $localFile -Wait 直接运行同目录 payload.exe；本次分析因样本目录未提供该文件而未观测到该进程。

> **证据**：解码脚本：Start-Process -FilePath $localFile -Wait；动态窗口内未出现 payload.exe 子进程。
> 
> **来源**：`ev-000002` · `ev-000003`

### 5. 删除自身批处理

`T1070.004` · 置信度 **高** · 静态

脚本末尾执行 del /f /q "%~f0" 并用 (goto) 2>nul & del "%~f0" 二次删除，抹除批处理文件痕迹。

> **证据**：scan.strings off 745 为 del /f /q "%~f0" >nul 2>&1，off 773 为 (goto) 2>nul & del "%~f0"。
> 
> **来源**：`ev-000001`

### 6. 经cmd解释批处理

`T1059.003` · 置信度 **高** · 动态

宿主以 cmd.exe /c 解释执行该 .bat，随后由脚本派生出隐藏 PowerShell 子进程，形成两级解释器链。

> **证据**：动态进程创建事件 20:09:45.640：cmd.exe pid 2928，命令行 "C:\Windows\System32\cmd.exe" /c C:\dyn\samples\<sha>.bat。
> 
> **来源**：`ev-000003` · `ev-000001`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%PSScriptRoot%\payload.exe`（高置信）
- `%PSScriptRoot%\payload.msi`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `launcher_payload_path` | `%PSScriptRoot%\payload.exe` | 是 | 静态 |
| `msi_install_command` | `msiexec.exe /i <payload>.msi /qn /norestart` | 否 | 静态 |
| `power_shell_flags` | `-WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -EncodedCommand` | 是 | 静态 |
| `c2_hosts` | `无（未发现硬编码地址；网络监控无样本归因会话）` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%PSScriptRoot%\payload.exe`、`%PSScriptRoot%\payload.msi` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称已执行或提取到 payload.exe/payload.msi：样本目录未随附载荷，分析窗口内也未出现对应进程。
- 不得声称存在 C2 或网络外联：样本不含 URL/IP，网络监控日志中的域名均为系统更新与证书校验流量，无可归因于样本的会话。
- 不得将其归入具体恶意家族：仅有通用启动器逻辑，缺少载荷与配置指纹。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 脚本宿主动态分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本目录内没有 payload.exe/payload.msi，第二阶段的载荷、配置与家族指纹缺失，无法归入具体家族。
2. 动态窗口内未观察到 payload.exe 或 msiexec.exe 子进程，也未捕获到批处理自删除的文件删除事件；自删除结论仅来自脚本字节。
3. 网络监控未记录可归因于样本的会话，因此无法提取 C2 或外联 IOC。
4. 样本为纯文本批处理，无 PE/ELF 结构，无法进行熵、导入表或反编译类结构分析。

## 证据索引

<details>
<summary>展开 5 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 抽取 6 条 ASCII 字符串，包含完整 powershell -EncodedCommand 命令行与两条自删除命令。 |
| `ev-000002` | evidence.record | 解码 EncodedCommand，得到 payload.exe/payload.msi 的启动与静默安装逻辑。 |
| `ev-000003` | evidence.record | 从动态沙箱产物解析出 cmd.exe→隐藏 PowerShell 的执行链，且无载荷子进程与可归因网络会话。 |
| `call:call_eda24ec7a1274af9b5aaab18` | 动态分析平台 | 真实引爆：cmd.exe 执行批处理并拉起 PowerShell，观测窗口内无 payload/网络事件。 |
| `telemetry:c5c17f4d` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；已过滤工具/系统噪声 22 条 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
