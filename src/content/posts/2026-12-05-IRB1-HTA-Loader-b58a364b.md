---
title: "恶意样本分析：IRB1 HTA Loader（other · hta · b58a364b）"
listTitle: "IRB1 HTA Loader · b58a364b"
published: 2026-12-05
draft: false
description: "恶意（置信度中）：IRB1 HTA Loader · loader/dropper · 难度 hard · 纯静态分析"
tags: ["IRB1 HTA Loader", "loader", "dropper", "HTA", "Script"]
family: "IRB1 HTA Loader"
behaviors: ["loader", "dropper"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **IRB1 HTA Loader**（存疑） · 置信度 **中**
> 
> 别名：IRB1 loader、HTA PowerShell hollowing loader
> 
> 样本是一个多阶段 HTA 加载器：外层 HTA 隐藏窗口后由 PowerShell 自解密并编译 C# 加载器；C# 从文件中按单字节 XOR 解出载荷，解压出 32 位 PE，并以挂起方式创建 nslookup.exe 后执行进程镂空注入。注入的 Rust 存根再解析文件尾部的 IRB1 v1 加密容器，准备通过 CLR 宿主装载 .NET 载荷。上述行为均由本机静态解密、反编译和反汇编直接取得，具备明确的恶意投递与隐蔽执行意图。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **IRB1 HTA Loader** · 别名 IRB1 loader、HTA PowerShell hollowing loader · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · dropper |
| 难度 | hard |
| 首次出现 | 2026-12-03 09:43:15 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/b58a364ba97497600fb16a5616981fca01c365041c9ccbe08402df0ce3260770/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">隐藏窗口并清理父进程</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1564.003</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">自下载并落盘临时目录</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">PowerShell 脚本块执行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">XOR 解密内嵌 C# 加载器</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">解压嵌入的 32 位载荷</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `b58a364ba97497600fb16a5616981fca01c365041c9ccbe08402df0ce3260770` |
| MD5 | _未记录_ |
| 大小 | 474,909 字节（463.8 KB） |
| 类型 | other · `hta` |
| TLSH | `T121A40128F2C7147C7EC9E5710968196F10A86F9D1A576BB343BF6AD21F77BA22740C08` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 隐藏窗口并清理父进程

`T1564.003` · 置信度 **高** · 静态

HTA 将窗口移动到屏幕外并将尺寸置零；随后通过 PowerShell 与 C# 设置窗口扩展样式、隐藏控制台，并沿父进程链结束 cmd、powershell、conhost 等祖先进程，降低被用户和命令行审计发现的机会。

> **证据**：s1_d0.js: window.moveTo(-32000,-32000)、resizeTo(0,0)；stage2_cs.txt: EndAncestors/HideFamily 使用 NtQueryInformationProcess、Process.Kill、EnumWindows、ShowWindow。
> 
> **来源**：`ref:28e462c030` · `ref:7f08b38b04`

### 2. 自下载并落盘临时目录

`T1105` · 置信度 **高** · 静态

当 HTA 以 http 或 https 方式打开时，脚本用 MSXML2.ServerXMLHTTP.6.0 与 PowerShell WebClient 将自身下载为 %TEMP%\OkOfGeRXIz.hta，并检查响应中存在 exit /b 后继续执行，实现从远程页面到本地文件的投递。

> **证据**：s2_d0.js: BlnSrEwA.indexOf("hxxp://") / ("hxxps://")、ExpandEnvironmentStrings("%TEMP%\\")、DownloadFile、CBzECZvz=CtYCxd。
> 
> **来源**：`ref:e7a4f77095` · `ref:28e462c030`

### 3. PowerShell 脚本块执行

`T1059.001` · 置信度 **高** · 静态

脚本把大段 PowerShell 代码放入环境变量 SpDskz，再以 -NoProfile -NonInteractive -Command "[scriptblock]::Create($env:SpDskz).Invoke" 启动；内层 PowerShell 又通过重定向标准输入的方式接收同一段脚本，规避命令行参数侧的信誉与检测。

> **证据**：s2_d0.js: XnKfqfTN.Item("SpDskz")、PvVqjakQ.Run(...powershell.exe... -Command "[scriptblock]::Create(...).Invoke")；内层 ProcessStartInfo 设置 RedirectStandardInput。
> 
> **来源**：`ref:28e462c030` · `ref:e7a4f77095`

### 4. XOR 解密内嵌 C# 加载器

`T1140` · 置信度 **高** · 静态

PowerShell 在 HTA 字节流中搜索 exit /b，跳过换行后读取 1 字节密钥和 4 字节长度，以 0x23 对 15836 字节做单字节 XOR，得到 C# 源码后用 Add-Type 动态编译并调用 LGblorzCHJRN.QlwkjLSiFOtN。

> **证据**：文件偏移 0x5950 处为 EXit /b\r\n；随后 key=0x23、N=15836；解密结果以 using System; 开头，sha256=b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5。
> 
> **来源**：`ref:476c70c634` · `ref:7f08b38b04`

### 5. 解压嵌入的 32 位载荷

`T1140` · 置信度 **高** · 静态

C# 加载器在剩余字节中查找 8 字节标记 {150,5,150,33,13,90,238,110}，读取 16 字节掩码并按循环 XOR 还原容器；解析出 wideLen=0、narrowLen=136278，对 32 位载荷做 raw deflate 解压，得到 245248 字节的 PE。

> **证据**：stage2_cs.txt: mcpcggp/marker、mask、DeflateStream Decompress；解压结果 MZ 开头，sha256=005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af。
> 
> **来源**：`ref:7f08b38b04` · `ref:bdc964cd0b`

### 6. 镂空 nslookup.exe 注入

`T1055.012` · 置信度 **高** · 静态

C# 以挂起方式创建 nslookup.exe，读取线程上下文，通过 VirtualAllocEx 申请可读写执行内存，映射 PE 头和节区、修补基址重定位，写入镜像并把入口点写入线程上下文，最后 ResumeThread 执行。

> **证据**：stage2_cs.txt: CreateProcessW(..., 0x0800000C, ...)、VirtualAllocEx(..., 0x3000, 0x40)、WriteProcessMemory、SetThreadContext、ResumeThread；宿主为 mhfljbe 返回的 SysWOW64/Sysnative nslookup.exe。
> 
> **来源**：`ref:7f08b38b04` · `ref:25b9e33963`

### 7. Rust 存根装载 .NET 载荷

`T1620` · 置信度 **中** · 静态

被注入的 32 位 PE 是 Rust 编译的存根，导入 mscoree!CLRCreateInstance 并包含 PayloadView、StreamCipherError、incomplete/corrupt deflate stream 等特征；它读取 HTA 文件尾部的 IRB1 v1 容器，进行流密码解密与 deflate 解压后通过 CLR 宿主装载 .NET 程序集。

> **证据**：narrow.bin 导入 mscoree.dll!CLRCreateInstance；字符串 PayloadView、StreamCipherError、IRB1；反汇编在 0x402205/0x402255 比较 dword ptr [eax] 与 0x31425249 并校验 [eax+4]==1。
> 
> **来源**：`ref:25b9e33963` · `ref:a9cdacdb1a` · `ref:949f5c0b08` · `ref:8b4fec1c32`

### 8. 环境变量传递载荷路径

`T1027` · 置信度 **高** · 静态

C# 在注入前把 HTA 文件路径写入环境变量 jZpTxFEypCiTjHxK，Rust 存根据此重新打开同一文件并定位 IRB1 容器，从而不在注入镜像内直接携带完整载荷路径。

> **证据**：stage2_cs.txt: Environment.SetEnvironmentVariable(envName, path)，envName 由 mhkxkrd(..., "jZpTxFEypCiTjHxK") 传入；narrow.bin 0x2f550 处为同名字符串。
> 
> **来源**：`ref:7f08b38b04` · `ref:949f5c0b08`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `%TEMP%\OkOfGeRXIz.hta`（高置信）
- `%SystemRoot%\SysWOW64\nslookup.exe`（高置信）
- `%SystemRoot%\Sysnative\nslookup.exe`（高置信）
- `%SystemRoot%\System32\nslookup.exe`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `container_magic` | `IRB1 (version 1)` | 是 | 静态 |
| `stage2_xor_key` | `0x23` | 是 | 静态 |
| `stage2_csharp_size` | `15836` | 是 | 静态 |
| `stage2_csharp_sha256` | `b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5` | 是 | 静态 |
| `narrow_payload_size` | `245248` | 是 | 静态 |
| `narrow_payload_sha256` | `005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af` | 是 | 静态 |
| `wide_payload_size` | `0` | 否 | 静态 |
| `final_payload_container_size` | `299884` | 是 | 静态 |
| `injection_host` | `%SystemRoot%\SysWOW64\nslookup.exe (x86) / %SystemRoot%\Sysnative\nslookup.exe (x64)` | 是 | 静态 |
| `payload_path_env` | `jZpTxFEypCiTjHxK` | 是 | 静态 |
| `c2_hosts` | `-` | 是 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `%TEMP%\OkOfGeRXIz.hta`、`%SystemRoot%\SysWOW64\nslookup.exe`、`%SystemRoot%\Sysnative\nslookup.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭进程镂空、窗口隐藏和 CLR 宿主就断定样本已具备窃密、远控或勒索能力；最终 .NET 载荷未在静态分析中解密，其具体功能未证实。
- 不能声称样本已连接 C2 或产生外联；本次分析未取得任何网络会话、域名或 IP。
- 不能把 nslookup.exe 当成网络查询或 C2 通道证据；它在这里只是被挂起后镂空注入的宿主进程。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 是（stage2 `005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af`） |

**局限与待验证**

1. 本次为纯静态分析，未启用动态沙箱或仿真执行，未取得运行时进程、文件、注册表或网络行为，reproduced=false。
2. 文件尾部 299884 字节的 IRB1 v1 容器尚未解密；其流密码密钥/算法未完全还原，最终 .NET 程序集、C2 地址与家族真实功能无法确认。
3. 本次未观察到任何 C2 通信或网络 IOC，c2 字段为空。
4. C# 加载器在 64 位分支需要 wide 载荷，但容器中 wideLen=0；若在 64 位宿主打开可能不执行注入，实际宿主位数与执行路径未验证。
5. 家族名为基于 IRB1 容器魔数与 Rust 存根特征的候选命名，缺少公开厂商命名对照，family.uncertain=true。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:29cca4e67e` | file/hex inspection | 确认样本为 HTA 文本而非 PE/ELF，读取文件开头与总体结构。 |
| `ref:f6303f9ba6` | script/parser | 定位两个 script 块边界并统计混淆标签、脚本长度。 |
| `ref:28e462c030` | script/decoder | 按三位十进制 ASCII 编码还原第一段 JavaScript，显示窗口隐藏与 PowerShell 调用。 |
| `ref:e7a4f77095` | script/decoder | 还原第二段 JavaScript，显示自下载、环境变量传参与 PowerShell 脚本块执行。 |
| `ref:476c70c634` | script/parser | 在文件偏移 0x5950 定位 exit /b 标记及其后的密钥、长度与载荷布局。 |
| `ref:7f08b38b04` | script/decryptor | 以 key=0x23 解密 15836 字节，得到 C# 加载器源码，sha256=b8ce7493c43cf900e04db49949991890fb64c7271af1f63a884e4d0e8473ffe5。 |
| `ref:bdc964cd0b` | script/decryptor | 解析 8 字节标记与 16 字节循环 XOR 容器，raw deflate 解出 32 位 PE，sha256=005f3c3dc6edffdc04a24c0ebc9279315af5c19271d45f9c787925c099b274af。 |
| `ref:25b9e33963` | PE 结构解析 | 解析 32 位 PE：I386、5 个节区、导出 1 个、导入 mscoree/oleaut32/ole32/user32 等。 |
| `ref:a9cdacdb1a` | 导入表解析 | 确认 mscoree!CLRCreateInstance、SafeArray 系列、文件与内存 API 等导入，imphash=518393cbaf8ff5cb9480a8826361712c。 |
| `ref:bbded40b53` | pe.exports | 确认唯一导出名为 xxxxxxx_stub.exe，序号 1，RVA 0xD130。 |
| `ref:949f5c0b08` | 字符串提取 | 提取 PayloadView、StreamCipherError、IRB1、jZpTxFEypCiTjHxK、CLR 版本与 Rust 构建路径等字符串。 |
| `ref:8b4fec1c32` | disasm.function | 反汇编 IRB1 校验路径：比较 0x31425249 并检查版本字节等于 1，随后进入头部字段变换逻辑。 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
