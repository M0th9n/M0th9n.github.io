---
title: "恶意样本分析：Chrome App-Bound Encryption Key Extractor（PE · exe · 17ec9373）"
listTitle: "Chrome App-Bound Encryption Key Extractor · 17ec9373"
published: 2026-12-04
draft: false
description: "恶意（置信度中）：Chrome App-Bound Encryption Key Extractor · stealer · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["Chrome App-Bound Encryption Key Extractor", "stealer", "PE"]
family: "Chrome App-Bound Encryption Key Extractor"
behaviors: ["stealer"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Chrome App-Bound Encryption Key Extractor**（存疑） · 置信度 **中**
> 
> 别名：ce_debugger、Chrome ABE v20 Key Extractor、HackTool:Win64/ChromeABE
> 
> 该样本是一个独立的 64 位控制台工具，唯一功能是绕过 Chrome/Edge 的 App-Bound Encryption（v20）：以调试器方式启动浏览器，通过硬件断点截获解密函数参数，从目标进程内存中取出 32 字节候选密钥，并用 AES-256-GCM 对 v20 blob 做验证，成功后输出主密钥。该主密钥可直接解密受 App-Bound 保护的浏览器 Cookie、保存的密码与支付数据，属于凭据窃取的关键前置组件；其实现与用途明确指向恶意数据窃取，而非普通系统管理工具。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Chrome App-Bound Encryption Key Extractor** · 别名 ce_debugger、Chrome ABE v20 Key Extractor、HackTool:Win64/ChromeABE · _存疑_ |
| 置信度 | **中** |
| 行为类 | stealer |
| 难度 | medium |
| 首次出现 | 2026-12-02 06:37:11 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解析 v20 加密块</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">以调试器启动浏览器</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">终止同名浏览器进程</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1057</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">扫描模块定位解密锚点</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">经 PowerShell 启动</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7` |
| MD5 | _未记录_ |
| 大小 | 109,609 字节（107.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `5bd534dc4160fe96b74c34063b5825e8` |
| TLSH | `T122B3C3D076D51CD9EA15527C45EA82326A3DF9E0CA139B1B9120F7320F23ED13DDA62A` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.18（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **9** 条行为，每条都挂了证据；其中 **7** 条静态可得、**2** 条经动态分析取得。

### 1. 解析 v20 加密块

`T1140` · 置信度 **高** · 静态

把命令行参数 3 按逗号分割为最多 8 个十六进制 blob，解码后要求长度大于 30 字节且前三字节为 'v20'，否则输出 'bad blob(s)'。

> **证据**：main @ 0x14000A0F0: strtok_s(...,",") 后校验 *(short*)==0x3276 且第三字节=='0'，长度阈值 0x1e
> 
> **来源**：`ref:676070ca29`

### 2. 以调试器启动浏览器

`T1106` · 置信度 **高** · 静态

用 CreateProcessA 以 DEBUG_ONLY_THIS_PROCESS(0x2) 启动目标浏览器，命令行拼接 '--v=1 --enable-logging=stderr --no-first-run --no-default-browser-check about:blank'，随后循环 WaitForDebugEvent 处理调试事件。

> **证据**：main @ 0x14000A0F0: CreateProcessA(_Argv[1], cmdline, ..., dwCreationFlags=2, ...) + WaitForDebugEvent；启动参数串位于 0x14000C170
> 
> **来源**：`ref:676070ca29` · `ref:4434f03662`

### 3. 终止同名浏览器进程

`T1057` · 置信度 **高** · 静态

启动调试前用 CreateToolhelp32Snapshot/Process32First/Next 枚举进程，按去掉路径后的映像名不区分大小写匹配，对同名且非当前 PID 的实例调用 OpenProcess(0x100001)+TerminateProcess 并等待退出，最多重复 12 次。

> **证据**：main @ 0x14000A0F0: _stricmp(映像名, basename)；OpenProcess(0x100001)；TerminateProcess；Sleep(600)
> 
> **来源**：`ref:676070ca29`

### 4. 扫描模块定位解密锚点

`T1005` · 置信度 **高** · 静态

遍历目标进程加载的模块（Module32First/Next），按模块大小排序后读取 .rdata/.data，搜索字符串 'OSCrypt.AppBoundProvider.Decrypt.ResultCode'，再在 .text 中定位指向该字符串的 RIP 相对引用，作为硬件断点地址。

> **证据**：find_anchor @ 0x140001E90 逐字节比对 0x2e7470797243534f/'AppBound'/'Provider'/'.Decrypt'/'crypt.Re'/'sultCode'；scanner @ 0x1400022A0 匹配 48/4C 8B 05 型 RIP 相对 xref
> 
> **来源**：`ref:2742103e6e` · `ref:1e86e46639` · `ref:a93a5a3102`

### 5. 硬件断点截获密钥

`T1106` · 置信度 **高** · 静态

枚举目标进程线程，SuspendThread 后通过 GetThreadContext/SetThreadContext 写入 DR0-DR3 与 DR7（LEN=3，4 个断点），在单步异常时读取通用寄存器，并用 ReadProcessMemory 从目标进程读取 0x20 字节作为候选 AES-256 密钥，支持一次间接指针解引用。

> **证据**：apply_slots @ 0x1400014C0 设置 CONTEXT.Dr0-Dr3/Dr7；arm_all @ 0x140001630 用 OpenThread(0x5a)+SuspendThread/ResumeThread 批量布置；probe_ptr @ 0x140001AE0 调 ReadProcessMemory(...,0x20,...)
> 
> **来源**：`ref:fa8733fb20` · `ref:d6d700f3f3` · `ref:f2f36484d0`

### 6. AES-GCM 验证主密钥

`T1555.003` · 置信度 **高** · 静态

对每个候选 32 字节密钥调用 BCryptOpenAlgorithmProvider("AES")、BCryptSetProperty(ChainingModeGCM)、BCryptGenerateSymmetricKey 与 BCryptDecrypt 解 v20 blob；解密成功即把密钥写入全局 g_keyhex 并以 'VALIDATED against v20 blob'、'KEY:<hex>' 输出，失败则累计到 'hit budget exhausted, no valid key'。

> **证据**：add_cand @ 0x1400016F0: L"AES"、L"ChainingModeGCM"、BCryptDecrypt(...,puVar12+0xf,...)；字符串 'VALIDATED against v20 blob'、'KEY:%s'、'hit budget exhausted, no valid key'
> 
> **来源**：`ref:12b526dd37` · `ref:450af804ea` · `ref:a93a5a3102`

### 7. 提取浏览器主密钥

`T1539` · 置信度 **高** · 静态

该工具的唯一产物是 Chrome/Edge App-Bound Encryption(v20) 的 32 字节主密钥；拿到该密钥即可离线解密受保护的 Cookie、登录凭据与支付信息，属于窃取浏览器会话与凭据的关键能力。

> **证据**：usage 字符串 'ce_debugger.exe <browser.exe> <name> <v20blobhex>'；锚点 'OSCrypt.AppBoundProvider.Decrypt.ResultCode'；输出 'KEY:%s'
> 
> **来源**：`ref:4434f03662` · `ref:a93a5a3102` · `ref:12b526dd37`

### 8. 经 PowerShell 启动

`T1059.001` · 置信度 **高** · 动态

动态环境中样本由 PowerShell 父进程拉起，PID 1056，命令行仅包含样本自身路径，映像哈希与命令行被记录；运行期间未创建任何子进程。

> **证据**：动态事件：ETW parent_image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe，command_line 仅样本路径，pid=1056
> 
> **来源**：`ref:dbb1ebcd77`

### 9. 无参运行打印用法

`T1059` · 置信度 **高** · 动态

无参数投递时样本只向 stderr 打印 'usage: ce_debugger.exe <browser.exe> <name> <v20blobhex>' 并在约 1 秒内自行退出，未进入进程枚举、浏览器调试与密钥提取分支，也未产生文件落盘或注册表/服务修改。

> **证据**：动态事件：watch 时间线 pid=1056 于 03:16:28 出现、gone=true，dump 文件计数 0；进程早期内存转储大小 7,398,456 字节；无子进程
> 
> **来源**：`ref:dbb1ebcd77`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `none（导入表无 Winsock/WinINet/WinHTTP，动态窗口内样本进程无网络流量）` | 否 | 静态 |
| `target_browser` | `命令行参数 1 指定浏览器可执行文件路径（如 chrome.exe / msedge.exe）` | 是 | 静态 |
| `blob_format` | `v20 前缀 + 12 字节 nonce + 密文 + 16 字节 GCM tag，单块最长 512 字节，最多 8 块` | 是 | 静态 |
| `encryption_algo` | `AES-256-GCM（BCryptOpenAlgorithmProvider("AES") + ChainingModeGCM）` | 是 | 静态 |
| `anchor_symbol` | `OSCrypt.AppBoundProvider.Decrypt.ResultCode` | 是 | 静态 |
| `launch_flags` | `--v=1 --enable-logging=stderr --no-first-run --no-default-browser-check about:blank` | 否 | 静态 |
| `key_output` | `stderr 输出 KEY:<64 位十六进制>；全局变量 g_keyhex 保存主密钥` | 是 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能声称样本自带 C2、外联或数据回传能力：导入表没有 Winsock/WinINet/WinHTTP 等网络 API，动态窗口内样本进程也没有任何 DNS/TCP/UDP 请求。
- 不能声称它是完整的窃密木马：样本不读取浏览器配置目录、不采集/打包/外传数据，只根据命令行传入的 v20 blob 求解主密钥。
- 不能声称它具有勒索、破坏或横向移动能力：没有文件加密、卷影删除、服务创建或远程执行相关导入与逻辑。
- 不能声称本次动态中观测到了窃密行为：无参数投递时样本只打印用法后退出，浏览器调试与密钥提取路径未被触发。
- 不能凭 GetThreadContext/SetThreadContext 的出现就断言它进行了代码注入：它只是用调试寄存器布置硬件断点并读取寄存器/内存，没有写入目标代码段。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态投递器未向样本传递命令行参数，浏览器调试、硬件断点与密钥提取路径均未在真实环境中触发，相关行为来自静态反编译。
2. 样本不具备网络能力，动态窗口内未观察到样本进程的任何网络会话，因此 c2 为空；这不代表使用该工具的上层窃密程序没有外联能力。
3. 家族命名为基于功能的规范名，未见公开厂商家族名与样本直接对应，family 标记为不确定。
4. 动态运行窗口内未观察到文件落盘、注册表修改、服务创建或计划任务；遥测差异为空。
5. App-Bound 主密钥的实际解密效果未验证：需要真实的浏览器 v20 blob 与匹配的浏览器版本，本次分析未提供此类输入。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:b2c4df76de` | 样本分诊 | 哈希/imphash/分段熵/异常与加壳评分（packing.score=0，16 个节） |
| `ref:340d70cafc` | PE 结构解析 | PE64 结构：AMD64、CUI、入口 RVA 0x1440、TLS 目录、16 个节、导入 3 个 DLL |
| `ref:450af804ea` | 导入表解析 | 导入表：bcrypt(AES)、KERNEL32(调试/线程/进程/内存)、msvcrt；无网络 API |
| `ref:4434f03662` | 字符串提取 | 字符串：ce_debugger usage、SCrypt 锚点、--v=1 启动参数、VALIDATED/KEY 输出 |
| `ref:a93a5a3102` | decompile.symbols | 191 个函数符号及字符串：main/scanner/find_anchor/apply_slots/arm_all/probe_ptr/add_cand |
| `ev-000020` | decompile.function | main 伪代码：参数解析、清理同名进程、调试器启动、调试事件循环、寄存器捕获 |
| `ev-000021` | decompile.function | scanner 伪代码：等待模块加载、扫描 .rdata/.text 定位锚点 xref 并布置断点 |
| `ev-000022` | decompile.function | apply_slots 伪代码：通过 CONTEXT 写入 DR0-DR3/DR7 硬件断点 |
| `ev-000023` | decompile.function | add_cand 伪代码：BCrypt AES-GCM 解密校验候选 32 字节密钥并保存 KEY |
| `ev-000024` | decompile.function | find_anchor 伪代码：在模块 .rdata/.data 搜索 OSCrypt.AppBoundProvider.Decrypt.ResultCode |
| `ev-000025` | decompile.function | probe_ptr 伪代码：ReadProcessMemory 读取 0x20 字节候选密钥并支持一次指针解引用 |
| `ev-000026` | decompile.function | arm_all 伪代码：枚举线程、SuspendThread/apply_slots/ResumeThread |
| `ref:dbb1ebcd77` | 动态分析平台 | 动态引爆：pid 1056 启动后快速退出，无子进程；无样本网络流量；无文件/注册表/服务变更 |
| `telemetry:17ec9373` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 106 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:17ec9373:1056` | 进程事件监控 | 短命进程事件：17ec9373743a5e0985637c4c9f035a3ad596e74480a476c300b75c8860d6b1c7.exe（pid 1056；MD5=663749514C76CE0F1C3D3A2094B006C4,SHA256=17EC9373743A5E0985637C4C9F035A3AD596E74480A476C300B75C8860D6B1C7,IMPHASH=5BD534DC4160FE96B74C34063B5825E8） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
