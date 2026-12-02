---
title: "恶意样本分析：Unattributed obfuscated loader（PE · exe · c8f5b1c2）"
published: 2026-11-20
draft: true
description: "恶意（置信度低）：Unidentified obfuscated loader · loader/downloader · 难度 hard · 静态反编译（动态执行未取得运行时行为）"
tags: ["loader", "downloader", "PE"]
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unidentified obfuscated loader**（存疑） · 置信度 **低**
> 
> 样本为无导入表的 x64 原生 PE，入口及其调用链采用控制流平坦化与大量垃圾指令；代码通过 gs:[0x60] 解析 PEB 并准备通过 GetProcAddress/LoadLibraryA/GetModuleHandleA 动态取 API，同时包含 rdtsc、cpuid、int 2Dh 反调试序列与 vboxdisp.dll 反虚拟机检测；.data 尾部另有约 40 KB 高熵数据块（熵 7.79）。上述特征组合指向以规避分析与隐瞒载荷为目的的恶意加载器，但分析窗口内未取得解密后的配置或网络行为。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unidentified obfuscated loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader |
| 难度 | hard |
| 首次出现 | 2026-11-20 10:33:56 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解析PEB定位模块</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">动态解析敏感API</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.007</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">反调试指令探测</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">检测VirtualBox驱动</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">控制流平坦化混淆</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20` |
| MD5 | _未记录_ |
| 大小 | 937,984 字节（916.0 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 解析PEB定位模块

`T1106` · 置信度 **高** · 静态

通过 gs:[0x60] 读取 PEB，随后遍历已加载模块链表以取得目标 DLL 基址，避免使用常规导入表。

> **证据**：RVA 0x7DA0 / 0x5F24E 处 mov rax, qword ptr gs:[0x60]；RVA 0x661C 附近的手工 PE 头解析例程（读取 e_lfanew）
> 
> **来源**：`ref:96ca3ce98f` · `ref:114a7899a6`

### 2. 动态解析敏感API

`T1027.007` · 置信度 **中** · 静态

在 .rdata 中保留 GetProcAddress、LoadLibraryA、GetModuleHandleA 名称，配合 PEB 遍历在运行时解析 API，使导入表为空。

> **证据**：RVA 0x92478/0x92488/0x92498 的 API 名称字符串；RVA 0x661C 手工解析 PE 导出/模块结构
> 
> **来源**：`ref:55df6eee15` · `ev-000007`

### 3. 反调试指令探测

`T1622` · 置信度 **高** · 静态

使用 rdtsc 时间差、cpuid 与 int 2Dh 判断调试器/虚拟化环境，并在结果异常时改变执行路径。

> **证据**：rdtsc 于 RVA 0x116C 与入口 0x5E6D3；cpuid 于 RVA 0x20ED；int 2Dh 于 RVA 0x55958
> 
> **来源**：`ref:96ca3ce98f` · `ref:114a7899a6`

### 4. 检测VirtualBox驱动

`T1497.001` · 置信度 **高** · 静态

加载并检查 vboxdisp.dll（VirtualBox 显示驱动）是否存在，用于识别分析虚拟机。

> **证据**：RVA 0x3B721 lea rcx,[rip+0x48e48] 指向 RVA 0x84570 的 vboxdisp.dll，随后经 12 字节变换后使用
> 
> **来源**：`ref:7110d989ce` · `ref:2967b86b2e`

### 5. 控制流平坦化混淆

`T1027` · 置信度 **高** · 静态

入口函数被改写为状态机式平坦化结构，夹杂 rdtsc 不透明谓词、自比较分支与无副作用算术，显著增加静态阅读成本。

> **证据**：入口 RVA 0x5E6AC 起的分发循环：cmp/je 多路分支、bt eax,9 等 rdtsc 谓词、连续 nop 填充
> 
> **来源**：`ref:114a7899a6` · `ev-000007`

### 6. 布置诱饵字符串表

`T1027` · 置信度 **高** · 静态

.rdata 内填充 216 条拼写被刻意破坏的伪标识符（如 payload_natve、taret_gateway）、约千条伪语言词句及 56 个 GUID 字符串，用于干扰字符串检索与家族聚类。

> **证据**：RVA 0x7C000 起诱饵标识符表；RVA 0x86860 起伪语言词表；RVA 0x88F98 起 GUID 表
> 
> **来源**：`ref:2967b86b2e` · `ev-000008`

### 7. 隐藏高熵载荷数据

`T1027.013` · 置信度 **高** · 静态

.data 尾部保存 40128 字节不可读高熵数据（未压缩特征、非单字节 XOR），推测为加密的后续载荷或配置，需运行时密钥解密。

> **证据**：文件偏移 0xD5940（RVA 0xD7940）起 40128 字节，熵 7.79；前 16 字节 21e9ca3dcaec51b33d5fae01
> 
> **来源**：`ev-000004` · `ref:18aff8763c`

### 8. 内置TEA与CRC常量

`T1140` · 置信度 **中** · 静态

代码段包含 TEA/XTEA 黄金比常量 0x9E3779B9 与标准 CRC32 查表常量（0x77073096），并在入口后将该常量写入全局变量，提示存在校验或分组解密例程。

> **证据**：TEA delta 于文件偏移 0x6C4B；CRC32 poly 于 0x62642；CRC32 table[1] 于 0x83294；RVA 0x7845 处 mov dword ptr [rip+...], 0x9E3779B9
> 
> **来源**：`ev-000009` · `ev-000010` · `ev-000011` · `ref:516b34b97b`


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
| `api_resolution` | `通过 PEB 定位模块后使用 GetProcAddress/LoadLibraryA/GetModuleHandleA 动态解析 API（字符串位于 RVA 0x92478、0x92488、0x92498）` | 是 | 静态 |
| `encrypted_blob` | `RVA 0xD7940 起 40128 字节，Shannon 熵 7.79，疑似加密的载荷或配置` | 是 | 静态 |
| `anti_vm` | `加载并检查 vboxdisp.dll（VirtualBox 显示驱动）` | 否 | 静态 |
| `encryption_algo` | `未确定；样本内含 TEA/XTEA 黄金比常量 0x9E3779B9 与 CRC32 查表常量，具体算法与密钥未能恢复` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要声称该样本属于某个已知家族：未取得 YARA、配置、多引擎或家族专用字符串证据，只能确认其为混淆式加载器/下载器。
- 不要声称已发现 C2 或已完成外联：分析窗口内未取得任何网络会话、域名或 IP 证据。
- 不要将其归类为勒索软件或窃密软件：未观察到文件加密、浏览器凭据读取或数据回传行为。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**局限与待验证**

1. 真实动态沙箱投放未能执行：两次尝试均因分析虚拟机工具忙而失败，未获得进程、文件、注册表或网络事件，因此 reproduced=false、全部结论均为静态证据。
2. 用户态仿真在入口后访问固定地址 0x7FFE0018 时因内存不可读而中止，未能继续执行到解密例程，未恢复 .data 高熵数据。
3. 样本使用自解析 PEB 与运行时 API 解析，导入表为空，无法通过常规导入面判断能力；GetProcAddress 等名称的存在只证明解析意图，未直接观测调用。
4. 字符串表中的 API 名称不能单独证明样本实际调用了对应 API；报告中只将 PEB 解析与反调试/反虚拟机代码作为已确认行为。
5. .rdata 的大量诱饵字符串与 GUID 可能来自混淆器，不能作为家族或配置线索。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=c8f5b1c2b898a7c13fc2843dd9771566e0a1b7e79bd18f479300e3518fda7d20，md5=ba1c669f89ff24b8479a52af59be2259 |
| `ev-000007` | 样本分诊 | 加壳可能性 25%，导入符号 0，.text/.rdata 熵 6.64/6.55 |
| `ev-000008` | 字符串提取 | ASCII 字符串 1189 条，无 UTF-16，无 flag 命中；可见大量代码字节被误识别为短字符串 |
| `ev-000009` | 密码学常量识别 | TEA/XTEA delta 0x9E3779B9 @ 文件偏移 0x6C4B |
| `ev-000010` | 密码学常量识别 | CRC32 poly 0xEDB88320 @ 文件偏移 0x62642 |
| `ev-000011` | 密码学常量识别 | CRC32 table[1] 0x77073096 @ 文件偏移 0x83294 |
| `ref:01684c3ccf` | 样本分诊 | 分诊：5 个节区、无导入/导出、无异常结构，packing.score=0.25 |
| `ref:c95f07ed13` | PE 结构解析 | AMD64 PE，ImageBase 0x144E00000，入口 RVA 0x5E6AC，5 节区，导入/资源/调试目录均为 0 |
| `ref:96ca3ce98f` | unpack.antidebug | 静态识别 rdtsc（RVA 0x116C）、int 2Dh（RVA 0x55958）、PEB gs:[0x60]（RVA 0x7DA0）、cpuid（RVA 0x20ED） |
| `ref:114a7899a6` | disasm.function | 入口 RVA 0x5E6AC 反汇编：初始化 14 字节变换缓冲、rdtsc 不透明谓词、多路状态机分支，并在 0x5F24E 访问 gs:[0x60] |
| `ref:7110d989ce` | local-script:capstone | 检出 RVA 0x3B721 lea rcx,[rip+0x48e48] 指向 RVA 0x84570 的 vboxdisp.dll 字符串引用 |
| `ref:2967b86b2e` | local-script:capstone | .rdata 诱饵表：216 条拼写破坏的标识符（RVA 0x7C000 起），变换后仍为原文，属混淆诱饵 |
| `ref:18aff8763c` | local-script:analysis | .data 尾部 RVA 0xD7940 起 40128 字节高熵数据，熵 7.795，非 zlib/zlib-raw，非单字节 XOR |
| `ref:516b34b97b` | local-script:capstone | RVA 0x7845 将 0x9E3779B9 写入全局变量并调用后续大函数，提示分组密码常量使用 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
