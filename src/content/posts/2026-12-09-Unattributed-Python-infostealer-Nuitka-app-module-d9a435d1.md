---
title: "恶意样本分析：Unattributed Python infostealer （Nuitka 'app' module） · （PE · exe · d9a435d1）"
listTitle: "stealer/injector · d9a435d1"
published: 2026-12-09
draft: false
description: "恶意（置信度低）：Unattributed Python infostealer (Nuitka 'app' module) · stealer/injector · 难度 hard · 纯静态分析"
tags: ["stealer", "injector", "PE"]
behaviors: ["stealer", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed Python infostealer (Nuitka 'app' module)**（存疑） · 置信度 **低**
> 
> 样本是 Nuitka 编译的 x64 Python 扩展模块 app.cp312-win_amd64.pyd，导出 PyInit_app。解码其模块描述符表得到 30 个模块，覆盖浏览器凭据、Cookie/扩展、Discord、加密货币钱包、Minecraft、截屏、主机信息、文件关键词检索等窃取处理逻辑，并包含 DLL 注入、句柄复制、命名管道、进程与注册表工具模块。此类模块组合只有一个合理用途：主机信息与凭据窃取。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed Python infostealer (Nuitka 'app' module)** · _存疑_ |
| 置信度 | **低** |
| 行为类 | stealer · injector |
| 难度 | hard |
| 首次出现 | 2026-12-06 20:03:07 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解码模块描述符</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">收集浏览器凭据</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1555.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">窃取Cookie与扩展</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1539</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">抓取Discord令牌</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1528</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">收集加密钱包</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1005</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b` |
| MD5 | _未记录_ |
| 大小 | 2,032,640 字节（1.9 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `50f9fe8df2dc9541a8395ddfc3bf57be` |
| TLSH | `T1F8953A1323B40056F6F694F74EAADB23DDB2F9CE172272D701A0EA982B83DD656DC144` |
| 编译时间 | 2026-11-27 14:43:17 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 8.00（`.rsrc`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据，且全部静态可得。

### 1. 解码模块描述符

`T1027` · 置信度 **高** · 静态

运行时用位于 0x175360 的 256 字节替换表逐字节解码模块名，并与 4 字节的 app 标识比较后执行相应模块初始化函数；因此 browser、wallet 等模块名在文件内不以明文出现。

> **证据**：FUN_18001a780 @ 0x1a780 循环查表 [0x175360+b]；模块描述符表 @ 0x185530，每项 40 字节，第三字段为 code RVA
> 
> **来源**：`ev-000015` · `ev-000020`

### 2. 收集浏览器凭据

`T1555.003` · 置信度 **高** · 静态

内置 app.handlers.browser、app.handlers.firefox 与 app.handlers.credentials 三个处理模块，分别面向 Chromium 系与 Firefox 浏览器的登录凭据及凭证库收集。

> **证据**：模块表 0x185530：app.handlers.browser code RVA 0x54880；app.handlers.firefox 0xb2d90；app.handlers.credentials 0x78730
> 
> **来源**：`ev-000020`

### 3. 窃取Cookie与扩展

`T1539` · 置信度 **中** · 静态

app.handlers.browser 与 app.handlers.browser_extensions 模块表明会读取浏览器 Cookie/会话数据及已安装扩展目录，扩展中的钱包与会话数据同样在收集范围内。

> **证据**：模块表 0x185530：app.handlers.browser_extensions code RVA 0x5cf40
> 
> **来源**：`ev-000020`

### 4. 抓取Discord令牌

`T1528` · 置信度 **高** · 静态

app.handlers.discord 为独立处理模块，指向 Discord 客户端本地存储中的登录令牌收集。

> **证据**：模块表 0x185530：app.handlers.discord code RVA 0x86660
> 
> **来源**：`ev-000020`

### 5. 收集加密钱包

`T1005` · 置信度 **高** · 静态

app.handlers.wallets 模块用于收集本地加密货币钱包文件与钱包扩展数据。

> **证据**：模块表 0x185530：app.handlers.wallets code RVA 0xdf940
> 
> **来源**：`ev-000020`

### 6. 截取屏幕画面

`T1113` · 置信度 **高** · 静态

app.handlers.screenshot 模块负责截取当前桌面画面作为窃取结果的一部分。

> **证据**：模块表 0x185530：app.handlers.screenshot code RVA 0xd09d0
> 
> **来源**：`ev-000020`

### 7. 采集主机信息

`T1082` · 置信度 **高** · 静态

app.handlers.system_info 模块用于采集操作系统、用户名、硬件等主机指纹信息。

> **证据**：模块表 0x185530：app.handlers.system_info code RVA 0xdb750
> 
> **来源**：`ev-000020`

### 8. 检索关键词文件

`T1083` · 置信度 **高** · 静态

app.handlers.files 与 app.handlers.keywords 模块组合，用于遍历本地文件系统并按关键词筛选可窃取文档。

> **证据**：模块表 0x185530：app.handlers.files code RVA 0x8fa30；app.handlers.keywords 0xbc5a0
> 
> **来源**：`ev-000020`

### 9. 读取Minecraft会话

`T1528` · 置信度 **中** · 静态

app.handlers.minecraft 模块指向 Minecraft 启动器账号与会话数据的读取。

> **证据**：模块表 0x185530：app.handlers.minecraft code RVA 0xcc740
> 
> **来源**：`ev-000020`

### 10. 注入浏览器辅助模块

`T1055` · 置信度 **中** · 静态

app.util.dll_injection、app.util.handle_copy、app.util.pipe、app.util.process 与 app.resources.browser_module 构成向浏览器进程注入或复制进程句柄并通过命名管道通信的辅助链路；.rsrc 内 417001 字节、熵 7.996 的高熵数据块疑为该辅助模块的加密载体。

> **证据**：模块表 0x185530：dll_injection 0x1181f0、handle_copy 0x12d4c0、pipe 0x13b600、browser_module 0xf12d0；资源 type=10 id=3 RVA 0x198058 size 417001 entropy 7.996
> 
> **来源**：`ev-000020` · `ev-000021` · `ev-000008`

### 11. 暂存并外传数据

`T1071.001` · 置信度 **中** · 静态

app.staging、app.contract、app.http 模块表明窃取结果先在本地暂存并按约定结构序列化，再经 HTTP 通道回传；静态分析未恢复具体 URL、端口或协议字段。

> **证据**：模块表 0x185530：app.staging code RVA 0x106b30；app.contract 0x24590；app.http 0xea950
> 
> **来源**：`ev-000020`

### 12. 读取注册表信息

`T1012` · 置信度 **中** · 静态

app.util.registry 模块用于读取 Windows 注册表，可能枚举浏览器、安装软件与系统配置信息。

> **证据**：模块表 0x185530：app.util.registry code RVA 0x145960
> 
> **来源**：`ev-000020`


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
| `embedded_resource` | `RCDATA type=10 id=3 sub=0, RVA 0x198058, 417001 bytes, entropy 7.996` | 是 | 静态 |
| `c2_hosts` | `-` | 是 | 静态 |
| `encryption_algo` | `-` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭模块名断言样本已实际执行窃取：本次为纯静态分析，样本依赖 python312.dll 且未被宿主加载，未观测任何运行时行为。
- 不得把 .rsrc 中 417001 字节的高熵数据块直接认定为可执行 PE 载荷或 browser 模块；仅确认其为加密/压缩的嵌入资源，尚未解密验证。
- 不得声称已获取 C2 地址、端口或外联协议；静态分析未恢复明文配置，c2 与相关 config 字段为空。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**未复现原因**：缺少伴随文件或运行依赖。

**局限与待验证**

1. 纯静态分析，未取得任何动态行为；预检为 companion_missing：缺少 python312.dll 与 VCRUNTIME140.dll，DLL 也需外部宿主加载，无法直接引爆。
2. 模块名经替换表编码，文件内未出现 browser、wallet、discord 等明文字符串；实际文件路径、注册表键、HTTP 请求字段与 C2 未恢复。
3. .rsrc 仅含一个 RCDATA 资源（type=10, id=3, 417001 字节, 熵 7.996），字节分布接近均匀且无常见压缩魔数，判定为加密/压缩数据但未解密，无法确认其内容。
4. 家族归属存在不确定性：功能组合与公开 Python 信息窃取器相似，但缺少可精确匹配的名称、配置或互斥体，family 标记 uncertain。
5. 未使用动态沙箱通道，behavior_cause 依据静态预检的 companion_missing 填写。

## 证据索引

<details>
<summary>展开 8 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=d9a435d161e1809c2c6602cd21a17f0f52b115d9d6dc399f74e091068188f87b，md5=6b38da815370c08f479e6590ff4384f7 |
| `ev-000008` | scan.entropy | .rsrc 熵 7.996（高），字节 1613824-2031104 |
| `ev-000010` | 字符串提取 | 字符串扫描：ASCII 2955 条 / UTF-16 0 条；未出现窃取器明文路径或 C2 |
| `ev-000014` | decompile.ghidra | 反编译 PyInit_app @ 0x1a8d0：设置 PyModuleDef 名称 'app' 与 m_slots 后调用 PyModuleDef_Init |
| `ev-000015` | decompile.ghidra | 反编译 FUN_18001a780 @ 0x1a780：查 0x175360 替换表解码模块名，匹配后执行模块代码 |
| `ev-000020` | evidence.record | 脚本解码 0x185530 模块描述符表，得到 30 个模块名与 code RVA（自述证据） |
| `ev-000021` | evidence.record | 脚本解析 .rsrc：RCDATA type=10 id=3 size=417001 RVA=0x198058 熵 7.996；导入 python312.dll / KERNEL32 资源 API（自述证据） |
| `dynamic_plan:d9a435d1` | PE 结构解析 | 纯字节预检类型 pe_dll，建议档位 static_only |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
