---
title: "恶意样本分析：未归属 — RuntimeBroker 伪装的混淆型加载器（PE · exe · fe1d534c）"
published: 2026-12-01
draft: false
description: "恶意（置信度低）：未归属（RuntimeBroker 伪装的混淆型加载器） · loader/downloader · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader","downloader","PE"]
behaviors: ["loader","downloader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **未归属（RuntimeBroker 伪装的混淆型加载器）**（存疑） · 置信度 **低**
> 
> 静态与真实运行双重佐证：PE 版本资源冒充 Microsoft 运行时组件（OriginalFilename=RuntimeBroker.exe），入口即创建单实例互斥体，仅静态导入 KERNEL32 而其余 API 全部运行时解析，内置 AES S-box 与加密段，并含 cpuid/rdtsc 时间差与显示模式探测等反虚拟机逻辑；样本在隔离 Windows 环境中被实际投放执行，进程创建事件携带上述伪装元数据，并被内存取证完整转储。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **未归属（RuntimeBroker 伪装的混淆型加载器）** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · downloader |
| 难度 | hard |
| 首次出现 | 2026-12-01 08:36:49 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装系统运行时组件</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">创建互斥体限制单实例</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">仅导入内核库动态取址</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">探测虚拟机与分析环境</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">AES 加密字符串与配置</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a` |
| MD5 | _未记录_ |
| 大小 | 591,872 字节（578.0 KB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **5** 条静态可得、**3** 条经动态分析取得。

### 1. 伪装系统运行时组件

`T1036.005` · 置信度 **高** · 动态

PE 版本资源自称 Windows Runtime Library / Microsoft Runtime Service / MS Windows Platform，OriginalFilename 写为 RuntimeBroker.exe，冒充 Windows 运行时组件以降低告警。

> **证据**：资源节 VS_VERSION_INFO 字符串（CompanyName/FileDescription/OriginalFilename）；动态沙箱进程创建事件中同一元数据被系统读取并记录
> 
> **来源**：`ref:0af40bc5db` · `ref:dd1ab3d33a` · `ref:15d566d674`

### 2. 创建互斥体限制单实例

`T1106` · 置信度 **高** · 静态

入口 0x14007C4C0 先经动态解析调用 CreateMutexA 创建互斥体，再用 GetLastError==0xB7(ERROR_ALREADY_EXISTS) 判断是否已有实例在运行，据此选择后续分支。

> **证据**：入口反编译：CreateMutexA(...)；GetLastError; if (DVar10 != 0xb7) {...}；导入表 IAT 0x8D030 处 CreateMutexA
> 
> **来源**：`ref:0fcc86d81b` · `ref:096ff69f53`

### 3. 仅导入内核库动态取址

`T1106` · 置信度 **高** · 静态

静态导入表仅含 KERNEL32.dll 的 64 个函数，其余 user32 等库与 API 通过 LoadLibraryA/LoadLibraryW + GetProcAddress 在运行时解析，隐藏真实能力面。

> **证据**：导入表仅 1 个 DLL（imphash 694a10f92efdb5ba9c32ad08fff67a41）；仿真观测 LoadLibraryA("user32.dll") + GetProcAddress(...,"EnumDisplaySettingsW")，调用点 0x14000151A/0x140001544
> 
> **来源**：`ref:096ff69f53` · `ref:0a98eda077` · `ref:459a9deb6e`

### 4. 探测虚拟机与分析环境

`T1497.001` · 置信度 **高** · 静态

代码中同时存在 cpuid 虚拟机探测与 rdtsc 时间差检测，并在运行期解析 EnumDisplaySettingsW 检查显示模式，用于判定虚拟机或分析环境。

> **证据**：反调试静态识别：cpuid(VM/调试探测) @RVA 0x31B9；rdtsc 时间差 @RVA 0xBA39；仿真观测 user32!EnumDisplaySettingsW 解析
> 
> **来源**：`ref:85d74909c4` · `ref:0a98eda077`

### 5. AES 加密字符串与配置

`T1027` · 置信度 **高** · 静态

二进制内置标准 AES 正向 S-box（文件偏移 0x8AC60），配合 .strenc 加密数据段与栈上逐字节构造的字符串，在运行时解密所需文本（路径/命令/协议常量等）。

> **证据**：AES S-box 256 字节 @0x8AC60 命中；.strenc 段 RVA 0xAC000/288 字节、熵 4.756；入口反编译可见栈上逐字节写入字符（0x5B/0x7F/0x64/0x61）后参与比较
> 
> **来源**：`ref:6d3e68bf99` · `ref:915ad70b34` · `ref:5d274082ae` · `ref:0fcc86d81b`

### 6. 分块文件暂存命名

`T1074` · 置信度 **中** · 静态

代码引用 "%s_%s_chunk_%d"、"%s_%s_tempchunk_%d"、"%s_%s_chunk_" 三个格式化串，按分块方式命名/暂存待传输文件，符合分段下载或分段外传的落地逻辑。

> **证据**：RVA 0x8CC98 起连续三条格式化串，运行时内存转储中同样出现在 0x11D51A4/0x11D51B7/0x11D51CA
> 
> **来源**：`ref:310ccd4692` · `ref:63f36cbb4e`

### 7. 隔离环境内静默执行

`T1204.002` · 置信度 **高** · 动态

样本在隔离 Windows 环境中被投放后以独立进程（pid 5916）执行，系统进程创建记录携带其伪装版本信息，随后被早期内存取证完整转储；运行窗口内未观察到外联、文件写入、注册表修改或服务/计划任务创建。

> **证据**：动态沙箱时间线记录 pid 5916 诞生于投放后约 6 秒，早期转储 25,380,124 字节；进程创建事件含 FileVersion 4.7.24585.603 / Description Windows Runtime Library / OriginalFileName RuntimeBroker.exe
> 
> **来源**：`ref:f0679f295f` · `ref:dd1ab3d33a` · `ref:a89b64a553`

### 8. 无外联无持久化副作用

`T1497` · 置信度 **中** · 动态

网络监控日志中没有任何来自该进程的域名解析或连接记录，运行前后遥测差分仅出现动态分析设施自身构件（根证书与网络重定向驱动服务），未发现样本写入自启动项、服务或计划任务；与内置反虚拟机逻辑一致，推测其识别环境后保持静默。

> **证据**：网络监控日志 340 行中无 pid 5916 的连接/域名请求；遥测前后差分仅本地根证书与 WinDivert1.3 服务，Run 键无新增
> 
> **来源**：`ref:fbb94be4c5` · `ref:ad29df8b7d` · `ref:ce8d5183de`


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
| `version_info_masquerade` | `CompanyName=MS Windows Platform; FileDescription=Windows Runtime Library; ProductName=Microsoft Runtime Service; OriginalFilename=RuntimeBroker.exe; FileVersion=4.7.24585.603` | 是 | 静态 |
| `single_instance_mutex` | `CreateMutexA(name)+GetLastError==183 判定单实例；互斥体名运行时解密，未恢复` | 是 | 静态 |
| `encryption_algo` | `AES（S-box @0x8AC60）+ .strenc 加密段（RVA 0xAC000，288 字节）` | 是 | 静态 |
| `chunk_file_template` | `%s_%s_tempchunk_%d / %s_%s_chunk_%d / %s_%s_chunk_` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅因内置 AES S-box 就判定为勒索软件：未发现文件加密循环、扩展名改写或勒索信文本。
- 未观测到任何请求/响应会话，不能给出 C2 域名/IP，也不能将其归入具体远控或窃密家族。
- 未见持久化（Run 键/服务/计划任务）与进程注入的实际证据，不应声称其具备持久化或注入能力。
- 版本资源中的 Microsoft/RuntimeBroker 字样是伪装，样本不具备微软签名，不可当作合法系统组件。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 运行窗口约 2 分钟，样本疑似识别出虚拟化/分析环境后保持静默，未取得网络回连或配置下发行为，c2 字段留空。
2. 字符串以栈上逐字节构造并以 AES/.strenc 加密，静态未能恢复 C2、互斥体名与密钥；相关配置项标为 static 且未落地具体值。
3. .strenc 段仅 288 字节，大量常量散落在代码立即数中，自动化字符串提取几乎无有效载荷线索。
4. 未观察到持久化、横向移动或注入行为，不能排除在更长时间窗口或真实主机上的后续阶段。
5. 二进制被强混淆（不透明谓词/无效分支/垃圾算术），反编译结果存在语义偏差风险，结论以运行时观测交叉印证。

## 证据索引

<details>
<summary>展开 18 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:915ad70b34` | 样本分诊 | 哈希/imphash/逐段熵/异常与加壳评分（0 异常、packing 0） |
| `ref:15d566d674` | PE 结构解析 | PE 结构：AMD64、GUI、10 节、无导出、TLS 目录存在 |
| `ref:096ff69f53` | 导入表解析 | 仅 KERNEL32 64 个导入，含 CreateMutexA/LoadLibrary/GetProcAddress |
| `ref:08e4137ce1` | 字符串提取 | ASCII 249/UTF16 23 条，无 flag；明文字符串极少 |
| `ref:310ccd4692` | 手工字符串提取 | .rdata 中 %s_%s_chunk_* 格式化串与导入名 |
| `ref:0af40bc5db` | 手工资源解析 | 版本资源伪装为 Windows Runtime Library/RuntimeBroker.exe |
| `ref:0fcc86d81b` | decompile.function | 入口反编译：CreateMutexA+GetLastError 183、栈上字符串构造、多线程创建 |
| `ref:5d274082ae` | 手工节解析 | .strenc 加密段内容与熵 |
| `ref:6d3e68bf99` | 密码学常量识别 | AES 正向 S-box @0x8AC60 |
| `ref:85d74909c4` | unpack.antidebug | cpuid 虚拟机探测与 rdtsc 时间差检测 |
| `ref:0a98eda077` | dyn.run | 仿真观测 Sleep(500ms) 后 LoadLibraryA(user32)+GetProcAddress(EnumDisplaySettingsW) |
| `ref:f0679f295f` | 动态分析平台 | 真实沙箱投放：pid 5916 单候选、早期内存转储、空心进程全扫、回滚 |
| `ref:dd1ab3d33a` | 遥测进程事件 | 进程创建事件携带伪装版本元数据 |
| `ref:fbb94be4c5` | 网络监控日志 | 无该进程的 DNS/连接记录 |
| `ref:ce8d5183de` | 遥测差分 | 运行前后仅分析设施自身变更，无自启动项/服务/任务新增 |
| `ref:63f36cbb4e` | 内存转储字符串 | 运行期内存中同一组分块格式化串可见 |
| `telemetry:fe1d534c` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 21 条 |
| `etw:fe1d534c:5916` | 进程事件监控 | 短命进程事件：fe1d534c696f13b25caf2656074c5fe4129ded99fa41e051722323854deb1c2a.exe（pid 5916；MD5=504C716865EC73B81186E0B20B510169,SHA256=FE1D534C696F13B25CAF2656074C5FE4129DED99FA41E051722323854DEB1C2A,IMPHASH=694A10F92EFDB5BA9C32AD08FFF67A41） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
