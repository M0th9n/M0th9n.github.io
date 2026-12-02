---
title: "恶意样本分析：SterlingPulseSystems（PE · exe · f4006a1b）"
published: 2026-11-28
draft: false
description: "恶意（置信度中）：SterlingPulseSystems · loader/backdoor · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["SterlingPulseSystems","loader","backdoor","PE"]
family: "SterlingPulseSystems"
behaviors: ["loader","backdoor"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SterlingPulseSystems**（存疑） · 置信度 **中**
> 
> 别名：Sterling Pulse Systems (self-signed publisher)、SterlingPulseSystems/main.go Go loader
> 
> 样本是一个经符号混淆的 Go 程序（模块 SterlingPulseSystems/main.go，-trimpath）。在隔离 Windows 环境中真实运行后，其进程在启动约 2 秒内即拥有一块私有 RWX 内存区（0x140000000，258,048 字节），内容为完整 PE 映像（SizeOfImage 259,682；PE 头、节表、IAT 均可解析），内存扫描将其标记为 implanted PE 并成功转储。该转储载荷的导入面集中在屏幕采集（GetDC/GetWindowDC/BitBlt/GetDIBits/CreateCompatibleBitmap/EnumDisplaySettingsW）与桌面/前台窗口控制（CreateDesktopW/OpenDesktopW/CloseDesktop/GetForegroundWindow/GetKeyboardLayout），并含 WMI/COM 与用户信息调用。与此同时，源程序 .rdata 内嵌约 285,360 字节高熵（≈7.9）数据容器，主程序将其整体复制到堆对象。文件还带有自签名“Sterling Pulse Systems”代码签名证书并附 DigiCert 时间戳，制造厂商签名外观。上述组合（进程内反射式载荷 + 高熵内嵌容器 + 符号混淆 + 自签名品牌伪装）已构成可直接取证的可疑装载/后门能力，故判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SterlingPulseSystems** · 别名 Sterling Pulse Systems (self-signed publisher)、SterlingPulseSystems/main.go Go loader · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · backdoor |
| 难度 | hard |
| 首次出现 | 2026-11-27 02:18:40 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">进程内映射 RWX 载荷</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1055</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">载荷具屏幕捕获能力</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1113</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">运行后静默驻留</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">自签名品牌证书伪装</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1553.002</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Go 符号名混淆</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7` |
| MD5 | _未记录_ |
| 大小 | 11,585,464 字节（11.0 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **7** 条行为，每条都挂了证据；其中 **4** 条静态可得、**3** 条经动态分析取得。

### 1. 进程内映射 RWX 载荷

`T1055` · 置信度 **高** · 动态

样本进程（PID 2584）启动约 2 秒后，在 0x140000000 处存在 258,048 字节的 MEM_PRIVATE、PAGE_EXECUTE_READWRITE 内存区，起始为 'MZ'，内存扫描判定其为未列入模块表的植入 PE 并成功转储（247,906 字节，4 个节，SizeOfImage 259,682）。

> **证据**：内存取证：0x140000000 处 '4d 5a 78 00…'（MZ）；内存扫描报告 implanted_pe=1、protection=0x40、module=140000000、module_size=0x3f000
> 
> **来源**：`ref:c24adcb241` · `ref:bd61ff2b44` · `ref:9ff8447814`

### 2. 载荷具屏幕捕获能力

`T1113` · 置信度 **中** · 动态

转储载荷的导入名包含 GetDC、GetWindowDC、BitBlt、GetDIBits、CreateCompatibleBitmap、CreateCompatibleDC、EnumDisplaySettingsW、GetSystemMetrics 等屏幕采集函数，同时包含 CreateDesktopW/OpenDesktopW/CloseDesktop、GetForegroundWindow、GetKeyboardLayout、GetUserNameA、LookupPrivilegeValueW 及 CoInitializeSecurity/CoSetProxyBlanket/CoCreateInstance（COM/WMI）等桌面与主机信息相关函数，具备截屏与隐藏桌面操作能力。

> **证据**：内存载荷 .rdata 导入名表：BitBlt / GetDIBits / CreateCompatibleBitmap / CreateDesktopW / OpenDesktopW / GetForegroundWindow / GetKeyboardLayout / CoInitializeSecurity
> 
> **来源**：`ref:ca084db5a4` · `ref:476b6dc916`

### 3. 运行后静默驻留

`T1059` · 置信度 **高** · 动态

样本在动态环境中持续存活约 148 秒直至分析收口，期间未创建子进程、未发起网络连接（网络监控未记录该 PID 的任何 DNS/TCP 请求），也未观察到文件落盘或注册表写入；行为与“启动后等待标准输入”一致。

> **证据**：进程时间线：首次出现 01:50:04，收口 01:52:31，仅 1 个候选进程、0 个新进程；网络监控日志中无该 PID；遥测中该镜像只有 1 条进程创建事件
> 
> **来源**：`ref:490e51f551` · `ref:56da4fbb59` · `ref:533b5cd5ec`

### 4. 自签名品牌证书伪装

`T1553.002` · 置信度 **高** · 静态

文件含 Authenticode 签名：签名者证书 subject 与 issuer 同为 C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems（自签名根，非公共 CA 签发），并由公共时间戳服务加盖时间戳，形成“厂商签名”外观。

> **证据**：证书表解析：subject=C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems；issuer=同 subject；时间戳链为 DigiCert TSA
> 
> **来源**：`ref:8e91464b74` · `ref:c9c91a2619`

### 5. Go 符号名混淆

`T1027` · 置信度 **高** · 静态

以 Go 1.21.9 构建，模块路径为 SterlingPulseSystems/main.go、编译带 -trimpath；main 包 50 余个函数名均为随机串（如 main.gcmiICga2nN、main.xoBGkBgW、main.fjQEUUTF），且无 .debug 信息，符合 garble 类符号混淆，显著提高静态分析成本。

> **证据**：Go 构建信息：path SterlingPulseSystems / go1.21.9 / -trimpath=true；函数表解析得到 main.gcmiICga2nN(0xbbc80)、main.xoBGkBgW(0x3f5240) 等随机命名函数
> 
> **来源**：`ref:060aafabd8` · `ref:8d95731e7f`

### 6. 内嵌高熵数据容器

`T1027` · 置信度 **高** · 静态

.rdata 内（约 0x9b44ec 起）存在 16 字节常量与约 285,360 字节高熵（7.9 左右）数据；反汇编显示 main.xoBGkBgW 先分配对象、写入该 16 字节常量，再用 rep movsq 35,670 次（285,360 字节）把这段数据整体复制到新对象，说明该容器是程序运行路径的一部分。

> **证据**：main.xoBGkBgW rva 0x3f5240：lea rsi,[rip+0x5bc22f]→0xdb517a；mov ecx,0x8b56；rep movsq；前接 movabs rcx,0x72c5d6650de8724a / 0x2afacadbe9300d48
> 
> **来源**：`ref:79ea0392ac` · `ref:7392e0aa22` · `ref:4c283316b6`

### 7. 解析文本指令界面

`T1059` · 置信度 **中** · 静态

程序实现以竖线分隔的 ADD/QUERY/REMOVE 文本指令解析（错误串如 malformed command syntax、unknown command verb %q、ADD requires 8 fields），并围绕场景名/piston/wind/hull 等字段输出 JSON 与 DOT 图；该业务界面从标准输入读取数据，可能同时充当合法外观与指令入口。

> **证据**：main.gcmiICga2nN(0xbbc80) 引用 INGEST_COMMAND/EXECUTE_QUERY/PACKAGE_ARCHIVE/SCORE_AND_RANK/COMPUTE_HULL/BUILD_SEGMENT_TREE 等字符串；字符串表含 ADD|/QUERY| 指令样例与 JSON 标签
> 
> **来源**：`ref:7e667d4291` · `ref:4c283316b6`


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
| `embedded_container_rva` | `约 0x9b44ec 起：16 字节常量（4a72e80d65d6c572480d30e9dbcafa2a）+ 约 285,360 字节高熵（≈7.9）数据；主程序在 main.xoBGkBgW（rva 0x3f5240）中分配对象后以 35,670 次 rep movsq 整体复制` | 是 | 静态 |
| `payload_image_base` | `0x140000000（私有 RWX 内存区，SizeOfImage 259,682，转储文件 247,906 字节）` | 是 | 动态 |
| `payload_sha256` | `43689dbd2f1a1afd8ccf19d9ac0cc32ea46354d316fe643c4a59437f4720aea1` | 是 | 动态 |
| `signer_subject` | `C=US, O=Sterling Pulse Systems, CN=Sterling Pulse Systems（自签名；issuer 同 subject）` | 否 | 静态 |
| `go_build_module` | `SterlingPulseSystems/main.go, go1.21.9, -trimpath=true, GOOS=windows` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得声称已发现 C2 地址或外联行为：该进程运行期间网络监控未记录任何 DNS/TCP 请求，c2 字段为空。
- 不得将本样本归类为勒索软件或凭据窃取器：未观察到文件加密、浏览器/钱包数据读取或凭据外传。
- 不得声称内存载荷已被执行并产生行为：仅证实其完整 PE 映像驻留于 RWX 内存并可由内存取证转储，未见其联网、落盘或注入其他进程。
- 不得声称存在持久化：服务、计划任务、注册表自启动项均无观测结果。
- 不得把“管风琴音栓索引/场景计算”这一业务外观直接当作良性依据：其与进程内反射载荷、内嵌高熵容器、自签名品牌证书共存，外观本身不能排除恶意装载。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 沙箱未向样本提供标准输入，ADD/QUERY/REMOVE 业务逻辑及可能的指令入口未被触发，仅观测到启动阶段的驻留与内存载荷。
2. 网络监控未记录该进程任何 DNS/TCP 活动，无法给出 C2 或回连目标；c2 为空并不表示样本无网络能力。
3. 内嵌约 285 KB 高熵容器的解密/解包算法尚未复现，未能从文件中静态重建出与内存载荷字节一致的明文；载荷来源（该容器或运行期生成）仍待验证。
4. 内存载荷仅证实驻留与导入面，未观察到其实际截屏、桌面切换或联网，因此“后门/远控”按能力面判定，未按已发生行为判定。
5. 家族名 SterlingPulseSystems 取自样本自身模块路径与自签名证书，非公开情报中的规范家族名，置信度中等且不确定。

## 证据索引

<details>
<summary>展开 22 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c9c91a2619` | static-pe-triage | 哈希/节熵/加壳评分：sha256=f4006a…d1da7，8 节，.text 熵 6.025，packing.score=0，异常 0；导入仅 kernel32（45 个） |
| `ref:8c95b1bbcb` | static-pe-headers | PE64 GUI，image_base 0x400000，entry rva 0x61420，SizeOfImage 11,964,416；存在 SECURITY 目录（rva 0xb0a000，8120 字节） |
| `ref:ed3c03513d` | static-imports | 仅 kernel32 导入 45 个函数，含 VirtualAlloc/VirtualFree/VirtualQuery、LoadLibraryW/GetProcAddress/CreateThread/DuplicateHandle/CreateProcessW 等 |
| `ref:7e667d4291` | static-strings | 8,266 条 ASCII 字符串；含 Go build ID、SterlingPulseSystems、ADD\|/QUERY\| 指令样例、JSON 标签、DOT 图格式；无 URL/IP |
| `ref:060aafabd8` | static-strings | Go 1.21.9、path SterlingPulseSystems、-trimpath=true、GOOS=windows；main.* 随机函数名与 organ/场景业务字符串 |
| `ref:8d95731e7f` | static-gosymtab | 解析 Go pclntab 得到 2,056 个函数；main.main rva 0x21c120，main.gcmiICga2nN rva 0xbbc80，main.xoBGkBgW rva 0x3f5240 等 |
| `ref:4c283316b6` | static-xref | 字符串交叉引用：main.gcmiICga2nN 引用 INGEST_COMMAND/PACKAGE_ARCHIVE/SCORE_AND_RANK/COMPUTE_HULL/BUILD_SEGMENT_TREE；main.main 引用 Cathedral_Baseline_Registration |
| `ref:79ea0392ac` | static-disasm | main.xoBGkBgW 内：movabs rcx,0x72c5d6650de8724a / 0x2afacadbe9300d48 写入新对象后，lea rsi→0xdb517a、mov ecx,0x8b56、rep movsq 复制 285,360 字节 |
| `ref:7392e0aa22` | static-entropy | 文件内 0x9b4680–0x9f9e80 区间 1 KB 窗口熵达 7.68–7.94，判定为内嵌高熵数据容器；.rdata 整节熵仍为 2.039（容器占比小） |
| `ref:8e91464b74` | static-certificate | Authenticode 证书链：签名者 subject=issuer=C=US,O=Sterling Pulse Systems,CN=Sterling Pulse Systems（自签名），另含 DigiCert Trusted Root G4 与 DigiCert 时间戳链 |
| `ref:490e51f551` | dynamic-sandbox | 真实动态引爆：样本被投放执行，1 个候选进程（PID 2584），29 次轮询，收口后回滚；内存扫描转储 2 个文件 |
| `ref:56da4fbb59` | dynamic-timeline | 时间线：01:50:04 首次出现，01:52:31 收口；仅 1 个进程事件、无新进程；detonator 转储 early.t0.dmp（44,828,686 字节） |
| `ref:bd61ff2b44` | dynamic-memory-forensics | 本进程内存扫描：workingset 发现 module 140000000，size 0x3f000，MEM_PRIVATE，protection 0x40，implanted_pe=1，is_64_bit=1；转储 140000000.exe；同日志含进程运行环境 |
| `ref:533b5cd5ec` | dynamic-network-capture | 网络监控日志：仅系统进程（svchost/监控组件/Edge 更新）的外联，无样本 PID 2584 的 DNS/TCP 记录 |
| `ref:c24adcb241` | dynamic-minidump | 进程 minidump 内存清单：VA 0x140000000 处区域大小 258,048，起始字节为 4d 5a 78 00（MZ），确认为内存内 PE 映像 |
| `ref:9ff8447814` | dynamic-payload-carve | 从内存扫描产物提取载荷：247,906 字节，sha256=43689dbd2f1a1afd8ccf19d9ac0cc32ea46354d316fe643c4a59437f4720aea1 |
| `ref:c0ce717bfb` | static-pe-headers | 载荷结构：PE64 GUI，4 节（.text/.rdata/.data/.reloc），image_base 0x140000000，entry rva 0x20f0，SizeOfImage 259,682，无签名/无调试目录 |
| `ref:476b6dc916` | static-imports | 载荷导入面（内存重建）：screen/desktop/COM API，含 BitBlt、GetDIBits、CreateDesktopW、OpenDesktopW、GetForegroundWindow、GetKeyboardLayout、CoInitializeSecurity 等 |
| `ref:ca084db5a4` | static-strings | 载荷 .rdata：导入名表（ExitProcess/GetCommandLineW/…/BitBlt/CreateCompatibleBitmap/GetDIBits/GetUserNameA/LookupPrivilegeValueW）及混淆字符串、'23.11.2026'、'74af12e21fd684da55c475747f8da28d' |
| `ref:b059cd90df` | dynamic-telemetry | 遥测中样本镜像仅 1 条进程创建事件（PID 2584，父进程 powershell.exe），未出现由样本触发的注册表/文件/服务事件 |
| `telemetry:f4006a1b` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 108 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:f4006a1b:2584` | 进程事件监控 | 短命进程事件：f4006a1b917a9e55993d3a17c3a59546c9c3a09fa964742e02867dec860d1da7.exe（pid 2584；MD5=D614090CB0A0BEFD0D31FB35CFB13342,SHA256=F4006A1B917A9E55993D3A17C3A59546C9C3A09FA964742E02867DEC860D1DA7,IMPHASH=4F2F006E2ECF7172AD368F8289DC96C1） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
