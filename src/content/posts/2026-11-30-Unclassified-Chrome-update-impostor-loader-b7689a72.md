---
title: "恶意样本分析：Unattributed Chrome-update impostor — loader（PE · exe · b7689a72）"
published: 2026-11-30
draft: false
description: "恶意（置信度低）：Unclassified Chrome-update impostor (loader) · loader · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader","PE"]
behaviors: ["loader"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unclassified Chrome-update impostor (loader)**（存疑） · 置信度 **低**
> 
> 别名：Fake Google Update、Chrome impersonation loader
> 
> 二进制自我伪装成 Google 更新程序（CompanyName=Google LLC、OriginalFilename=Chrome.exe），内部却是编译期混淆的 11343 个函数、加密资源与 9.7MB 填充式覆盖数据，并内置 rdtsc/int 2Dh/cpuid 反调试与环境指纹采集，同时具备按键轮询 + HTTP 客户端的能力面。上述伪装、混淆与反分析特征均由本环境直接取证；样本在隔离环境真实执行时保持静默，未落地、未外联，故最终载荷与 C2 尚不能确证。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unclassified Chrome-update impostor (loader)** · 别名 Fake Google Update、Chrome impersonation loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader |
| 难度 | hard |
| 首次出现 | 2026-11-30 02:24:57 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装 Google 更新程序</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">常量展开混淆代码</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">资源加密与体积膨胀</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内置反调试探针</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1622</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">沙箱内静默驻留</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7` |
| MD5 | _未记录_ |
| 大小 | 15,654,912 字节（14.9 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 伪装 Google 更新程序

`T1036.005` · 置信度 **高** · 静态

RT_VERSION 资源声明 CompanyName=Google LLC、ProductName/FileDescription=Google Update Setup (x86)、OriginalFilename=Chrome.exe、版本 152.0.7822.45，但该二进制既非有效签名的 Google 更新组件，自述产品名与文件名也互相矛盾，属于品牌冒充。

> **证据**：RT_VERSION(StringFileInfo 040904b0) rva 5921750 起：CompanyName=Google LLC / OriginalFilename=Chrome.exe / ProductVersion=152.0.7822.45
> 
> **来源**：`ref:476f47d811` · `ev-000014`

### 2. 常量展开混淆代码

`T1027` · 置信度 **高** · 静态

代码主体 2.29MB、被识别为 11343 个函数，函数体内反复出现 mov r64, imm64 后再 xor 常量的常量拆解序列与重复 junk 指令，正常业务代码不会呈现这种密度，属编译期代码混淆。

> **证据**：decompile_symbols function_count=11343；.text 熵 6.049；字节序列 48 B9 <imm64> 48 BA <imm64> 48 31 D1 在 .text 中高频重复
> 
> **来源**：`ref:60487c9fd1` · `ev-000003` · `ref:1406d8d5b2`

### 3. 资源加密与体积膨胀

`T1027` · 置信度 **高** · 静态

图标与版本资源数据在磁盘上为密文（.rsrc 数据块呈重复密文块），文件尾附加 9756672 字节覆盖数据，其中以固定步长重复填充诱饵串（如 ID=L~X）与随机字节，未在其中找到完整 PE，属于以填充数据规避检测的手法。

> **证据**：覆盖数据起始文件偏移 5898240；长度 9756672；stride 50 重复 ID=L~X；偏移 258086 处出现 chrome_frame.bm_ / chrome_update.dl_ 名称
> 
> **来源**：`ref:2184c649c0` · `ev-000011` · `ev-000004`

### 4. 内置反调试探针

`T1622` · 置信度 **中** · 静态

静态识别到 rdtsc 时间差检测（rva 98164）、int 2Dh 反调试指令（rva 495946）与 cpuid 探测（rva 95076），用于判断是否处于分析/虚拟环境。

> **证据**：rva 98164 rdtsc；rva 495946 int 2Dh；rva 95076 cpuid
> 
> **来源**：`ref:6eac7930eb`

### 5. 采集主机环境指纹

`T1082` · 置信度 **高** · 静态

函数 FUN_140008180 依次调用 GetLocaleInfoA、GetSystemTime、GetTimeZoneInformation、GetUserDefaultLCID、GetSystemInfo，并读取 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BuildNumber，随后 Sleep(0x1e) 再用 GetTickCount 计时，属运行环境指纹与时间差探测。

> **证据**：0x140008180 反编译：RegOpenKeyExA/RegQueryValueExA(BuildNumber) + Sleep(0x1e) + GetTickCount
> 
> **来源**：`ref:d6c6ec8644` · `ref:d5019ff4a9`

### 6. 具备按键与 HTTP 能力

`T1056.001` · 置信度 **中** · 静态

导入表含 USER32!GetAsyncKeyState/GetKeyState（按键状态轮询）与 WINHTTP!WinHttpOpen/WinHttpCloseHandle（HTTP 客户端），二者组合即具备本地按键采集并经 HTTP 外传的能力面；但本次运行未观察到二者被实际触发。

> **证据**：pe_imports：USER32!GetAsyncKeyState(iat_rva 5863584)、GetKeyState(5863616)；WINHTTP!WinHttpOpen(5863720)、WinHttpCloseHandle(5863712)，对应 IAT thunk 0x140022e4c8 / 0x140022e708
> 
> **来源**：`ref:49e54398ab` · `ref:c1ec4ecb30`

### 7. 沙箱内静默驻留

`T1497` · 置信度 **中** · 动态

样本在隔离环境以 GUI 子系统启动，观察窗口内仅出现自身一个进程并持续存活，未派生任何子进程，也未出现交互式窗口动作；结合内置环境指纹与反调试探针，符合识别分析环境后抑制行为的表现（推断）。

> **证据**：动态时间线：candidate_count=1、pid 424 于 04:02:20 首次出现，之后无新进程；内存扫描 42 个模块 0 处 hook/replace/注入
> 
> **来源**：`ref:2ca4d2d1c3` · `ref:69459c5ed2` · `ref:75f3b9f153`

### 8. 运行期无外联无持久化

`T1071.001` · 置信度 **高** · 动态

整个观察窗口内样本未发起任何 DNS/HTTP/TCP 会话（网络监控日志中的请求全部来自系统更新组件），也未新增文件、Run 键、服务或计划任务；HTTP 外传能力存在但未被触发。

> **证据**：网络监控日志：无 pid 424 的请求记录，域名列表全为 Microsoft/DigiCert 系统域名；遥测差分：Run 键与服务无样本新增项；进程文件计数 file_count=0
> 
> **来源**：`ref:0cc1950b7a` · `ref:69a5d96970` · `ref:69459c5ed2`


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
| `user_agent` | `Mozilla/5.0` | 否 | 静态 |
| `config_blob` | `加密的内置配置/载荷区（.data 熵 7.7 约 4.3KB、.rsrc 资源密文、文件尾 9756672 字节覆盖数据），本次未解出明文` | 是 | 静态 |
| `env_probe` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BuildNumber + locale/LCID/时区/GetSystemInfo + Sleep(30ms)/GetTickCount` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 本次未观测到任何 C2 通信、文件落地或持久化，不能断言具体 C2 地址、URI 或回连端口。
- 导入 GetAsyncKeyState/WinHttpOpen 只说明具备按键采集与 HTTP 外传能力面，本次运行并未观察到实际键盘记录或数据回传。
- 样本虽伪装为 Google 更新/Chrome 程序，但未观察到安装、捆绑或推广行为，不能仅凭该伪装断言其为广告捆绑安装器。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 内置字符串表、资源与附加数据均为加密或诱饵填充，静态阶段未解出 C2 与配置明文；动态窗口内亦未见解密后的网络行为。
2. 观察窗口内样本未发起网络、未落地文件、未写入持久化，无法据此确认家族归属与最终载荷，行为抑制可能与内置环境识别/反调试探针有关。
3. 版本资源冒用 Google 身份，不能据此推断真实来源；未取得外部引擎命名或厂商 YARA 佐证，家族仅记为候选。
4. 文件尾 9756672 字节覆盖数据未能解包为可执行 stage2，也无法排除其为体积膨胀诱饵。

## 证据索引

<details>
<summary>展开 21 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256/md5/sha1 与 imphash 7456f96ad733f826d1bc36c486ce8cab |
| `ev-000003` | scan.entropy | .text 熵 6.049（2.29MB 代码主体） |
| `ev-000004` | scan.entropy | .data 熵 7.7（4.3KB 疑似加密配置区） |
| `ev-000011` | scan.entropy | .rsrc 3.857，大小 48936 |
| `ev-000014` | 字符串提取 | ASCII 2858 条 / UTF16 25 条，明文串稀少，多为密文与诱饵 |
| `ev-000015` | decompile.ghidra | FUN_140008180：locale/时区/系统信息 + BuildNumber 读取 + Sleep/GetTickCount |
| `ref:476f47d811` | strings-extract | RT_VERSION 明文：Google LLC / Google Update Setup (x86) / Chrome.exe / 152.0.7822.45 |
| `ref:60487c9fd1` | decompile.symbols | 识别 11343 个函数，entry rva 5152 |
| `ref:49e54398ab` | 导入表解析 | 17 个 DLL / 111 个导入，含 GetAsyncKeyState、WinHttpOpen、RegQueryValueExA |
| `ref:6eac7930eb` | unpack.antidebug | rdtsc / int 2Dh / cpuid 三处反分析技术 |
| `ref:2184c649c0` | overlay-scan | 覆盖数据 9756672 字节、stride 50 诱饵串与 chrome_*.bm_ 名称，无嵌入 PE |
| `ref:2ca4d2d1c3` | 动态分析平台 | 隔离环境真实引爆：1 个候选进程，采集 5 个内存转储后回滚 |
| `ref:69459c5ed2` | watch-timeline | pid 424 于 04:02:20 出现，观察窗口内无新进程，file_count=0 |
| `ref:75f3b9f153` | memory-scan | 42 个模块扫描：hooked/replaced/implanted 均为 0 |
| `ref:0cc1950b7a` | network-monitor | 无样本进程发起的 DNS/HTTP 会话，请求均来自系统更新组件 |
| `ref:69a5d96970` | telemetry-diff | Run 键/服务/证书差分无样本新增持久化项 |
| `ref:0b68ad4294` | emu.run | 仿真在 TLS 初始化阶段即停（仅 InitializeCriticalSection），未能取得行为 |
| `ref:1406d8d5b2` | code-scan | 常量拆解序列 48 B9 <imm64> 48 BA <imm64> 48 31 D1 在 .text 高频出现 |
| `ref:c1ec4ecb30` | iat-thunk-scan | GetAsyncKeyState/WinHttpOpen/RegQueryValueExA 等 IAT thunk 位置 |
| `telemetry:b7689a72` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 103 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:b7689a72:424` | 进程事件监控 | 短命进程事件：b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7.exe（pid 424；MD5=2BF29FC0B39FC56CA015B3BB40702276,SHA256=B7689A7236E89E426A5ABD86A2C15972A145854F6785AB6184D88012A52BA6D7,IMPHASH=7456F96AD733F826D1BC36C486CE8CAB） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
