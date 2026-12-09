---
title: "恶意样本分析：Unclassified VM-protected Windows loader（PE · exe · c1150299）"
listTitle: "loader/implant · c1150299"
published: 2026-12-08
draft: false
description: "恶意（置信度低）：Unclassified VM-protected Windows loader · loader/implant · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["loader", "implant", "PE"]
behaviors: ["loader", "implant"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unclassified VM-protected Windows loader**（存疑） · 置信度 **低**
> 
> 样本为无导出、无签名、无资源/版本信息的 64 位 DLL。TLS 回调在入口前解密 .rdata 中四组配置表；DllMain 经跳转表/计算跳转实现控制流虚拟化，并含 TLS 值与常量异或的完整性/反篡改比较，失败路径进入无效指令；运行期把原本全零的 .fptable 数据页由 PAGE_READWRITE 改为 PAGE_EXECUTE_READ。.rdata 内嵌 38 段高熵 base64url 数据块与 5 条随机化 ProgramData/Program Files 配置路径，导入面最小化但保留 LoadLibraryExW/GetProcAddress 动态解析能力。综合判定为恶意加载器/植入体；VM 保护导致家族专属逻辑未能还原，家族归属不确定。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unclassified VM-protected Windows loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · implant |
| 难度 | hard |
| 首次出现 | 2026-12-06 19:49:21 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/c1150299a10a43ebd80dd0c38dd5e3d98402d012b4f0b76905fc8fd5d15f0bbd/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">入口前解密四组配置表</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">DllMain 控制流虚拟化</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">将 .fptable 改为可执行</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1620</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">内嵌高熵编码数据块</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">内置随机化配置路径</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `c1150299a10a43ebd80dd0c38dd5e3d98402d012b4f0b76905fc8fd5d15f0bbd` |
| MD5 | _未记录_ |
| 大小 | 758,272 字节（740.5 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `cde9e3d2a6683fcd88dd18361142a3a0` |
| TLSH | `T113F46B13FBA285D9D06AC574872A6133F6B47C8C4620B67F6B906F251F36BA0E63D704` |
| 编译时间 | 2026-12-03 03:44:38 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.41（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **8** 条静态可得、**2** 条经动态分析取得。

### 1. 入口前解密四组配置表

`T1027` · 置信度 **高** · 静态

TLS 回调在 DllMain 之前调用 FUN_1800749f0，对 .rdata 中四组表分别做 64 位滚动加法、32 位滚动异或、16 位滚动减法、8 位滚动异或，并把结果写入 TLS 块 0x50/0x1a8/0x20c/0x244 偏移，属于运行前解密与反分析准备。

> **证据**：0x1800749f0 解密循环：0x9a800 起 0x2a 个 qword、0x9ad3c 起 0x19 个 dword、0x9ae1c 起 0x1c 个 word、0x9d038 起 0x1e 个 byte；TLS 回调 0x1800185f0 调用 0x1800749f0
> 
> **来源**：`ref:781c54d954` · `ref:b2157c08b1`

### 2. DllMain 控制流虚拟化

`T1027` · 置信度 **高** · 静态

DllMain(0x18007719c) 由入口 thunk 0x1000 跳入，使用 .rdata 跳转表加偏移做计算跳转分派，并在读取 TLS+0x278 后与常量 0xfb955f900a642915 异或比较，失败路径落入异常/无效指令，属 VM/控制流平坦化变形与反篡改检查。

> **证据**：0x18007719c 内 lea r15,[rip+0x2b5f5] 后 jmp [表+偏移]；0x1800773da 间接跳转；反编译出现 invalidInstructionException；0x1000 为 jmp 0x18007719c
> 
> **来源**：`ref:e330d0d50b` · `ref:e391270329`

### 3. 将 .fptable 改为可执行

`T1620` · 置信度 **中** · 动态

运行期对 0x1800bc000（.fptable，0x100 字节）先以 PAGE_READWRITE(0x4) 再以 PAGE_EXECUTE_READ(0x2) 调用 VirtualProtect，使原本全零的数据段在进程内成为可执行页；代码中还存在把该页切回 PAGE_READONLY 的例程。

> **证据**：仿真 API 记录 kernel32.VirtualProtect(0x1800bc000,0x100,0x4) 与 (0x1800bc000,0x100,0x2)，pc=0x180091427/0x180091458；0x180091018 附近对 0x1800bc000 调用 VirtualProtect(PAGE_READONLY)
> 
> **来源**：`ref:8582841175` · `ref:c5a0957c23`

### 4. 内嵌高熵编码数据块

`T1027` · 置信度 **中** · 静态

.rdata 0x9accd-0xa19d6 区间存在 38 段 base64url 字母表数据块（解码后 77-275 字节，熵 5.9-7.2），与明文英文词表、第三方库错误串及配置路径无 NUL 直接拼接，疑为加密配置/载荷或字符串混淆数据。

> **证据**：scan.strings 在 off 0x9accd、0x9b093…0x9e674 提取到长 base64url 串；脚本解码后熵 5.88-7.22
> 
> **来源**：`ref:a99ade67be` · `ref:ee0f05c869`

### 5. 内置随机化配置路径

`T1036` · 置信度 **中** · 静态

.rdata 明文含 5 条随机化目录/文件名的配置路径：C:\ProgramData\achieving\jucsuild.cfg、C:\ProgramData\apace\mcdaiosmootz.txt、C:\Program Files (x86)\LLVM\eanyockieugy.pdf、C:\Program Files\furnishes\ieuweugh.cfg、C:\ProgramData\disabilities\spoustsaiamp.cfg，具备落地/读取配置的候选位置特征。

> **证据**：scan.strings off 638719/639570/643425/646281/647326 命中上述路径文本
> 
> **来源**：`ref:a99ade67be` · `ref:ee0f05c869`

### 6. 最小化导入面并按需解析

`T1129` · 置信度 **高** · 静态

导入表仅 4 个 DLL/108 个符号：kernel32 为主，user32 提供窗口/光标信息，api-ms-win-core-synch 提供 WaitOnAddress，ntdll 提供 NtReadFile/NtWriteFile；无 ws2_32/wininet/winhttp/advapi32/CreateProcess/VirtualAllocEx，但导入 LoadLibraryExW/GetProcAddress，可在运行时动态解析缺失能力。

> **证据**：pe.imports: kernel32 92、user32 11、api-ms-win-core-synch-l1-2-0 3、ntdll 2；IAT rva 0xaf020；含 LoadLibraryExW/GetProcAddress
> 
> **来源**：`ref:255ec6a615`

### 7. 检测调试与 CPU 特征

`T1622` · 置信度 **低** · 静态

导入 IsDebuggerPresent，并在 0x180031f96 处含 cpuid 封装（返回 EAX/EBX/ECX/EDX），为调试/虚拟化环境探测提供原语；未见 NtQueryInformationProcess 等更强反调试调用。

> **证据**：unpack.antidebug: IsDebuggerPresent(import)、cpuid rva 0x31f96；0x180031f96 处指令 0fa2
> 
> **来源**：`ref:8f07475cc5` · `ref:3d1a8780ef`

### 8. 投放后未驻留未外联

`T1497` · 置信度 **中** · 动态

真实沙箱投放后约 150 秒观察窗内未捕获样本进程（时间线事件为空），网络监控无样本相关请求，遥测中无样本 Image 的进程创建及 Run 键/服务/证书变更；表现为短命退出或缺少宿主，未产生可观测恶意行为。

> **证据**：投放时间线：触发于 01:01:35、轮询 732 次未捕获新进程、无转储；遥测中无样本 Image；网络监控仅见 svchost 访问 Windows Update
> 
> **来源**：`ref:0822ae348e`

### 9. 无导出仅以 DllMain 执行

`T1129` · 置信度 **高** · 静态

PE 标记为 DLL（IMAGE_FILE_DLL），子系统 GUI，导出表为空、无资源/版本信息；入口为 MSVC DllMainCRTStartup，实际逻辑经 thunk 0x1000 进入用户 DllMain，需由宿主加载或直接以镜像方式启动。

> **证据**：pe.parse: characteristics DLL、export_count=0、entry rva 0x97d90；0x1000 处 jmp 0x18007719c；0x97c50 为 DllMainCRTStartup
> 
> **来源**：`ref:bd0d74d82c` · `ref:502abc7b09`

### 10. 包含 TEA 类加密常量

`T1027` · 置信度 **低** · 静态

代码段含 TEA/XTEA delta 常量 0x9E3779B9（off 0x26e49），提示样本内置 TEA 系加解密例程，可能用于配置/载荷保护。

> **证据**：scan.crypto: TEA/XTEA delta @ off 0x26e49 (rva 0x26e49)
> 
> **来源**：`ref:c5b96ed8ff`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `C:\ProgramData\achieving\jucsuild.cfg`（高置信）
- `C:\ProgramData\apace\mcdaiosmootz.txt`（高置信）
- `C:\Program Files (x86)\LLVM\eanyockieugy.pdf`（高置信）
- `C:\Program Files\furnishes\ieuweugh.cfg`（高置信）
- `C:\ProgramData\disabilities\spoustsaiamp.cfg`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `encryption_algo` | `TEA/XTEA (delta 0x9E3779B9)` | 否 | 静态 |
| `embedded_config_paths` | `C:\ProgramData\achieving\jucsuild.cfg; C:\ProgramData\apace\mcdaiosmootz.txt; C:\Program Files (x86)\LLVM\eanyockieugy.pdf; C:\Program Files\furnishes\ieuweugh.cfg; C:\ProgramData\disabilities\spoustsaiamp.cfg` | 否 | 静态 |
| `string_blob_encoding` | `base64url-style high-entropy blobs in .rdata (offset 0x9accd-0xa19d6, 38 runs, decoded 77-275 bytes, entropy 5.9-7.2)` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `C:\ProgramData\achieving\jucsuild.cfg`、`C:\ProgramData\apace\mcdaiosmootz.txt`、`C:\Program Files (x86)\LLVM\eanyockieugy.pdf` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要断言存在 C2 或已发生外联：静态未发现 URL/IP/域名，动态窗口内无样本网络会话。
- 不要断言已建立持久化：未见 Run 键/服务/计划任务/启动目录相关导入或遥测变化。
- 不要把 .fptable 可执行直接等同于进程注入或 shellcode 执行：未观测到 VirtualAllocEx/WriteProcessMemory/CreateRemoteThread 等注入链。
- 不要仅凭 .rdata 中出现的 WebRTC/libuv/libvpx 等第三方库错误串断定其为浏览器或远程桌面产品，这些串位于未解析的高熵数据池旁，实际用途未证实。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 真实沙箱投放后未捕获样本进程（存活窗口短或缺少宿主），网络监控/遥测无样本相关事件，未能取得动态恶意行为或运行时配置。
2. 未解出 .rdata 高熵数据块与 C2/配置明文；全文件未发现静态 URL/IP/域名。
3. DllMain 经 VM/控制流平坦化保护，未能完整还原其语义，家族归属不确定。
4. 仿真在 GS/TLS 访问处停止，仅完成 CRT 初始化与 .fptable 保护属性切换的观测。
5. 未观测到持久化/注入/网络行为；相关字段留空，不代表样本不具备这些能力。

## 证据索引

<details>
<summary>展开 9 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | SHA256 c1150299…0bbd / MD5 7127d317…b005d0 |
| `ev-000011` | 字符串提取 | ASCII/UTF16 字符串抽取，命中字符表与 flag 候选串 |
| `ev-000014` | 密码学常量识别 | TEA/XTEA delta 0x9E3779B9 @ off 0x26e49 |
| `ev-000015` | decompile.function | FUN_1800749f0：TLS 回调内的四组滚动解密循环 |
| `ev-000016` | decompile.function | FUN_18007719c：DllMain 的跳转表分派与反篡改比较 |
| `ev-000021` | 字符串提取 | 长 base64url 数据块与 5 条随机化配置路径 |
| `ev-000022` | decompile.function | FUN_180047a5a：Rust OpenOptions 风格 CreateFileW 封装 |
| `ev-000023` | evidence.record | 动态沙箱投放时间线：未捕获新进程、无样本网络、遥测无变更 |
| `ev-000024` | evidence.record | 38 段 base64url 数据块解码与熵统计 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
