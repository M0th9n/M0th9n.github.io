---
title: "恶意样本分析：Winos/ValleyRAT（银狐系）候选（PE · exe · fc5b616b）"
listTitle: "Winos/ValleyRAT（银狐系）候选 · fc5b616b"
published: 2026-12-02
draft: false
description: "恶意（置信度低）：Winos/ValleyRAT（银狐系）候选 · rat/backdoor/injector · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["Winos/ValleyRAT（银狐系）候选", "rat", "backdoor", "injector", "PE"]
family: "Winos/ValleyRAT（银狐系）候选"
behaviors: ["rat", "backdoor", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Winos/ValleyRAT（银狐系）候选**（存疑） · 置信度 **低**
> 
> 别名：Winos 4.0、ValleyRAT、Silver Fox、银狐
> 
> 样本为 64 位 Windows 远控植入体：.rdata 内置一张经逐字符自定义加密的字符串表，解出固定 IP 型 C2、伪装成 RuntimeBroker.exe 的驻留路径、全局互斥体、UAC 静默提权 moniker、Defender 排除命令、AMSI 绕过与 ntdll 注入 API 名单、多个伪装成系统维护的计划任务名，以及成套的反虚拟机检查名单。解密函数与字符串表均由本机反编译/仿真复现，动态沙箱中进程被成功引爆并取得内存镜像，故为高置信度恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Winos/ValleyRAT（银狐系）候选** · 别名 Winos 4.0、ValleyRAT、Silver Fox、银狐 · _存疑_ |
| 置信度 | **低** |
| 行为类 | rat · backdoor · injector |
| 难度 | hard |
| 首次出现 | 2026-12-01 08:36:10 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内置字符串表</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">回连固定IP的C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪装系统文件驻留</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">全局互斥体防多开</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1480</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">运行即自终止</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691` |
| MD5 | _未记录_ |
| 大小 | 533,504 字节（521.0 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `7f972135e4ef2afd8f6b7ede6e0f3f09` |
| TLSH | `T1DFB46BA3939213FCC1A6C374C015362CF6B23F955629469A929AF7210F376886F7EF14` |
| 编译时间 | 2026-07-27 00:04:08 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 7.73（`.pdata`） · **高熵** |
| PDB 路径 | _未记录_ |

## 行为分析

共 **12** 条行为，每条都挂了证据；其中 **10** 条静态可得、**2** 条经动态分析取得。

### 1. 解密内置字符串表

`T1027` · 置信度 **高** · 静态

启动后由 FUN_140018fb0（宽字符）/FUN_140019b50（窄字符）循环调用 FUN_140019050，对 .rdata 中 RVA 0x2d2c4 起始的字符串表逐字节还原，解出 C2、路径、互斥体、协议与 API 名单。该变换对输入字节为 GF(2) 线性，等价于先按位循环右移 (i%7)+1 位再 XOR 密钥 (0xd0+13*i)。

> **证据**：FUN_140018fb0 @RVA 0x18fb0 -> FUN_140019050 @RVA 0x19050；字符串表 RVA 0x2d2c4；Python/unicorn 复算一致
> 
> **来源**：`ref:23542baf18` · `ref:5aed07f767` · `ref:672b25f1d4`

### 2. 回连固定IP的C2

`T1095` · 置信度 **中** · 静态

通过动态解析的 ws2_32.dll 导入（getaddrinfo/socket/connect/send/recv/select/ioctlsocket）向 145.63.134[.]94 的 406 或 408 端口建立原始 TCP 长连接，并保留 System[.]duckdns[.]org 动态域名通道；上线后使用 task;/task_id;/checkserver; 等文本字段收发任务。

> **证据**：解密字符串 RVA 0x2d32a=145.63.134[.]94、0x2d346=406、0x2d34a=408、0x2e05c=System、0x2e06a=.duckdns[.]org；ws2_32 导入名单 RVA 0x2e2e8 起
> 
> **来源**：`ref:672b25f1d4` · `ref:0671690be9`

### 3. 伪装系统文件驻留

`T1036.005` · 置信度 **中** · 静态

将自身副本部署为 C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe，并创建 C:\ProgramData\Microsoft\Windows 目录，使用系统组件同名文件降低告警；随后可能以该路径重新启动自身。

> **证据**：解密字符串 RVA 0x2d2c4=C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe；Defender 排除命令同样引用这两个目录
> 
> **来源**：`ref:672b25f1d4`

### 4. 全局互斥体防多开

`T1480` · 置信度 **中** · 静态

调用 CreateMutexA 创建 Global\RuntimeBrokerAds 全局互斥体，保证单实例运行并作为感染标记。

> **证据**：窄字符解密 RVA 0x2e088=Global\RuntimeBrokerAds；KERNEL32!CreateMutexA 在导入表
> 
> **来源**：`ref:672b25f1d4` · `ref:0671690be9`

### 5. UAC静默提权

`T1548.002` · 置信度 **中** · 静态

利用 ole32!CoGetObject 以 "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"（CMSTPLUA 提权 moniker）尝试在无提示情况下取得管理员权限。

> **证据**：UTF-16 字符串 RVA 0x2e154=Elevation:Administrator!new:、0x2e18e={3E5FC7F9-...}；ole32!CoGetObject 动态导入
> 
> **来源**：`ref:672b25f1d4`

### 6. 关闭Defender防护

`T1562.001` · 置信度 **高** · 静态

落地后执行 PowerShell 命令调用 Add-MpPreference 将 C:\ProgramData\Windows\Microsoft 与 C:\ProgramData\Microsoft\Windows 加入 Defender 排除路径，并执行 gpupdate /force 刷新策略。

> **证据**：窄字符解密 RVA 0x2d859=powershell -Command "Add-MpPreference -ExclusionPath ..." && gpupdate /force
> 
> **来源**：`ref:672b25f1d4`

### 7. AMSI绕过

`T1562.001` · 置信度 **中** · 静态

加载 amsi.dll 并解析 AmsiOpenSession 地址，对 AMSI 会话进行内存补丁以规避脚本内容扫描。

> **证据**：解密字符串 RVA 0x2cb24/0x2dd24=amsi.dll、RVA 0x2dd36=AmsiOpenSession
> 
> **来源**：`ref:672b25f1d4`

### 8. 注入系统进程

`T1055` · 置信度 **中** · 静态

解析 ntdll 的 NtAllocateVirtualMemory/NtWriteVirtualMemory/NtCreateThreadEx/NtQueryInformationProcess 实现远程注入，申请 SeDebugPrivilege、SeAssignPrimaryTokenPrivilege、SeIncreaseQuotaPrivilege，并以 winlogon、smartscreen 等系统进程为候选目标；代码中还包含 MZ/e_lfanew/PE\0\0 校验与节表解析的手动 PE 映射逻辑。

> **证据**：ntdll API 字符串 RVA 0x2e1fc-0x2e2c2；winlogon/smartscreen RVA 0x2dc20/0x2dc32；PE 头解析 @RVA 0x5faa（cmp dword ptr [rax],0x4550）
> 
> **来源**：`ref:672b25f1d4` · `ref:9c938cad85`

### 9. 计划任务持久化

`T1053.005` · 置信度 **中** · 静态

注册伪装成系统维护的计划任务（SvcRestartTaskWindowsLogins、ProgramDataUpdate、ScheduledDef、MicrosoftUpdaterMachineCore），使用 BootTrigger/TimeRepetition 触发，任务描述伪装为 "Updates compatibility database"、"Handles restoring settings from the cloud" 等。

> **证据**：解密字符串 RVA 0x2dd4c-0x2df9a：任务名/描述/BootTrigger/TimeRepetition
> 
> **来源**：`ref:672b25f1d4`

### 10. 反虚拟机检查

`T1497.001` · 置信度 **高** · 静态

枚举 VBox/QEMU/VMware/Parallels/Xen 的驱动文件名（VBoxMouse.sys、qemupci.sys、vmci.sys、prl_*.sys、xen.sys 等）、设备对象（\\.\VBoxMiniRdrDN、\\.\HGFS、\\.\prl_usb_mouse）、CPUID 厂商串（KVMKVMKVM/VMwareVMware/XenVMMXenVMM/VBoxVBoxVBox）、CPU 型号与显卡适配器名，命中即退出；并调用 RtlSetProcessIsCritical 提升进程存活优先级。

> **证据**：字符串表 RVA 0x2d3ad-0x2d6c1；静态反调试识别命中 rdtsc/cpuid/int 2Dh
> 
> **来源**：`ref:672b25f1d4` · `ref:b1272492b2`

### 11. 运行即自终止

`T1497.001` · 置信度 **高** · 动态

动态沙箱中样本进程被创建（pid 6852，父进程 powershell.exe）后很快消失：时间线记录 gone=true，取到的 t0 早期内存镜像 8,541,500 字节中检索不到 145.63.134[.]94、duckdns、RuntimeBroker 等明文配置，说明反分析检查在解出配置前即终止了执行。

> **证据**：动态沙箱时间线 pid 6852 first_seen->gone；early.t0.dmp 8.5MB 中无 C2/路径字符串
> 
> **来源**：`ref:2e8750b91e` · `ref:572b1b9f91`

### 12. 未观测到C2外联

`T1497.001` · 置信度 **中** · 动态

样本运行窗口内动态沙箱网络监控日志（约 29KB）未记录该 pid 的任何 TCP/UDP 连接，也没有对 145.63.134[.]94 或 duckdns 的 DNS 查询；同时运行前后遥测对比显示 Run 键、服务、计划任务、Defender 配置均无样本相关变化，未观测到实际外联与持久化落地。

> **证据**：网络分流日志无 6852/145.63/duckdns 命中；运行前后遥测的 run_keys/defender 一致
> 
> **来源**：`ref:572b1b9f91` · `ref:75b90cd8cd`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `145[.]63[.]134[.]94` | 406 | c2 | 静态 | ⏳ 未观测 |
| tcp | `145[.]63[.]134[.]94` | 408 | c2 | 静态 | ⏳ 未观测 |
| dns | `system[.]duckdns[.]org` | - | c2 | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `Global\RuntimeBrokerAds`（高置信）

**落地路径**

- `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe`（高置信）
- `%ProgramData%\Microsoft\Windows`（高置信）
- `C:\Windows\System32\cmd.exe`（高置信）

**注册表**

- `HKCU\Software\WinRAR\Libs`（高置信）
- `HKCU\Software\Microsoft\EventSystem`（高置信）

**计划任务**

- `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`（高置信）
- `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`（高置信）
- `\Microsoft\Windows\EDP\ScheduledDef`（高置信）
- `\Microsoft\Location\MicrosoftUpdaterMachineCore`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `145.63.134[.]94` | 是 | 静态 |
| `c2_port` | `406,408` | 是 | 静态 |
| `c2_domain` | `system[.]duckdns[.]org（由 "System" 与 ".duckdns[.]org" 两段字符串拼接，拼接方式未动态验证）` | 否 | 静态 |
| `install_path` | `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe` | 是 | 静态 |
| `mutex` | `Global\RuntimeBrokerAds` | 是 | 静态 |
| `agent_id` | `6148190542` | 否 | 静态 |
| `version` | `1.0.0` | 否 | 静态 |
| `protocol_tokens` | `task;/task_id;/createtask;/type;/version;/param;/update;/task_done;/closetask;/checkserver;/getinfo;/info;/ping;/pong` | 是 | 静态 |
| `encryption_algo` | `内置字符串表自定义逐字节加密：plaintext = ROR(cipher,(i%7)+1) XOR ((0xd0+13*i)&0xff)；通信协议加密未确认` | 否 | 静态 |
| `uac_bypass` | `Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7} (CoGetObject/CMSTPLUA)` | 否 | 静态 |
| `defender_exclusion` | `powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'" && gpupdate /force` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `145[.]63[.]134[.]94`、`system[.]duckdns[.]org`（端口 406, 408）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `%ProgramData%\Windows\Microsoft\RuntimeBroker.exe`、`%ProgramData%\Microsoft\Windows`、`C:\Windows\System32\cmd.exe` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 注册表 `HKCU\Software\WinRAR\Libs`、`HKCU\Software\Microsoft\EventSystem`；计划任务 `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`、`\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `Global\RuntimeBrokerAds` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言样本已成功连接 145.63.134[.]94 或 system[.]duckdns[.]org：沙箱内未观测到任何该样本发起的连接或 DNS 查询，C2 仅为静态解密结果。
- 不能断言已创建计划任务、服务或 Defender 排除项：遥测中未出现样本触发的相关事件，Defender 防护关闭属于沙箱基线配置。
- 不能断言其具备勒索或凭据窃取能力：未发现文件加密、浏览器凭据读取或钱包相关代码/字符串证据。
- 不能断言 DuckDNS 主机名的确切拼写：仅分别解出 "System" 与 ".duckdns[.]org" 两段字符串，拼接与使用方式未经动态验证。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 动态沙箱中样本进程创建后很快消失，网络监控 未捕获到 145.63.134[.]94 或 duckdns 的连接/查询；C2 与端口均为静态解密结果，标 pending_dynamic_verify。
2. 遥测未发现样本触发的注册表、服务、计划任务与 Defender 变更（Defender 实时防护关闭为沙箱基线），持久化行为由字符串与代码推断。
3. 主逻辑位于无名可执行节且经指令级混淆/垃圾字节插入，未完整反编译；注入与手动 PE 映射结论基于 API 字符串、PE 头解析代码与特权字符串，未动态验证。
4. 家族命名缺少厂商/YARA 交叉确认，仅按任务型远控候选给出并标记不确定。
5. 端口 406/408 来自独立解密字符串，实际使用哪一个未动态证实；注册表项根键（HKCU/HKLM）由字符串推断。

## 证据索引

<details>
<summary>展开 12 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | sha256=fc5b616b...；md5=93a3b8b45fe89e194a3add0e1e88577e；imphash=7f972135e4ef2afd8f6b7ede6e0f3f09 |
| `ev-000003` | scan.rich | Rich header 7 条 MSVC 工具链记录，确认为 MSVC 编译 |
| `ev-000011` | 字符串提取 | 仅 481 条 ASCII 字符串，主体为代码噪声，提示字符串被加密 |
| `ev-000012` | decompile.ghidra | FUN_140001110 解密字符串到 TLS 槽并返回指针 |
| `ev-000014` | decompile.ghidra | FUN_140018fb0 以 0x33 长度循环调用 FUN_140019050 解密宽字符 |
| `ev-000015` | decompile.ghidra | FUN_140019050 逐字节线性变换（ROR+XOR 密钥） |
| `ev-000019` | decompile.ghidra | FUN_140019b50 窄字符解密，长度 4 |
| `ev-000020` | decompile.ghidra | FUN_14001a220 窄字符解密，长度 0xb（ws2_32.dll 等） |
| `ev-000021` | evidence.record | 自写解密器复现算法并批量解出 C2/路径/互斥体/任务/API 名单（自述证据） |
| `ev-000022` | evidence.record | 读取沙箱 watch 产物：进程创建、8.5MB 内存转储、网络监控 无连接、遥测无变更（自述证据） |
| `telemetry:fc5b616b` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 104 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 22 条 |
| `etw:fc5b616b:6852` | 进程事件监控 | 短命进程事件：fc5b616b0a71c5a5ad9b87dc21630790661697a0af758b7e2e0f4896f52e9691.exe（pid 6852；MD5=93A3B8B45FE89E194A3ADD0E1E88577E,SHA256=FC5B616B0A71C5A5AD9B87DC21630790661697A0AF758B7E2E0F4896F52E9691,IMPHASH=7F972135E4EF2AFD8F6B7EDE6E0F3F09） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
