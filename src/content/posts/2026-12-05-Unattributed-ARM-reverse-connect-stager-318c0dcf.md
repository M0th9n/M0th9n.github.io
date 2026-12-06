---
title: "恶意样本分析：Unattributed ARM reverse-connect stager（ELF · elf · 318c0dcf）"
listTitle: "backdoor/implant · 318c0dcf"
published: 2026-12-05
draft: false
description: "恶意（置信度低）：Unattributed ARM reverse-connect stager · backdoor/implant · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["backdoor", "implant", "ELF"]
behaviors: ["backdoor", "implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed ARM reverse-connect stager**（存疑） · 置信度 **低**
> 
> 别名：ARM socketcall reverse-shell shellcode、ARM OABI reverse-connect stager
> 
> 样本是一个仅 480 字节的 ARM 32 位 ELF，入口即执行 socket/connect 回连硬编码公网地址 58.227.227[.]64:27900，随后进入 recv 循环并把收到的数据写到标准输出。动态执行中直接观测到 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)、connect(58.227.227[.]64:27900) 与 recvfrom(300, MSG_WAITALL) 系统调用；因分析网络被隔离，connect 返回 ENETUNREACH、recvfrom 返回 ENOTCONN。主动回连的代码路径与系统调用序列已构成明确的恶意后门/植入体行为，故判定 malicious。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed ARM reverse-connect stager** · 别名 ARM socketcall reverse-shell shellcode、ARM OABI reverse-connect stager · _存疑_ |
| 置信度 | **低** |
| 行为类 | backdoor · implant |
| 难度 | easy |
| 首次出现 | 2026-12-03 10:52:38 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/318c0dcfd997f9a5149df6fdcb75f24dd4a6dd9247b4befb44be55d989306dd9/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">建立TCP回连</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">循环接收远端数据</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">硬编码C2端点</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">直调内核系统调用</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">数据写入标准输出</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `318c0dcfd997f9a5149df6fdcb75f24dd4a6dd9247b4befb44be55d989306dd9` |
| MD5 | _未记录_ |
| 大小 | 480 字节 |
| 类型 | ELF · `elf` |
| TLSH | `T1B1F020F85BC45E67E9F421BDD46D43712702CB55D55BF797D01444180C03064AF5E690` |

## 行为分析

共 **6** 条行为，每条都挂了证据；其中 **4** 条静态可得、**2** 条经动态分析取得。

### 1. 建立TCP回连

`T1095` · 置信度 **高** · 动态

入口创建 AF_INET/SOCK_STREAM/IPPROTO_TCP 套接字，并立即连接硬编码地址 58.227.227[.]64:27900。动态执行观测到 socket 返回 fd=3、connect 指向该地址；因网络隔离 connect 返回 ENETUNREACH。

> **证据**：0x10054 socketcall(1) 建 socket；0x10084 socketcall(3) 连接 0x100F0 处 sockaddr_in；动态事件 socket/connect 指向 58.227.227[.]64:27900
> 
> **来源**：`ev-000011` · `ev-000012` · `ref:aeb5de04ba`

### 2. 循环接收远端数据

`T1105` · 置信度 **高** · 动态

连接后以 recv 循环读取最多 300 字节（flags=0x100，MSG_WAITALL），每次把累计长度加入 r5，收到 EOF 或错误时跳转到退出分支。动态执行观测到 recvfrom(fd=3, buf, 300, MSG_WAITALL)，因未建立连接返回 ENOTCONN。

> **证据**：0x1009c-0x100dc recv 循环（push 4 参数、socketcall(0xa)、add r5,r5,r0、cmp r0,#0、ble 退出）；动态事件 recvfrom(3, ..., 300, MSG_WAITALL) = ENOTCONN
> 
> **来源**：`ref:8071a24311` · `ref:a72a906f51`

### 3. 硬编码C2端点

`T1095` · 置信度 **高** · 静态

在文件偏移 0xF0（RVA 0xF0，VA 0x100F0）内嵌 sockaddr_in：sin_family=AF_INET(0x0002)、sin_port=0x6CFC(27900)、sin_addr=58.227.227[.]64；0x10078 处 add r1, pc, #0x70 精确指向该结构。

> **证据**：偏移 0xF0 字节 02 00 6c fc 3a e3 e3 40；0x10078 add r1,pc,#0x70；动态 connect 目标与静态解析一致
> 
> **来源**：`ref:a0620cc219` · `ref:e3c452db56`

### 4. 直调内核系统调用

`T1106` · 置信度 **高** · 静态

不依赖 libc 或动态导入，全部通过 ARM 陷指令完成：svc #0x900066（低 24 位 0x66=102，旧 ABI socketcall）、svc #0x900004（write，syscall 4）、mov r7,#1 + svc #0（exit）。

> **证据**：0x1006C/0x1008C/0x100B8 为 ef900066；0x100D8 为 ef900004；0x100E8-0x100EC 为 mov r7,#1; svc #0
> 
> **来源**：`ref:a72a906f51` · `ref:aeb5de04ba`

### 5. 数据写入标准输出

`T1105` · 置信度 **高** · 静态

把 recv 缓冲区中的远端数据以 write(1, buf, n) 写到标准输出（fd=1），自身不落盘、不执行；该分支仅在成功收到数据后触发。

> **证据**：0x100CC-0x100DC mov r2,r0; mov r0,#1; mov r1,r4; svc #0x900004; b 0x1009c（写 stdout 后回到接收循环）
> 
> **来源**：`ref:a72a906f51`

### 6. 无导入极简ELF

`T1027` · 置信度 **高** · 静态

文件 480 字节，单一 R-X LOAD 段（filesz/memsz=248），无 PT_INTERP、无 DT_NEEDED、无符号表、无动态导入；仅含 .text（164 字节）与 .ARM.attributes/.shstrtab，属于可直接作为载荷投放的裸 shellcode 载体。

> **证据**：ELF32 ARM EXEC，entry=0x10054，1 个 LOAD，import_count=0，symbol_count=0；字符串仅 aeabi/Cortex-A5/.shstrtab/.text/.ARM.attributes
> 
> **来源**：`ref:e3c452db56` · `ref:28a42942fb` · `ref:cb3fff4eca` · `ev-000001`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `58[.]227[.]227[.]64:27900` | 27900 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `58[.]227[.]227[.]64` | 是 | 静态 |
| `c2_port` | `27900` | 是 | 静态 |
| `protocol` | `raw TCP (ARM OABI socketcall)` | 是 | 静态 |
| `recv_buffer_size` | `300` | 否 | 静态 |
| `output` | `stdout` | 否 | 静态 |
| `encryption_algo` | `none` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `58[.]227[.]227[.]64:27900`（端口 27900）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要把它当作 downloader/dropper：代码没有把接收内容落盘或执行第二阶段，只是写标准输出，属于回连植入/投递通道而非完整下载执行器。
- 不要报 stealer/ransomware：样本没有任何文件系统、凭据或加密相关调用，仅有 socket/connect/recv/write/exit。
- 不要断言 C2 已成功通信：隔离网络下 connect 返回 ENETUNREACH、recvfrom 返回 ENOTCONN，未建立会话、未收到任何远端数据。
- 不要归因到 Mirai 等已知家族：该样本使用旧 ABI socketcall，且无任何家族字符串、配置或签名证据。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. C2 仅观测到 connect 尝试并返回 ENETUNREACH，没有建立会话或收到响应，按规则 C2 与配置标为 static + pending_dynamic_verify。
2. 把接收数据写到 stdout 的成功分支未在动态中触发（无对端、无数据），该行为由反汇编确认。
3. 样本无字符串、配置、签名或家族常量，家族归因不确定，只能给出描述性候选名。
4. 样本为 ARM 架构，动态分析经用户态指令仿真执行（真实内核系统调用），并非原生 ARM 硬件/固件环境。
5. 未观测到文件落盘、持久化、提权或横向移动行为；本样本看起来只是回连通道/载荷载体。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:e3c452db56` | ELF 结构解析 | ELF32 ARM EXEC，entry 0x10054，单 LOAD(R-X)，无 interp/needed/symbols |
| `ref:28a42942fb` | elf.sections | .text RVA 0x54 大小 164，.ARM.attributes、.shstrtab；无其他节 |
| `ref:cb3fff4eca` | elf.imports | 无 PT_INTERP、无 DT_NEEDED、import_count=0 |
| `ref:7cd9e6b2b5` | 哈希与指纹 | md5 c0aed2dea90ba7d471f998b3fa994748 / sha256 318c0dcf...；size=480 |
| `ev-000001` | 字符串提取 | 仅 5 条 ASCII 字符串：aeabi、Cortex-A5、.shstrtab、.text、.ARM.attributes；无 flag/URL |
| `ref:aeb5de04ba` | disasm.function | 入口 0x10054 起 42 条指令：socketcall 建 socket/connect、recv 循环、write、exit |
| `ref:a72a906f51` | disasm.bytes | 以 base 0x10054 反汇编 160 字节 .text，确认 svc #0x900066/0x900004/0 与分支目标 |
| `ref:b1a04d12d0` | cfg.function | 3 个基本块：0x54-0xC7 主流程、0xCC-0xDB 写 stdout、0xE0-0xF7 退出；无 call |
| `ref:a0620cc219` | addr.translate | 文件偏移 0xF0 => RVA 0xF0 => VA 0x100F0，位于 LOAD 段，即内嵌 sockaddr_in |
| `ev-000002` | emu.qemu | ARM 用户态执行 exit=0，无 stdout/stderr，网络隔离 |
| `ev-000011` | dyn.trace.strace | 动态事件 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3 |
| `ev-000012` | dyn.trace.strace | 动态事件 connect(3, {AF_INET, htons(27900), 58.227.227[.]64}, 16) = -1 ENETUNREACH |
| `ref:8071a24311` | dyn.trace.strace | 完整系统调用序列含 recvfrom(3, ..., 300, MSG_WAITALL)=ENOTCONN 与 exit_group(0) |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
