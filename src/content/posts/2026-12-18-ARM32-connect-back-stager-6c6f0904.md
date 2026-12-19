---
title: "恶意样本分析：ARM32 connect-back stager（ELF · elf · 6c6f0904）"
listTitle: "ARM32 connect-back stager · 6c6f0904"
published: 2026-12-18
draft: false
description: "恶意（置信度低）：ARM32 connect-back stager · backdoor · 难度 easy · 动态沙箱 + 静态反编译"
tags: ["ARM32 connect-back stager", "backdoor", "ELF"]
family: "ARM32 connect-back stager"
behaviors: ["backdoor"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ARM32 connect-back stager**（存疑） · 置信度 **低**
> 
> 样本为 480 字节 ARM32 ELF，入口 0x10054 仅包含一段网络逻辑：以 socketcall 创建 AF_INET/SOCK_STREAM 套接字，向硬编码的 183.105.117[.]16:40029 发起 TCP 连接，随后循环接收远端数据并以 write(1, buf, n) 输出到标准输出。反汇编与运行期系统调用追踪均证实其主动外联尝试，且代码中无业务、安装或用户交互所需的正当功能，判定为恶意后门类连接组件。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ARM32 connect-back stager** · _存疑_ |
| 置信度 | **低** |
| 行为类 | backdoor |
| 难度 | easy |
| 首次出现 | 2026-12-17 06:12:32 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/6c6f0904e48acb059fb3f22ef9aca61e9d48ebdaf7dda4e1dc8f3c41d6b926a0/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">创建原始TCP套接字</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">加载硬编码C2地址</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="134" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">连接硬编码C2节点</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1095</text>
<rect x="586" y="123" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="138" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">接收C2数据入栈缓冲</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">将接收内容输出到stdout</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `6c6f0904e48acb059fb3f22ef9aca61e9d48ebdaf7dda4e1dc8f3c41d6b926a0` |
| MD5 | _未记录_ |
| 大小 | 480 字节 |
| 类型 | ELF · `elf` |
| TLSH | `T182F020F85BD45E57D9F831BDD46D43712B02C755D55BF797D01440180C03064AF5E690` |

## 行为分析

共 **5** 条行为，每条都挂了证据；其中 **2** 条静态可得、**3** 条经动态分析取得。

### 1. 创建原始TCP套接字

`T1095` · 置信度 **高** · 动态

入口 0x10054 处通过旧式 socketcall（SYS_SOCKET=1）以 AF_INET、SOCK_STREAM、IPPROTO_TCP 创建 TCP 套接字，并将描述符保存在 r6。

> **证据**：0x10054-0x1006c mov r0,#1 / mov r1,sp / svc #0x900066; 动态追踪 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)=3
> 
> **来源**：`ref:6e1e349d7b` · `ev-000011`

### 2. 加载硬编码C2地址

`T1095` · 置信度 **高** · 静态

0x10078 以 PC 相对寻址加载位于 0x100f0 的 sockaddr_in 结构（AF_INET、端口 40029、地址 183.105.117[.]16），并以 16 字节长度作为 connect 参数。

> **证据**：0x10078 add r1, pc, #0x70; 0x100f0 字节 02 00 9c 5d b7 69 75 10（htons(40029), 183.105.117[.]16）
> 
> **来源**：`ref:6e1e349d7b` · `ref:750ade7fcd`

### 3. 连接硬编码C2节点

`T1095` · 置信度 **高** · 动态

0x10084-0x10098 通过 socketcall（SYS_CONNECT=3）向 183.105.117[.]16:40029 发起 TCP 连接；本次运行期间因网络隔离返回 ENETUNREACH，未完成会话。

> **证据**：0x10098 svc #0x900066; 动态追踪 connect(3, {AF_INET, htons(40029), 183.105.117[.]16}, 16) = -1 ENETUNREACH
> 
> **来源**：`ref:6e1e349d7b` · `ev-000012` · `ref:cdab2911bc`

### 4. 接收C2数据入栈缓冲

`T1071` · 置信度 **高** · 动态

0x100a0-0x100bc 循环调用 socketcall（SYS_RECV=10），以 MSG_WAITALL 标志将最多 300 字节读入栈上 0x13c 字节缓冲区，并用 r5 累加总接收长度。

> **证据**：0x100a0-0x100b0 push {r0-r3}; mov r0,#0xa; svc #0x900066; 动态追踪 recvfrom(3, buf, 300, MSG_WAITALL) = -1 ENOTCONN
> 
> **来源**：`ref:6e1e349d7b` · `ref:cdab2911bc`

### 5. 将接收内容输出到stdout

`T1105` · 置信度 **中** · 静态

0x100c0-0x100d8 在接收长度大于 0 时调用 write(1, buf, n) 将收到的数据原样写入标准输出后跳回接收循环，形成从 C2 到 stdout 的单向数据管道；接收长度 ≤0 时于 0x100e0-0x100ec 恢复栈并退出。

> **证据**：0x100cc 040090ef svc #0x900004 (write); 0x100d8 eaffffea b 0x1009c; 0x100ec 000000ef svc #0 (exit)
> 
> **来源**：`ref:6e1e349d7b`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `183.105.117[.]16` | 40029 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `183.105.117[.]16` | 是 | 静态 |
| `c2_port` | `40029` | 是 | 静态 |
| `c2_protocol` | `tcp` | 是 | 静态 |
| `c2_uri` | `tcp://183.105.117[.]16:40029` | 是 | 静态 |
| `recv_buffer_size` | `300` | 否 | 静态 |
| `recv_flags` | `MSG_WAITALL (0x100)` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `183.105.117[.]16`（端口 40029）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不宜宣称已成功建立 C2 会话或已接收、执行远端载荷——运行窗口内 connect 返回 ENETUNREACH，recv 返回 ENOTCONN。
- 不宜宣称样本具备文件落地、持久化、提权或自传播能力——代码中无 open/exec/fork/ptrace 等相应系统调用。
- 不宜断言其归属某个具体恶意家族——样本无字符串、符号与已知家族标记。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 运行环境网络隔离，connect 返回 ENETUNREACH，无法观测 C2 会话内容、下发数据或后续载荷行为。
2. C2 地址虽在运行期系统调用追踪中可见，但未形成完整请求/响应会话，按口径标记为 static 且 pending_dynamic_verify=true。
3. 样本无符号与可读字符串，且体积极小，无法可靠归属具体恶意家族，ATT&CK 技战术映射粒度有限。
4. 动态执行通过 ARM 用户态仿真完成，系统调用以旧式 socketcall ABI 呈现，与原生 ARM 内核行为等价性未逐项验证。

## 证据索引

<details>
<summary>展开 14 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:a5b9596bde` | ELF 结构解析 | ELF32 小端 ARM EXEC，480 字节，入口 0x10054，单一 R-X LOAD，无导入、无符号。 |
| `ref:6e1e349d7b` | disasm.function | 入口 0x10054 反汇编：socketcall 建套接字、加载 0x100f0 sockaddr_in、connect、循环 recv/write、退出。 |
| `ref:750ade7fcd` | disasm.bytes | 裸反汇编复核 164 字节 .text，确认 socket/connect/recv/write 系统调用序列与立即数。 |
| `ref:be29dcf972` | 字符串提取 | 仅 5 条 ASCII 字符串（aeabi、Cortex-A5、节名），无 flag、无 URL/提示串。 |
| `ref:765844283f` | 哈希与指纹 | md5=621eaac9d3ef3a4e82d80033e92069e0, sha1=4e6000024c0f2c34d7de52763d80dc3865431305, sha256 与题面一致。 |
| `ref:28ab9f0c1c` | scan.entropy | 整体熵 3.945，.text 熵 4.805，未发现加壳/加密。 |
| `ref:3f33d5474c` | elf.sections | LOAD 段 R-X；.text 164 字节，另有 .ARM.attributes 与 .shstrtab。 |
| `ref:6f48e2d790` | unpack.detect | 样本为 ELF，不适用 PE 脱壳检测，无壳特征。 |
| `ev-000002` | dyn.exec | 隔离环境无 tracer 执行 exit=0，无 stdout/stderr，无文件变更与残留进程。 |
| `ev-000003` | emu.qemu | ARM 用户态仿真执行 exit=0，无输出。 |
| `ev-000011` | dyn.trace.strace | 动态系统调用追踪观测到 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)=3。 |
| `ev-000012` | dyn.trace.strace | 动态系统调用追踪观测到 connect(3, {AF_INET, htons(40029), 183.105.117[.]16}, 16)=-1 ENETUNREACH。 |
| `ref:cdab2911bc` | dyn.trace.strace | 完整调用序列确认 socket→connect(ENETUNREACH)→recvfrom(MSG_WAITALL, ENOTCONN)→exit_group(0)。 |
| `dynamic_plan:6c6f0904` | PE 结构解析 | 纯字节预检类型 elf，建议档位 wsl_hardened，反调试分级 none |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
