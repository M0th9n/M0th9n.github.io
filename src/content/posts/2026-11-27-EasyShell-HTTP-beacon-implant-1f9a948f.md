---
title: "恶意样本分析：EasyShell HTTP beacon implant（ELF · elf · 1f9a948f）"
published: 2026-11-27
draft: false
description: "恶意（置信度中）：EasyShell HTTP beacon implant · backdoor/rat/implant · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["EasyShell","backdoor","rat","implant","ELF"]
family: "EasyShell"
behaviors: ["backdoor","rat","implant"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "动态沙箱分析（Linux 样本）+ 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **EasyShell HTTP beacon implant**（存疑） · 置信度 **中**
> 
> 别名：ES beacon、easyshell-http-beacon-implant
> 
> 静态证据与运行观测一致：样本为静态链接、去符号的 32 位 ARM Linux ELF，内嵌完整 HTTP 远控信标实现（crates/easyshell-http-beacon-implant/src/http_runtime.rs 以及 impl-core 下的 download_xfer/upload_worker/execute_gate/plugin_exec/socks_tunnel/delete_self 等模块），内嵌明文 C2 地址 hxxps://192[.]3[.]31[.]148:8443 与信标路径 /api/v2/sync；运行时观测到线程名伪装为 [kworker/2:0]、读取 /etc/passwd、并向 192[.]3[.]31[.]148:8443 发起 TCP connect（被网络隔离阻断为 ENETUNREACH）。具备交互式 shell、文件传输、SOCKS5 隧道、自删除等远控能力，判定为恶意远控植入体。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **EasyShell HTTP beacon implant** · 别名 ES beacon、easyshell-http-beacon-implant · _存疑_ |
| 置信度 | **中** |
| 行为类 | backdoor · rat · implant |
| 难度 | medium |
| 首次出现 | 2026-11-25 11:35:15 |
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/1f9a948f9b45c78885b8a3c8b968ced66c10d8852c48dd115094d5a4ffae8d16/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="34" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">回连内置HTTPS C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<rect x="586" y="23" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="38" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="84" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="84" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">伪装内核工作线程</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.004</text>
<rect x="586" y="73" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="88" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">JSON信标轮询上线</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">开交互式Shell</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">上传下载与自删除</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `1f9a948f9b45c78885b8a3c8b968ced66c10d8852c48dd115094d5a4ffae8d16` |
| MD5 | _未记录_ |
| 大小 | 3,351,856 字节（3.2 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据；其中 **6** 条静态可得、**4** 条经动态分析取得。

### 1. 回连内置HTTPS C2

`T1071.001` · 置信度 **高** · 动态

启动后解析内嵌 URL hxxps://192[.]3[.]31[.]148:8443，并直接对 8443/TCP 发起连接；本次运行被隔离网络阻断，返回 ENETUNREACH，未形成会话。

> **证据**：C2 字面量位于文件偏移 0x25A5F1；系统调用跟踪 connect(fd, {AF_INET, htons(8443), 192.3.31[.]148}) = -1 ENETUNREACH
> 
> **来源**：`ref:bf8282145d` · `ref:97c9c86beb`

### 2. 伪装内核工作线程

`T1036.004` · 置信度 **高** · 动态

进程调用 prctl(PR_SET_NAME, "[kworker/2:0]") 把自身线程名改成内核工作队列样式；二进制内还预置 [kworker/0:0] 至 [kworker/u9:0]、[migration/0]、[rcu_sched]、[watchdog/0] 等候选名用于对抗进程排查。

> **证据**：系统调用跟踪 prctl(PR_SET_NAME, "[kworker/2:0]") = 0；名称表位于文件偏移 0x2834E8
> 
> **来源**：`ref:97c9c86beb` · `ref:8c48886788`

### 3. JSON信标轮询上线

`T1071.001` · 置信度 **高** · 静态

通过 /api/v2/sync 发送 JSON 信封（requestHeaders/responseHeaders 与 actionKey、payloadKey、clientIdKey、timestampKey、codeKey、messageKey、dataKey、itemsKey），以 codeOk/messageOk 判读结果，并带首包超时、uplink 工作线程停止、200ms 基准加抖动的快轮询与慢轮询切换逻辑。

> **证据**：0x24CB40 处 JSON 模板与 bodyKey/jsonWrap 字段；0x258A30 处 beacon first POST timeout / beacon uplink worker stopped；0x24FA57 处快轮询与抖动说明；0x259C20 处 /api/v2/sync
> 
> **来源**：`ref:cd0249f58b` · `ref:aeb304cbaa`

### 4. 开交互式Shell

`T1059.004` · 置信度 **高** · 静态

内置交互式 shell 与 PTY 管理：调用 /bin/bash 与 /bin/sh，读取 ~/.bashrc，导出 LANG/LC_CTYPE，并设置 bracketed-paste、忽略 grep/egrep/fgrep 别名；支持 interactive-N 会话 ID 复用、窗口尺寸调整，另含 Windows ConPTY 分支提示。

> **证据**：0x2827DD 起 /bin/bash、/bin/sh、interactive-1..4、interactive session not found；0x24F132-0x24F1A5 处 pty reader/writer、dup stdin/stdout；0x2832A0 处环境变量 ES_SHELL_BATCH_MS
> 
> **来源**：`ref:cd0249f58b` · `ref:8c48886788`

### 5. 上传下载与自删除

`T1105` · 置信度 **高** · 静态

包含下载传输器（续传偏移、seek、注册与失败提示）、上传工作线程与分块重组、以及定时自删除流程（self-delete schedule、success (self)），并支持远端下发 delete-self 动作。

> **证据**：0x24F4E9 download_xfer.rs、0x24F596 upload_worker.rs、0x24F955 self-delete schedule、0x24F0C5 delete_self.rs、0x28254A delete-self-1
> 
> **来源**：`ref:8c48886788` · `ref:cd0249f58b`

### 6. 架设Socks5隧道

`T1090` · 置信度 **高** · 静态

实现 SOCKS5 正向/反向隧道与多路复用：CONNECT、BIND、UDP ASSOCIATE、0.0.0[.]0 监听、hop-relay 帧解析、并发会话上限，并以 es-socks- 前缀命名会话。

> **证据**：0x24F2D9 socks_tunnel/mod.rs、0x24F302 backward_listen.rs；0x282C16 处 CONNECT/BIND/FORWARD 与 too many concurrent tunnel sessions；0x282E14 处 hop-relay 帧字段
> 
> **来源**：`ref:8c48886788` · `ref:cd0249f58b`

### 7. 探测虚拟化环境

`T1497.001` · 置信度 **高** · 动态

读取 /sys/class/dmi/id/product_name、sys_vendor、board_vendor、/proc/xen 与 SYSTEMD_VIRTUALIZATION，匹配 vmware/virtualbox/kvm/xen/virtualbochs/parallels/hyper-v/bhyve/proxmox 等字样以识别分析环境；运行期还读取了 /etc/passwd。

> **证据**：0x282430 处 DMI 路径与虚拟化厂商名单；系统调用跟踪 openat("/etc/passwd") 后读取 1024+507 字节
> 
> **来源**：`ref:8c48886788` · `ref:97c9c86beb`

### 8. XOR混淆字符串

`T1027` · 置信度 **高** · 静态

部分运行时字符串以单字节 0x5A 异或存储并带 !ES/7/SBOX/ 段标记，例如 "?75,?z<;36?>" 解码为 "emove failed"（remove failed）、"<56>?(z 3*z" 解码为 "failed ..."，用于隐藏失败路径与提示文本。

> **证据**：0x25A7A0 附近 !ES/7/SBOX/ 段；0x28254A、0x28332C 处 0x5A 异或串（?75,?z<;36?> 解出 emove failed）
> 
> **来源**：`ref:68d9fb9765` · `ref:bf8282145d`

### 9. 伪装Chrome浏览器UA

`T1036` · 置信度 **高** · 静态

HTTP 信标使用伪造的 Windows Chrome/131 User-Agent，并附带 zh-CN 语言偏好与 text/html、application/xhtml+xml 等浏览器 Accept 头，使请求混入正常 Web 流量。

> **证据**：0x2834E8 处 Chrome/131 UA（!ES/9/UAGT/ 段）；0x259BB0 处 zh-CN,zh;q=0.9 与 Accept 头表
> 
> **来源**：`ref:aeb304cbaa` · `ref:8c48886788`

### 10. 读取passwd枚举用户

`T1087.001` · 置信度 **高** · 动态

运行期读取 /etc/passwd 解析本机账户信息，并配合 /proc/meminfo、/proc/uptime、sysinfo 与本机架构信息采集主机指纹。

> **证据**：系统调用跟踪 openat("/etc/passwd", O_RDONLY) 后连续 read 1024 与 507 字节；样本内 0x2DFC4C 处 /etc/passwd、0x2D5EB5 处 /proc 采集项
> 
> **来源**：`ref:97c9c86beb` · `ref:3f22c0e668`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://192[.]3[.]31[.]148:8443` | 8443 | c2 | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `192[.]3[.]31[.]148` | 是 | 静态 |
| `c2_port` | `8443` | 是 | 静态 |
| `c2_uri` | `/api/v2/sync` | 是 | 静态 |
| `beacon_channel` | `es-beacon-drain (上传线程 es-beacon-uplink)` | 否 | 静态 |
| `client_token` | `LY6nDGIwrDlZZrvHtRseg+IWBrJuvbT6LFHEUM7I3lo=` | 否 | 静态 |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0[.]0 Safari/537.36` | 否 | 静态 |
| `json_envelope` | `actionKey/payloadKey/clientIdKey/timestampKey/codeKey/messageKey/dataKey/itemsKey` | 否 | 静态 |
| `encryption_algo` | `HTTPS(rustls) + 内置 AES 实现 + base64 封装` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得判定为勒索软件或挖矿程序：未发现文件加密、赎金字样、矿池地址或钱包地址，其核心是 HTTP 远控信标与隧道能力。
- 不得声称 C2 会话已建立或已成功外联：本次运行仅有 connect 尝试并返回 ENETUNREACH，无请求/响应会话，C2 恢复度只能标注为静态。
- 不得声称存在蠕虫式扫描或弱口令爆破：二进制内未见扫描器或口令字典逻辑，网络行为仅见单条 8443/TCP 连接尝试。
- 不得声称其写入了持久化（cron、systemd 服务、rc 脚本）：相关字符串仅来自环境变量与 shell 初始化，本次分析未观测到持久化落地动作。
- 家族名仅为依据内置 crate 路径与命名特征给出的候选，缺少厂商引擎与公开报告交叉印证，不应作为确定归属对外断言。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析（Linux 样本）+ 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本为 ARM32 静态 ELF，运行通过用户态指令级仿真在隔离实例中完成；网络命名空间无出口，C2 仅出现 connect→ENETUNREACH，未取得任何 C2 会话或指令流，故 c2 的 recoverability 标记为 static 且 pending_dynamic_verify=true。
2. 系统调用跟踪在 20 秒超时处截断（约 900 条调用），未覆盖完整信标周期；反虚拟机 DMI 读取在动态侧未直接命中，仅由静态字符串与路径证实。
3. 函数边界与交叉引用受去符号静态链接 Rust 二进制影响（.text 约 2.4MB），未做全量反编译，行为判定基于内嵌模块路径、字符串、配置槽位与运行期系统调用观测。
4. 未获取厂商引擎命名、公开沙箱报告或同源样本，家族归属为中等置信度的候选名，若后续出现官方命名需重新校准。
5. C2 令牌（32 字节 base64）与通道名的具体用途（认证、加密或会话标识）未在运行时验证。

## 证据索引

<details>
<summary>展开 4 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | ELF 结构解析 | ELF32 ARM EXEC、无 interp、无动态依赖、无符号、入口 rva 0xE24D |
| `ev-000006` | 字符串提取 | 抽取 2143 条 ASCII 字符串，含 Rust crate 路径与 HTTP 信标字样 |
| `ev-000007` | emu.qemu | 隔离用户态仿真执行 15 秒超时且无输出（常驻信标循环） |
| `ev-000008` | dyn.trace.strace | 系统调用跟踪：prctl 改名 [kworker/2:0]、读取 /etc/passwd、connect 192.3.31[.]148:8443 返回 ENETUNREACH |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
