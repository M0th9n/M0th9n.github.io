---
title: "恶意样本分析：SystemdMiner（ELF · elf · 595bae8d）"
published: 2026-11-20
draft: true
description: "恶意（置信度中）：SystemdMiner · backdoor/miner/dropper · 难度 hard · 纯静态分析"
tags: ["Systemd", "backdoor", "miner", "dropper", "ELF"]
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **SystemdMiner**（存疑） · 置信度 **中**
> 
> 别名：Systemd Miner、systemd-worker miner、Go-based SSH miner botnet
> 
> 静态结构与反汇编取证显示：该 x86-64 ELF 是 Go 编写的 Linux 挖矿/远控程序，具备通过 PAM 校验的 SSH 接入、systemd 服务持久化、Discord Webhook 回传、SSH 命令下发挖矿配置，并以内嵌 base64 ELF 形式携带 XMRig 矿工与另一段加密载荷。其能力指向未授权远程控制与计算资源滥用。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **SystemdMiner** · 别名 Systemd Miner、systemd-worker miner、Go-based SSH miner botnet · _存疑_ |
| 置信度 | **中** |
| 行为类 | backdoor · miner · dropper |
| 难度 | hard |
| 首次出现 | 2026-11-19 18:01:38 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/595bae8df38a54d1ed9c253a6537d3901e96fd5c99e2324e7e74f1b456d41fca/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">植入 systemd 服务</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">释放内嵌 XMRig</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496, T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">伪装 sshd 常驻</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005, T1021.004</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">PAM 校验登录</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1078, T1021.004</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">下发挖矿配置</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1021.004, T1105</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `595bae8df38a54d1ed9c253a6537d3901e96fd5c99e2324e7e74f1b456d41fca` |
| MD5 | _未记录_ |
| 大小 | 19,759,104 字节（18.8 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. 植入 systemd 服务

`T1543.002` · 置信度 **高** · 静态

将自身复制为 /bin/systemd-worker，并生成 /lib/systemd/system/systemd-worker.service（LimitNOFILE/LimitNPROC=1006500、Environment="HOME=/"、ExecStart=/bin/systemd-worker、WantedBy=multi-user.target），再执行 “service systemd-worker enable || systemctl enable systemd-worker.service” 完成开机自启。

> **证据**：字符串 0x75a19b/0x74e25f/0x759588；代码 0x6b44f6-0x6b45a3 引用这些字面量
> 
> **来源**：`ref:49f19f12d1` · `ref:b0360ca1a0` · `ref:a3f97786c9`

### 2. 释放内嵌 XMRig

`T1496, T1027` · 置信度 **高** · 静态

以超长 base64 字符串内嵌 ELF 载荷，第一段解码为 7,051,456 字节 static-pie XMRig（含 xmrig[.]com、stratum、pool 等字符串），用于在目标主机执行门罗币挖矿。

> **证据**：base64 @0x375aa1（9,401,944 字符）→ 7,051,456 字节 ELF，sha256 6f44…；字符串含 hxxps://xmrig[.]com、stratum+ssl://randomx[.]xmrig[.]com:443
> 
> **来源**：`ev-000011` · `ev-000004` · `ref:b01ff6e918` · `ref:bcba334080`

### 3. 伪装 sshd 常驻

`T1036.005, T1021.004` · 置信度 **中** · 静态

构造 “chmod +x ./…” 与 “/sshd” 相关命令，将自身副本落地为 /sshd 并以 sshd 名称运行，借系统 SSH 服务名掩护远程访问。

> **证据**：字面量 0x7467ec（chmod +x ./）与 0x744bf0（/sshd）；代码引用 0x6bdafd、0x6bdb7b、0x6bd7c4
> 
> **来源**：`ev-000012` · `ref:58db784673` · `ref:a3f97786c9`

### 4. PAM 校验登录

`T1078, T1021.004` · 置信度 **高** · 静态

通过 cgo 绑定 libpam.so.0，调用 pam_start/pam_authenticate/pam_acct_mgmt/pam_open_session/pam_setcred 等接口，以目标机 PAM 体系校验远程登录口令，使攻击者可用系统账号接入。

> **证据**：libpam.so.0、LIBPAM_1.0、_cgo_eba3282b571c_Cfunc_pam_authenticate @0x1d0c 等 20 个 pam_* 符号
> 
> **来源**：`ref:a3f97786c9` · `ev-000003` · `ev-000012`

### 5. 下发挖矿配置

`T1021.004, T1105` · 置信度 **高** · 静态

在 SSH 会话中匹配 ^(sharerigconfig) 与 ^(shareupdateinfo) 命令，对 base64 参数解码后更新 XMRig/NBMiner 的矿池地址、用户名、密码与算法等配置。

> **证据**：正则字面量 0x75357d/0x753c12；代码引用 0x6b8529/0x6b8542；配置字段 xmrig_poolAddr/nbminer_poolAddr
> 
> **来源**：`ev-000012` · `ref:a3f97786c9` · `ref:6473e77655`

### 6. Discord 回传信息

`T1567.002, T1071.001` · 置信度 **中** · 静态

内置 Discord Webhook URL（webhook id 960954050583613549），将收集到的主机/网络信息通过 HTTPS 发往 Discord，用于上线通知与数据外传。

> **证据**：URL 字面量 0x75a713；代码在 0x6b41ce/0x6b9989/0x6bdfca/0x6be13d/0x6be44d/0x6be5bd 引用
> 
> **来源**：`ev-000012` · `ref:a3f97786c9` · `ref:6473e77655` · `ref:58db784673`

### 7. 探测出口公网 IP

`T1016` · 置信度 **高** · 静态

内置 inet-ip[.]info/ip、api[.]ipify[.]org、ipgrab[.]io、ipinfo[.]io/ip、checkip[.]amazonaws[.]com、ip[.]seeip[.]org 等多个公网 IP 查询接口，用于获取主机出口地址。

> **证据**：URL 串位于 0x34adc0 一带（hxxp://inet-ip[.]info/ip、hxxps://api[.]ipify[.]org/ 等）
> 
> **来源**：`ev-000003` · `ref:a3f97786c9`

### 8. SSH 口令爆破队列

`T1110.001` · 置信度 **中** · 静态

定义 main.credential 与 attackqueue（*[]main.credential），并内置 admin/root/passwd/qwerty 等弱口令词，用于对 SSH 目标排队尝试登录。

> **证据**：类型名 *[]main.credential @0x2d7482、attackqueue @0x2c7ad6；弱口令词位于 0x344a1c-0x344e30 字符串区
> 
> **来源**：`ev-000012` · `ref:a3f97786c9`

### 9. 按校验值更新载荷

`T1105` · 置信度 **中** · 静态

配置结构含 downloadURL、checksum、pending_process、pending_thread 字段，支持从远端下载矿工或更新文件并按校验值落地替换。

> **证据**：json 标签 json:"downloadURL"/"checksum"/"pending_process"/"pending_thread" @0x2d2712-0x2d5ac8
> 
> **来源**：`ref:a3f97786c9` · `ev-000012`

### 10. 识别容器与虚拟机

`T1497.001` · 置信度 **低** · 静态

读取 /usr/bin/lxc-version、/proc/self/... 与 cpuinfo，并内置 openvz/docker/qemu/vmware 等环境识别字符串，用于判断是否处于容器或分析环境。

> **证据**：/usr/bin/lxc-version @0x349c99；cpuinfo/openvz/docker/qemu 等名称串 0x344a1c-0x34825a
> 
> **来源**：`ref:a3f97786c9` · `ev-000012`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bT` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `/bin/systemd-worker`
- `/lib/systemd/system/systemd-worker.service`
- `/tmp/.jpecggmkwmcssjj`
- `/sshd`

**服务**

- `systemd-worker`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `discord[.]com（Webhook）` | 是 | 静态 |
| `c2_uri` | `/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bT` | 是 | 静态 |
| `install_path` | `/bin/systemd-worker` | 是 | 静态 |
| `persistence_service` | `systemd-worker -> /lib/systemd/system/systemd-worker.service` | 是 | 静态 |
| `state_file` | `/tmp/.jpecggmkwmcssjj` | 否 | 静态 |
| `miner_config_keys` | `xmrig_enabled/xmrig_algo/xmrig_nicehash/xmrig_poolAddr/xmrig_poolUser/xmrig_poolPass; nbminer_enabled/nbminer_algo/nbminer_poolAddr/nbminer_poolUser/nbminer_poolPass` | 是 | 静态 |
| `update_config_keys` | `downloadURL/checksum/pending_process/pending_thread` | 否 | 静态 |
| `payload_encoding` | `base64（内嵌 ELF 载荷）；Discord 回传走 TLS` | 否 | 静态 |
| `embedded_miner_sha256` | `6f445252494a0908ab51d526e09134cebc33a199384771acd58c4a87f1ffc063` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能判定为勒索软件：未发现文件加密、密钥协商或勒索提示，AES/ChaCha20 常量与 base64 字母表来自 Go 标准库 TLS 及载荷编码。
- 不能断言 Discord Webhook 已成功外传：仅有静态 URL 与 HTTP 调用代码，未观测到真实请求或响应。
- 不能把 “shusvz{}|0|1}”“uint64unuseduptimevmwarewaitid{hash}” 当作 flag；它们是 Go 字符串表拼接产生的片段。
- 不能断言 systemd 服务已写入或已启用：本次为静态分析，未真实运行样本。
- 不能仅凭内嵌 XMRig 认定本文件自身挖矿：挖矿由释放后的 XMRig 子进程执行。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 是（stage2 `6f445252494a0908ab51d526e09134cebc33a199384771acd58c4a87f1ffc063`） |

**局限与待验证**

1. 文件被截断：ELF e_shoff=0x1ce6018、R-- LOAD 末尾与 RW/DYNAMIC 段均超出文件末尾，动态装载会失败，未能取得运行时行为。
2. 本次仅静态与受限仿真，SSH/PAM 后门、systemd 写入、Discord 外传均未获真实运行证据，相关结论标记为 static 并需动态复核。
3. 第二个内嵌 ELF（5,047,107 字节片段）正文熵 7.936 且被截断，无法识别其具体家族与功能。
4. “114514” 字面量与 /sshd 字符串相邻，是否为后门端口或口令无法静态确证，未作为 IOC 上报。
5. 家族命名缺少厂商签名、多引擎或公开样本比对，按特征最接近的公开名称给出，存在不确定性。
6. 未解析出固定的矿池地址或钱包：矿工配置由远端下发，静态样本内仅为占位或示例值。

## 证据索引

<details>
<summary>展开 9 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000003` | 字符串扫描 | 抽取 6,699 条 ASCII 字符串，命中 libpam.so.0、pam_* cgo 符号、systemd-worker、xmrig/nbminer 配置字段、Discord/IP 查询 URL 等 |
| `ev-000004` | 字符串扫描（内嵌载荷） | 内嵌载荷抽取 17,698 条字符串，含 xmrig[.]com、stratum、pool/donate 等矿工标识 |
| `ev-000011` | 脚本：base64 解码与哈希 | 解码两段内嵌 base64 ELF，给出大小、sha256、类型与截断状态 |
| `ev-000012` | 脚本：字符串定位与交叉引用 | 定位 systemd/Discord/SSH 命令/状态文件等关键字符串地址及引用它们的代码地址 |
| `ref:b0360ca1a0` | 反汇编 | systemd 服务安装路径附近代码：构造 unit 模板、ExecStart 与启用命令 |
| `ref:58db784673` | 反汇编 | 构造 chmod +x .//sshd 等命令与 Discord 请求相关代码 |
| `ref:6473e77655` | 反汇编 | Discord Webhook 引用与 HTTP 请求对象构造 |
| `ref:0379160dbc` | 哈希 | 样本 sha256 与大小 |
| `ref:e16de97cad` | ELF 结构解析 | x86-64 EXEC，entry 0x403470，节头/加载段越界，文件截断 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
