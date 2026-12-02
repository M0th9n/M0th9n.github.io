---
title: "恶意样本分析：systemd-worker miner backdoor（ELF · elf · 111ba3f3）"
published: 2026-11-27
draft: false
description: "恶意（置信度中）：systemd-worker miner backdoor · miner/backdoor/downloader · 难度 medium · 纯静态分析"
tags: ["systemd-worker","miner","backdoor","downloader","ELF"]
family: "systemd-worker"
behaviors: ["miner","backdoor","downloader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **systemd-worker miner backdoor**（存疑） · 置信度 **中**
> 
> 别名：shareupdateinfo bot、Go XMRig/NBMiner SSH backdoor
> 
> 样本为 Go 编写的 x86-64 Linux ELF，内部包含 systemd 常驻服务安装逻辑（/lib/systemd/system/systemd-worker.service、ExecStart=/bin/systemd-worker）、xmrig/nbminer 挖矿池与算法配置字段、downloadURL 远程载荷下载字段、内嵌 base64 编码的 ELF 载荷、硬编码 Discord webhook 以及多个公网 IP 查询服务；同时通过 libpam 为内建 SSH/SFTP 服务认证系统账户。上述能力直接指向资源劫持（挖矿）与远程控制（后门/下载器），判定为恶意。因样本文件被截断且本次无动态通道，结论建立在静态结构与字符串证据之上。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **systemd-worker miner backdoor** · 别名 shareupdateinfo bot、Go XMRig/NBMiner SSH backdoor · _存疑_ |
| 置信度 | **中** |
| 行为类 | miner · backdoor · downloader |
| 难度 | medium |
| 首次出现 | 2026-11-27 10:41:41 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/111ba3f3d02d476fb5b64fe1c0cb67fdfeb1d6981d28f87a804edd915c32b02b/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">安装systemd服务</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">投放内嵌矿工载荷</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">配置矿池与算法</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1496</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">向Discord回传</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1567</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">以PAM认证SSH登录</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1078</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `111ba3f3d02d476fb5b64fe1c0cb67fdfeb1d6981d28f87a804edd915c32b02b` |
| MD5 | _未记录_ |
| 大小 | 7,798,784 字节（7.4 MB） |
| 类型 | ELF · `elf` |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. 安装systemd服务

`T1543.002` · 置信度 **高** · 静态

在 /lib/systemd/system/systemd-worker.service 写入 unit（[Unit]/[Service]/[Install] 模板，LimitNOFILE=1006500、LimitNPROC=1006500、Environment="HOME=/"、WantedBy=multi-user.target），ExecStart 指向 /bin/systemd-worker，并通过 "service systemd-worker enable || systemctl enable systemd-worker.service" 设为开机自启。

> **证据**：off 0x35a19b unit 模板；off 0x3521a6 [Install] WantedBy=multi-user.target；off 0x34e25f ExecStart=/bin/systemd-worker；off 0x35959f enable 命令；off 0x35411e unit 路径
> 
> **来源**：`ev-000007` · `ev-000001`

### 2. 投放内嵌矿工载荷

`T1027.009` · 置信度 **中** · 静态

在数据区以内嵌 base64 形式携带一个 x86-64 ELF 载荷（起始 off 0x375aa1，解码 3,128,327 字节，sha256 dbb6c46b256a04e97ab28ad7d9e66759541ec7a4e8de328c7362798879916994），从结构上与同一二进制内的挖矿配置键并存，用于落地挖矿程序。

> **证据**：off 0x375aa1 起 base64（解码后 7f 45 4c 46，e_machine=62）；解码文件 sha256 dbb6c46b...；因样本在 0x770000 截断，载荷同样不完整
> 
> **来源**：`ev-000007`

### 3. 配置矿池与算法

`T1496` · 置信度 **高** · 静态

程序内定义 xmrig/nbminer 两组配置结构：enabled、nicehash、algo、poolAddr、poolUser、poolPass（JSON tag 分别为 xmrig_* 与 nbminer_*），用于按远端配置启动/管理 CPU/GPU 挖矿进程并指定矿池、账户与算法。

> **证据**：类型名区 off 0x2d3ebb json:"xmrig_algo"、0x2d582e json:"xmrig_poolAddr"、0x2d5854 json:"xmrig_poolPass"、0x2d60a2 json:"nbminer_poolAddr"、0x2d60f6 json:"nbminer_poolUser" 等；current_preset_xmrig_* / current_preset_nbminer_* 字段 off 0x2d2d8c-0x2d4c3e
> 
> **来源**：`ev-000007`

### 4. 向Discord回传

`T1567` · 置信度 **高** · 静态

硬编码 Discord webhook 作为外传/回报通道，并引用 ipgrab[.]io、ident[.]me、ipinfo[.]io/ip、ip[.]seeip[.]org、inet-ip[.]info/ip、api[.]ipify[.]org、checkip[.]amazonaws[.]com 等公网 IP 查询服务，用于获取受害主机外网地址并随遥测内容上报。

> **证据**：off 0x35a713 硬编码 Discord webhook；off 0x348a4a-0x34ed7b 依次出现 ipgrab[.]io/ident[.]me/ipinfo[.]io/ip/ip[.]seeip[.]org/inet-ip[.]info/ip/api[.]ipify[.]org/checkip[.]amazonaws[.]com
> 
> **来源**：`ev-000007`

### 5. 以PAM认证SSH登录

`T1078` · 置信度 **高** · 静态

通过 cgo 绑定 libpam（pam_start、pam_authenticate、pam_acct_mgmt、pam_open_session、pam_chauthtok、pam_setcred 等符号），把内建 SSH 服务的登录校验交给系统 PAM，从而可用系统账户口令远程登录。

> **证据**：off 0x15e6-0x1ce3 一组 _cgo_*_Cfunc_pam_* 符号（pam_authenticate @0x1ce3）；off 0x16a6 _cgoexp_eba3282b571c_cbPAMConv；off 0x1b1c cb_pam_conv
> 
> **来源**：`ev-000001` · `ev-000007`

### 6. 内建SSH与SFTP

`T1021.004` · 置信度 **高** · 静态

引入 golang[.]org/x/crypto/ssh 与 github[.]com/pkg/sftp，实现 SSH 服务端/客户端与文件传输，并引用 /etc/ssh/ssh_host_rsa_key、ssh_host_ecdsa_key、ssh_host_ed25519_key 作为主机密钥路径，构成远程 shell 与文件投递能力。

> **证据**：类型名 off 0x2d187e golang[.]org/x/crypto/ssh、0x2ceb26 github[.]com/pkg/sftp；off 0x34c21e /etc/ssh/ssh_host_rsa_key、0x34d0fa ssh_host_ecdsa_key、0x34e22e ssh_host_ed25519_key
> 
> **来源**：`ev-000001` · `ev-000007`

### 7. 采集主机资源信息

`T1082` · 置信度 **高** · 静态

使用 github[.]com/shirou/gopsutil 的 cpu/net/process 模块采集 CPU 时间（user/system/idle/iowait/steal/guest 等）、网络与进程列表（json tag cpu/rss/vms/pid 等），为主机画像与挖矿调度提供数据。

> **证据**：off 0x2d43fb gopsutil/cpu、0x2d441b gopsutil/net、0x2d510f gopsutil/process；off 0x2ca936 json:"cpu"、0x2caad6 json:"pid"、0x2caae6 json:"rss"、0x2cabc6 json:"vms"
> 
> **来源**：`ev-000001` · `ev-000007`

### 8. 解析更新指令

`T1071` · 置信度 **中** · 静态

使用正则 ^(shareupdateinfo)(\s)([A-Za-z0-9+=\/]+)$ 解析形如 "shareupdateinfo <base64>" 的控制消息，作为接收更新/任务参数的入口格式。

> **证据**：off 0x353c14 正则字符串；off 0x34868a shareupdateinfo 字面量
> 
> **来源**：`ev-000007`

### 9. 按URL下载载荷

`T1105` · 置信度 **中** · 静态

配置结构包含 DownloadURL（json:"downloadURL"）以及 PendingProcess/PendingThread 跟踪字段，表明程序会按远端 URL 下载后续载荷并管理其进程/线程状态。

> **证据**：off 0x2d4749 json:"downloadURL"；off 0x2d561a json:"pending_thread"、0x2d5ac2 json:"pending_process"；off 0x2d271b json:"checksum"、0x2d00f8 json:"update"
> 
> **来源**：`ev-000007`

### 10. 伪装系统组件

`T1036.005` · 置信度 **高** · 静态

以 systemd-worker 作为服务名与可执行文件名，unit 中 Description 留空、设置 Environment="HOME=/" 与超高文件/进程句柄上限，并把自身复制到 /bin（引用 /proc/self/exe），模仿系统守护进程以降低被发现概率。

> **证据**：off 0x35411e /lib/systemd/system/systemd-worker.service；off 0x349473 /bin/systemd-worker；off 0x35a19b unit 模板（Description 为空、HOME=/、LimitNOFILE/NPROC=1006500）；off 0x34762a /proc/self/exe
> 
> **来源**：`ev-000007`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bTr` | 443 | exfil | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `/bin/systemd-worker`
- `/lib/systemd/system/systemd-worker.service`
- `/etc/ssh/ssh_host_rsa_key`
- `/etc/ssh/ssh_host_ecdsa_key`
- `/etc/ssh/ssh_host_ed25519_key`
- `/proc/self/exe`

**服务**

- `systemd-worker`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_webhook` | `hxxps://discord[.]com/api/webhooks/960954050583613549/YAkGomn5eYtrPChuOPz87pIkS7WK2XpB5Y3ozZQXaAho2VCBN99g7k9oqSAPJ9Ji7bTr` | 是 | 静态 |
| `service_name` | `systemd-worker` | 是 | 静态 |
| `install_path` | `/bin/systemd-worker` | 是 | 静态 |
| `service_unit_path` | `/lib/systemd/system/systemd-worker.service` | 是 | 静态 |
| `service_enable_command` | `service systemd-worker enable \|\| systemctl enable systemd-worker.service` | 是 | 静态 |
| `config_download_url` | `运行时由 downloadURL 字段下发（未静态恢复具体 URL）` | 是 | 静态 |
| `xmrig_pool_addr` | `运行时下发（xmrig_poolAddr）` | 否 | 静态 |
| `nbminer_pool_addr` | `运行时下发（nbminer_poolAddr）` | 否 | 静态 |
| `miner_algo` | `xmrig_algo / nbminer_algo 预设值（运行时下发）` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得归类为勒索软件或擦除器：未见文件加密、卷影删除或磁盘破坏相关字符串与逻辑。
- 不得断言存在凭据窃取/键盘记录：PAM 绑定用于内建 SSH 的登录认证，未发现读取 /etc/shadow、SSH 私钥回传或键盘记录的证据。
- 不得断言已实际连接 Discord 或挖矿池：本次为纯静态分析，样本文件被截断，未观测到任何运行时网络会话。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本文件被截断：节头表、动态段与 Go 符号表（.gopclntab）超出文件尾，无法恢复完整反编译视图与导入表，函数级结论主要依赖字符串与库符号。
2. 本次为纯静态档位，未取得任何运行时行为；C2 外联、挖矿进程启动等均未动态验证。
3. 未静态恢复具体矿池地址、钱包/账户与 downloadURL：这些值由远端配置下发，样本内仅存在字段定义。
4. 家族命名缺少厂商引擎/YARA 交叉确认，按描述性候选给出并标记 uncertain。
5. 样本被截断导致内嵌 ELF 载荷不完整，无法确认其具体矿工版本与参数。

## 证据索引

<details>
<summary>展开 7 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | ASCII 字符串抽取；命中 libpam/libpthread/ld-linux 等依赖名及两处伪 flag 片段 |
| `ev-000002` | 字符串提取 | 第二处伪 flag 命中（Go 运行时字段名拼接） |
| `ev-000003` | 字符串提取 | 字符串统计：ascii 6698 条，utf16le 0 条 |
| `ev-000004` | 密码学常量识别 | CRC32 常量（Go 标准库） |
| `ev-000005` | 密码学常量识别 | 标准 base64 字母表 |
| `ev-000006` | 密码学常量识别 | URL-safe base64 字母表 |
| `ev-000007` | evidence.record | 静态字节提取：Discord webhook、systemd unit 模板/路径、xmrig+nbminer 配置键、downloadURL、shareupdateinfo 正则、内嵌 base64 ELF 解码与哈希、文件截断事实 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
