---
title: "恶意样本分析：anonymousSudan（ELF · elf · 4ecbc5de）"
listTitle: "anonymousSudan · 4ecbc5de"
published: 2026-12-18
draft: false
description: "恶意（置信度中）：anonymousSudan · botnet/backdoor/loader · 难度 hard · 静态反编译（动态执行未取得运行时行为）"
tags: ["anonymousSudan", "botnet", "backdoor", "loader", "ELF"]
family: "anonymousSudan"
behaviors: ["botnet", "backdoor", "loader"]
formats: ["ELF"]
verdict: "恶意"
confidence: "中"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **anonymousSudan** · 置信度 **中**
> 
> 别名：Vision bot、VC2 bot
> 
> 该样本是面向 Linux 的 PPC64LE Go 僵尸网络后门：静态反编译与字符串证据显示其内置 ENS/以太坊 RPC 的 C2 配置解析、多中继与 Tor/洋葱回连、多层持久化、分析环境与调试器检测、SSH 弱口令扫描投放、远程 Shell/文件传输命令以及 14 类 DDoS 攻击分发。虽然没有取得运行时行为，但代码路径、配置常量与协议字符串完整且相互印证，恶意意图明确。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **anonymousSudan** · 别名 Vision bot、VC2 bot |
| 置信度 | **中** |
| 行为类 | botnet · backdoor · loader |
| 难度 | hard |
| 首次出现 | 2026-12-16 23:15:25 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/4ecbc5de0aa59348463f6d2a720276a237be6ae3b6b65995e1e027cec4331f2d/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解析ENS获取C2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1102.001</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">经洋葱中继连C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090.003</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">多层持久化驻留</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1053.003, T1543.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">自保护与清场</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1562.004, T1489</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">检测分析环境</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001, T1622</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `4ecbc5de0aa59348463f6d2a720276a237be6ae3b6b65995e1e027cec4331f2d` |
| MD5 | _未记录_ |
| 大小 | 6,750,392 字节（6.4 MB） |
| 类型 | ELF · `elf` |
| TLSH | `T1E8664B43FA052FE6C920893385B34EA127766D546B219753AB44F27FACF23460F56F88` |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. 解析ENS获取C2

`T1102.001` · 置信度 **高** · 静态

main.dialga(0x2b8d10) 构造 eth_call 调用 ENS Registry(0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e)，通过 5 个公共以太坊 RPC 解析 xvxvxvxvz[.]eth 的 TXT 配置，失败后回退 A 记录并使用内置配置；相关日志含 dialga: Starting C2 resolution、dialga: Decoded config、dialga: falling back to A record。

> **证据**：main.dialga @0x2b8d10; 字符串 0x3c66da/0x3c5273/0x3d08cf; eth_call JSON-RPC @off 3957656; ENS Registry 0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e @0x3bd352
> 
> **来源**：`ref:bacd8c68bb` · `ref:8395c05763` · `ref:fb5fce082c` · `ref:962e7dc0a7` · `ref:f3595bc994`

### 2. 经洋葱中继连C2

`T1090.003` · 置信度 **高** · 静态

main.dialRelay/main.dialOnion(0x2ba0e0/0x2b9370) 优先连接硬编码中继 103[.]47[.]145[.]226:9001，失败后尝试 3 个 .onion 中继（端口 443/9001）及本地 Tor SOCKS 127.0.0[.]1:9050；随后使用 TLS/uTLS 与 HTTP/2 建立 C2 通道。

> **证据**：字符串 103.47.145[.]226:9001 @0x3b0621; 3 个 .onion @0x3c4185/0x3c4353/0x3c4396; 127.0.0[.]1:9050 @0x3ae3a8; main.dialOnion @0x2b9370
> 
> **来源**：`ref:f68e2dc858` · `ref:531ad82e79` · `ref:f3595bc994` · `ref:643c75d96c`

### 3. 多层持久化驻留

`T1053.003, T1543.002` · 置信度 **高** · 静态

main.installPersistence(0x2c91d0) 写入并启用多层持久化：/etc/cron.d/vc2（chmod 644）、@reboot root sh /etc/cron.d/vc2、crontab、/etc/init.d/S99vc2（/etc/rc.common，START=99/STOP=10）、/etc/rc.local 以及 /etc/systemd/system/*.service（ExecStart、Restart=always、RestartSec=30、WantedBy=multi-user.target），并执行 systemctl enable；另含移除全部持久化的自毁分支。

> **证据**：字符串 /etc/cron.d/vc2 @0x3aea48/0x3af098/0x3befff; /etc/init.d/S99vc2 @0x3aff6d; /etc/rc.local @0x3add70; systemd 模板 @0x3c7b4d; main.installPersistence @0x2c91d0
> 
> **来源**：`ref:932e2a39a5` · `ref:531ad82e79` · `ref:f3595bc994`

### 4. 自保护与清场

`T1562.004, T1489` · 置信度 **高** · 静态

main.protectSelf(0x2c2730) 将自身 oom_score_adj 设为 -1000、nice 设为 -10；main.revilSingleInstance 使用 /tmp/.vc.lock 单实例锁；main.killRivals/killStaleSameArch(0x2c1960) 清理同架构旧进程与竞品；main.blockPorts/blockPortsOnce(0x2c2270/0x2c24b0) 结合 iptables 阻断端口。

> **证据**：protectSelf: oom_score_adj=-1000 nice=-10 @0x3bcb9a; /tmp/.vc.lock; killRivals/blockPorts 符号 @ref:81c3f66d81; main.protectSelf @0x2c2730
> 
> **来源**：`ref:932e2a39a5` · `ref:81c3f66d81` · `ref:962e7dc0a7`

### 5. 检测分析环境

`T1497.001, T1622` · 置信度 **高** · 静态

main.analyzerRunning(0x2c6de0) 检查 tcpdump、tshark、wireshark、strace、ltrace、gdb、python、cowrie、dionaea、glastopf、honeypot、dumb-init 等分析环境进程；main.winnti(0x2c55a0) 读取 /proc/self/status 的 TracerPid、父进程命令行调试器及 VM/sandbox 指示，命中后输出 Sandbox/analysis environment confirmed... pausing 并暂停主体行为。

> **证据**：winnti: TracerPid @0x3be23a; winnti: Parent process ... debugger @0x3c34dc; winnti: VM/sandbox indicator @0x3c3840; winnti: Analysis tool @0x3bfe89; main: Sandbox/analysis environment confirmed ... pausing @0x3c580a; main.analyzerRunning @0x2c6de0; main.winnti @0x2c55a0
> 
> **来源**：`ref:bc7770f405` · `ref:f36023127c` · `ref:81c3f66d81` · `ref:f3595bc994`

### 6. SSH爆破横向传播

`T1110.001, T1021.004` · 置信度 **高** · 静态

main.scanHost/scanLogin/scanDeploy/rescanOnce(0x2ccb80/0x2cd980/0x2ce0d0/0x2ce8b0) 对局域网/邻近网段主机尝试内置约 40 组弱口令与设备默认口令，登录成功后投放本模块二进制并周期重扫；相关凭据包括 admin12345、vizxv、zlxx、guest、cisco、arris、dahua、dlink、tenda、Zte521、hi3518、huawei、tplink、telecomadmin、admintelecom、888888、xc3511、123456、alpine 等。

> **证据**：弱口令与设备名 @0x3aae20/0x3ab268/0x3abbd7; main.scanDeploy @0x2ce0d0; main.rescanOnce @0x2ce8b0; 规则 ^/[A-Za-z0-9/._-]+$
> 
> **来源**：`ref:f36023127c` · `ref:81c3f66d81` · `ref:f3595bc994` · `ref:962e7dc0a7`

### 7. 远程Shell与文件操作

`T1059.004, T1105` · 置信度 **高** · 静态

C2 命令处理链支持 !shell <command>、!download <path>、!upload <path> <base64data>、!rm <path>、!mv <src> <dst>、!reinstall <url>、!stream、!detach 等指令，并用 Registering - BotID、Authentication successful、PING/PONG 维持会话与上报主机能力。

> **证据**：usage: !shell/!download/!upload/!rm/!mv/!reinstall/!stream/!detach 字符串 @0x3af72f/0x3b1de2/0x3b2716; anonymousSudan 协议函数 @0x2b5ac0; main.reportAlive @0x2b54a0
> 
> **来源**：`ref:f36023127c` · `ref:bc7770f405` · `ref:81c3f66d81`

### 8. 发起多类型DDoS攻击

`T1498.001, T1498.002` · 置信度 **高** · 静态

编译标签 withattacks 启用 main.dispatchAttack(0x2a6e70) 及其 14 个 goroutine，按 C2 指令调用以宝可梦与 APT 组织命名的攻击实现（pikachu、gyarados、alakazam、machamp、gengar、snorlax、dragonite、charizard、blackEnergy、gamaredon、hafnium、sidewinder、oceanLotus、mustangPanda、charmingKitten、scarcruft、machete、persian、turla、winnti、anonymousSudan 等）。

> **证据**：build tags withattacks,withscan @0x4405a0; 261 个 main.* 符号 @ref:531ad82e79; main.dispatchAttack @0x2a6e70; 14 个 gowrap 符号
> 
> **来源**：`ref:531ad82e79` · `ref:4486e24437` · `ref:962e7dc0a7`

### 9. 加密通信与伪装

`T1573.002, T1071.001` · 置信度 **高** · 静态

样本内置 AES 正逆 S-box、SHA-256、CRC32、TLS 1.3 与 HTTP/2/hpack 实现，依赖 uTLS 并内置多种 Chrome/Firefox/Safari/移动端 User-Agent 指纹，连接 C2 时伪装浏览器流量；配置经 ENS 解码后用于加密会话。

> **证据**：AES S-box @off 6548672; SHA-256 init @off 6364736; Mozilla UA 字符串 @scan_strings; main.rawRPC/ethCall @0x2c1000/0x2be170; uTLS 依赖 @buildinfo
> 
> **来源**：`ref:5b66a283f3` · `ref:bacd8c68bb` · `ref:643c75d96c` · `ref:962e7dc0a7`

### 10. 隐藏目录与痕迹清理

`T1564.001, T1070.004` · 置信度 **高** · 静态

main.relocate(0x2cc540)、main.cleanDir、main.sanitizePaths 将自身放入 /run/.vc、/tmp/.vc、/etc/.vc、/dev/shm/.vc、/home/.vc、/root/.vc、/var/tmp/.vc 等隐藏目录，使用 /tmp/.b.*、/root/.vc/.b.*、/var/lib/.httpd_cache/.b.* 命名并写 /root/revil.log；同时具备删除旧文件、去除持久化与自毁逻辑。

> **证据**：隐藏目录字符串 @0x3abcc8/0x3ae411/0x3ac211; /root/revil.log; main.relocate @0x2cc540; main.cleanDir @0x2c8f50; main.sanitizePaths @0x2b2000
> 
> **来源**：`ref:932e2a39a5` · `ref:bc7770f405` · `ref:81c3f66d81` · `ref:962e7dc0a7`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `103[.]47[.]145[.]226:9001` | 9001 | c2 | 静态 | ⏳ 未观测 |
| other | `ot6ekx4d2mlxitidlusne6fhpj2byovmoa47aekfehcw5ms2ovprabad[.]onion` | 9001 | c2 | 静态 | ⏳ 未观测 |
| other | `dkzktu6tbyh7ax5ecpzjcyhetybepkeebh7wg6vux2f745mgz4tdomid[.]onion` | 9001 | c2 | 静态 | ⏳ 未观测 |
| other | `3it7326emuu7y7tzz2vqnvyadbwrb2fihrlaxp6a2bk74z7ni5kmyaid[.]onion` | 443 | c2 | 静态 | ⏳ 未观测 |
| other | `ENS xvxvxvxvz[.]eth (TXT 配置解析)` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxp://103[.]47[.]145[.]182/m/sbx-socks` | 80 | download | 静态 | ⏳ 未观测 |

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**互斥体**

- `/tmp/.vc.lock`（高置信）

**落地路径**

- `/etc/cron.d/vc2`（高置信）
- `/etc/init.d/S99vc2`（高置信）
- `/etc/rc.local`（高置信）
- `/etc/systemd/system/`（高置信）
- `/run/.vc`（高置信）
- `/tmp/.vc`（高置信）
- `/etc/.vc`（高置信）
- `/dev/shm/.vc`（高置信）
- `/root/.vc`（高置信）
- `/home/.vc`（高置信）
- `/var/tmp/.vc`（高置信）
- `/root/revil.log`（高置信）
- `/tmp/.b.*`（高置信）
- `/root/.vc/.b.*`（高置信）
- `/var/lib/.httpd_cache/.b.*`（高置信）

**服务**

- `/etc/systemd/system/<name>.service (Restart=always, RestartSec=30, WantedBy=multi-user.target)`（高置信）
- `/etc/init.d/S99vc2 (START=99, STOP=10)`（高置信）

**计划任务**

- `cron: @reboot root sh /etc/cron.d/vc2`（高置信）
- `crontab: @reboot ...`（高置信）
- `cron: * * * * * root sh /etc/init.d/S99vc2`（高置信）
- `cron: * * * * * sh /etc/rc.local`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `103[.]47[.]145[.]226:9001；3 个 .onion 中继；ENS xvxvxvxvz[.]eth` | 是 | 静态 |
| `c2_port` | `9001, 443` | 是 | 静态 |
| `ens_domain` | `xvxvxvxvz[.]eth` | 是 | 静态 |
| `eth_rpc` | `hxxps://eth[.]drpc[.]org; hxxps://rpc[.]ankr[.]com/eth; hxxps://eth[.]llamarpc[.]com; hxxps://cloudflare-eth[.]com; hxxps://ethereum-rpc[.]publicnode[.]com` | 否 | 静态 |
| `c2_uri` | `hxxp://103[.]47[.]145[.]182/m/sbx-socks ; ENS TXT/eth_call 配置` | 否 | 静态 |
| `install_path` | `/etc/cron.d/vc2; /etc/init.d/S99vc2; /etc/rc.local; /etc/systemd/system/<name>.service; /run/.vc; /tmp/.vc; /var/tmp/.vc` | 是 | 静态 |
| `lock_path` | `/tmp/.vc.lock` | 否 | 静态 |
| `encryption_algo` | `TLS 1.3/uTLS + AES + SHA-256` | 否 | 静态 |
| `ssh_credential_list` | `内置约 40 组弱口令/默认口令（admin12345、vizxv、zlxx、guest、cisco、arris、dahua、dlink、tenda、Zte521、hi3518、huawei、tplink、telecomadmin、admintelecom、888888、xc3511、123456、alpine 等）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `103[.]47[.]145[.]226:9001`、`ot6ekx4d2mlxitidlusne6fhpj2byovmoa47aekfehcw5ms2ovprabad[.]onion`、`dkzktu6tbyh7ax5ecpzjcyhetybepkeebh7wg6vux2f745mgz4tdomid[.]onion`、`3it7326emuu7y7tzz2vqnvyadbwrb2fihrlaxp6a2bk74z7ni5kmyaid[.]onion`（端口 9001, 443, 80）；结合 DNS/代理日志回溯同目标的历史解析与连接。
- **主机侧**：排查 `/etc/cron.d/vc2`、`/etc/init.d/S99vc2`、`/etc/rc.local` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。
- **持久化排查**：检查 服务 `/etc/systemd/system/<name>.service (Restart=always, RestartSec=30, WantedBy=multi-user.target)`、`/etc/init.d/S99vc2 (START=99, STOP=10)`；计划任务 `cron: @reboot root sh /etc/cron.d/vc2`、`crontab: @reboot ...`，并与主机服务/计划任务基线比对。
- **检测线索**：以互斥体 `/tmp/.vc.lock` 作为进程/内存扫描特征。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得仅凭内置 AES/SHA-256 常量判定为勒索软件或窃密木马；这些常量用于 C2 通信加密、指纹伪装与配置校验，未见勒索加密或浏览器凭据窃取逻辑。
- 不得宣称已动态观测到真实 C2 回连、网络会话或运行时文件落地；本次分析未取得运行时行为，所有 C2 与配置均为静态恢复并标记 pending_dynamic_verify=true。
- 不得把样本中出现的 xmrig、pwnrig、stratum 等挖矿相关词直接判定为挖矿木马；这些词位于扫描/查杀或竞品识别字符串池中，未见矿池地址、钱包或 Stratum 协议实现。
- 不得将函数名中的 blackEnergy、gamaredon、winnti、hafnium、sidewinder、oceanLotus、mustangPanda 等当作样本与这些 APT 组织存在归属关系；它们是内部攻击模块/命令的命名。
- 不得宣称 hxxp://103[.]47[.]145[.]182/m/sbx-socks 已被访问或已下载代理列表；仅见静态字符串，未观察到网络请求。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**未复现原因**：架构或运行时不匹配。

**局限与待验证**

1. 加固动态沙箱在启动前拒绝该 ELF 的机器类型（e_machine=21，PPC64），未进入样本主体；跨架构用户态仿真在 Go 1.24 运行时初始化阶段报 failed to reserve page summary memory 后退出，因此未取得运行时行为、内存快照或网络会话证据。
2. 所有 C2、ENS 域名、持久化路径与命令能力均来自静态反编译、符号恢复和字符串分析，recoverability 均为 static 且 pending_dynamic_verify=true；未建立任何真实网络连接或会话。
3. ENS 域名 xvxvxvxvz[.]eth 的 TXT 配置内容及最终解析地址需网络访问才能确认；本次仅确认解析/回退代码路径与 5 个公共以太坊 RPC 配置。
4. 样本中同时存在 anonymousSudan、blackEnergy、gamaredon、winnti、hafnium、sidewinder、oceanLotus、mustangPanda、charmingKitten 等多种命名，它们是内部攻击模块/命令标识，不支持与对应 APT 组织的归属判断。
5. Go 常量池字符串连续存储，部分字符串长度由代码引用推断；少数字符串无法精确切分，但关键 C2、持久化与命令字符串边界已由反编译引用确认。
6. 未观察到实际命令执行、文件落地或横向传播成功事件；SSH 凭据表与 DDoS 攻击能力为静态代码证据。

## 证据索引

<details>
<summary>展开 16 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:357eba4c25` | ELF 结构解析 | ELF64 LSB、PowerPC64、EXEC、入口 0x923a0、6 个段、无 interp/needed/符号/导入、.gopclntab 与 .go.buildinfo 存在 |
| `ref:bacd8c68bb` | 字符串扫描 | 抽取 24308 条 ASCII 与 69 条 UTF-16LE 字符串；命中 eth_call JSON-RPC、flag 候选与大量 Go 协议字符串 |
| `ref:5b66a283f3` | 加密常量扫描 | 识别 AES 正/逆 S-box、SHA-256 初始值与轮常量、CRC32 多项式、标准与 URL-safe base64 字母表 |
| `ref:e0921f3b43` | ELF 头/构建信息读取 | 确认 PowerPC64 ABIV2 ELF，Go build ID 与构建模块信息 |
| `ref:4486e24437` | 构建元数据与字符串检索 | 确认 Go 1.24.0、模块 Vision/bot、GOARCH=ppc64le、CGO_ENABLED=0、tags withattacks,withscan、utls/circl 依赖 |
| `ref:4b7a5abc78` | 符号表恢复脚本 | 解析 .gopclntab 恢复 6945 个函数，其中 261 个 main.* 函数含攻击、扫描、持久化与 C2 解析逻辑 |
| `ref:81c3f66d81` | 函数地址映射脚本 | 给出 main.main、main.installPersistence、main.scanDeploy、main.dispatchAttack、main.protectSelf 等关键函数 VA |
| `ref:8395c05763` | 反编译 | main.dialga(0x2b8d10) 读取配置、调用 ENS/eth_call、解码失败回退 A 记录并返回 C2 地址 |
| `ref:643c75d96c` | 反编译 | main.main(0x2c38f0) 含启动自检、配置初始化、Turbo/反分析检测与网络组件调度 |
| `ref:452b457033` | 反编译 | main.initRuntimeConfig(0x2b2430) 从内嵌数据初始化全局字符串与配置表 |
| `ref:932e2a39a5` | 持久化与反分析字符串提取 | 提取 /etc/cron.d/vc2、S99vc2、rc.local、systemd 模板、oom_score_adj/nice、TracerPid 与工具检测列表 |
| `ref:f68e2dc858` | IOC 正则提取 | 提取 3 个 .onion 中继、103.47.145[.]226:9001、xvxvxvxvz[.]eth 与 5 个以太坊 RPC/相关 URL |
| `ref:5d6cc4dcb9` | 跨架构用户态仿真 | PPC64LE 仿真启动 Go 运行时后因地址空间限制在 mallocinit/pageAlloc 阶段 fatal error 退出（exit=2） |
| `ref:962e7dc0a7` | 自建脚本证据登记 | 记录 Go pclntab 函数恢复、构建信息与关键函数 VA 映射结果 |
| `ref:f3595bc994` | 自建脚本证据登记 | 记录 C2、ENS、RPC、持久化路径、隐藏目录、自保护与反分析字符串静态提取结果 |
| `dynamic_plan:4ecbc5de` | PE 结构解析 | 纯字节预检类型 elf，建议档位 wsl_hardened，反调试分级 high_confidence_evasion |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
