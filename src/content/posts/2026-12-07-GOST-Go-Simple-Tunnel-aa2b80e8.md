---
title: "恶意样本分析：GOST （Go Simple Tunnel） · （PE · exe · aa2b80e8）"
listTitle: "GOST (Go Simple Tunnel) · aa2b80e8"
published: 2026-12-07
draft: false
description: "灰色/PUA（置信度高）：GOST (Go Simple Tunnel) · backdoor · 难度 medium · 动态沙箱 + 静态反编译"
tags: ["GOST (Go Simple Tunnel)", "backdoor", "PE"]
family: "GOST (Go Simple Tunnel)"
behaviors: ["backdoor"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "高"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **GOST (Go Simple Tunnel)** · 置信度 **高**
> 
> 别名：gost、go-gost、Go Simple Tunnel
> 
> 构建信息、版本横幅与包符号一致指向开源 go-gost 隧道程序(Go 1.23/Windows amd64,gost x v0.3.1),二进制内未携带服务配置、账号、远端地址或任何加密载荷;其能力为多协议代理、隧道封装与本地管理 API,属可被滥用的双用途工具。隔离动态环境中样本可正常启动并常驻,但未观察到外联、持久化、注入或落地文件,因此判为 PUA(风险工具)而非具体恶意家族。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **GOST (Go Simple Tunnel)** · 别名 gost、go-gost、Go Simple Tunnel |
| 置信度 | **高** |
| 行为类 | backdoor |
| 难度 | medium |
| 首次出现 | 2026-12-05 23:50:48 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">以服务宿主方式启动</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1569.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">配置驱动无内置C2</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">多协议代理监听</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">隧道协议封装</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1572</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">启动后无外联行为</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1090</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673` |
| MD5 | _未记录_ |
| 大小 | 30,315,008 字节（28.9 MB） |
| 类型 | PE · `exe` |
| IMPHASH | `b196866f0bf37f1f128fa153413b744f` |
| TLSH | `T1EA673847E86141E4C9EDC634C6668257BBB17C494B2433D76BA0F6242FB6BC0A7BE350` |
| 编译时间 | 无效（0） |
| 数字签名 | 无签名表 |
| 节区最高熵 | 6.16（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 以服务宿主方式启动

`T1569.002` · 置信度 **高** · 静态

main.main 创建 program 对象后调用 go-svc 的 Run,把自身交给 Windows 服务控制管理器或控制台宿主;同一可执行体既能控制台运行,也能被注册为服务后由 SCM 拉起。

> **证据**：VA 0x119b6e0 main.main: newobject(program) → call 0xe268e0 github[.]com/judwhite/go-svc.Run → log.Fatal
> 
> **来源**：`ref:8397017d47` · `ref:b4b4f0950e`

### 2. 配置驱动无内置C2

`T1090` · 置信度 **高** · 静态

program.Init 从当前目录的 gost.yaml/gost.json(或 -C 参数)读取服务、监听与转发配置;全文件扫描未发现内嵌服务配置、账号或远端节点地址。

> **证据**：字符串 'gost.yaml' 'gost.json'; 符号 github[.]com/go-gost/x/config.(*Config).ReadFile; 无内嵌 yaml/json 配置
> 
> **来源**：`ref:de79c1bc9e` · `ref:b4b4f0950e`

### 3. 多协议代理监听

`T1090` · 置信度 **高** · 静态

内置 tcp/udp/tls/ws/kcp/quic/grpc 等监听器与 socks4/socks5、http、relay、ss、sshd、tun/tap 处理器,可按配置在任意端口提供代理入口。

> **证据**：包符号 github[.]com/go-gost/x/listener/{tcp,udp,tls,ws,kcp,quic,grpc}、handler/{socks5,http,relay,ss,sshd,tun,tap};字符串 'bind on %s OK'、'socks5: BIND is disabled'
> 
> **来源**：`ref:de79c1bc9e` · `ref:b4b4f0950e`

### 4. 隧道协议封装

`T1572` · 置信度 **高** · 静态

支持 TLS、HTTP2/HTTP3(QUIC)、KCP、WebSocket、gRPC、DTLS、SSH 承载,把代理流量封装进常见应用层协议以穿越边界。

> **证据**：包符号 go-gost/x/dialer/{quic,http2,http3,grpc,mtls,sshd,dtls};strings 'quic/v1' 'h2c' 'kcp.keepalive';shadowsocks 依赖
> 
> **来源**：`ref:de79c1bc9e`

### 5. 多跳代理链转发

`T1090.003` · 置信度 **高** · 静态

chain/forward/connector/selector 组件可把入站连接转交给下一跳节点,支持权重、失败重试与节点选择,形成多级代理链。

> **证据**：包符号 go-gost/x/chain、connector、selector;字符串 'connect %s/%s'、'tunnel.weight'、'node %s match request'、'connect to node=%s tunnel=%s connector=%s OK'
> 
> **来源**：`ref:de79c1bc9e` · `ref:b4b4f0950e`

### 6. 内置HTTP管理API

`T1071.001` · 置信度 **中** · 静态

编译进基于 gin 的 HTTP 管理接口与 Prometheus 指标(服务增删、配置读写、流量统计),可通过网络对运行中的代理进行管理。

> **证据**：依赖 github[.]com/gin-gonic/gin;字符串 '/config/services'、'gost_services'、'Current number of services';swagger 定义 x-go-package: github[.]com/go-gost/x/api
> 
> **来源**：`ref:de79c1bc9e` · `ref:b4b4f0950e`

### 7. 启动后无外联行为

`T1090` · 置信度 **高** · 动态

隔离动态环境中样本由父进程拉起后以控制台进程运行,期间未创建子进程;网络监控未记录该进程的任何 DNS/TCP/UDP 请求,也未出现回连或下载行为。

> **证据**：动态时间线 pid=1480 born 04:33:04;网络监控日志全程无该 pid 记录;进程列表无子进程
> 
> **来源**：`ref:142372d0a4`

### 8. 运行期无持久化

`T1090` · 置信度 **中** · 动态

运行期系统遥测未出现该样本创建服务、写入 Run 键或注册计划任务;内存取证对整进程的扫描未发现注入、IAT 挂钩、头修改或替换代码。

> **证据**：动态时间线进程存活期间仅见分析工具自身的服务/文件事件;整进程内存扫描摘要 Hooked=0/Replaced=0/IAT Hooks=0/Implanted=0
> 
> **来源**：`ref:142372d0a4`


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
| `config_file` | `gost.yaml / gost.json(进程当前工作目录),或通过 -C 指定路径` | 是 | 静态 |
| `embedded_config` | `none(二进制内未发现内嵌的服务、监听地址、凭据或远端节点)` | 是 | 静态 |
| `authentication` | `由配置中的 auther/whitelist 定义,样本无默认口令` | 否 | 静态 |

## 检测与缓解建议

- 本报告未恢复可直接用于阻断的 IOC；建议以「样本标识」中的静态指纹与行为特征做狩猎，并在隔离环境复核。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不要仅凭随机哈希文件名或出现在隔离区就断言其是投递器/加载器:样本本体是完整的 gost 隧道程序,没有内置载荷、配置或外联地址。
- 不要把 gost_services 等指标名、swagger 文档路径(/config/services)误读为内置 C2 或远控面板地址,这些是该工具自身的 API 定义。
- 不要因导入表出现 VirtualAlloc/LoadLibraryW/SetThreadContext 就认定存在注入或反调试:这些是 Go 运行时的静态导入,动态内存扫描未发现任何注入痕迹。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本为配置/命令行驱动的隧道工具,隔离投放时未提供参数且工作目录无 gost.yaml/gost.json,因此未能观察到实际的监听端口、转发链路或管理 API;其真实用途取决于投递方下发的配置,样本内无法取得。
2. 运行期未取得任何网络会话(无 DNS/TCP/UDP 记录),无法确认远端节点、代理端口或认证方式。
3. 系统遥测以系统级事件为主且未捕获样本标准输出,无法确认其启动时的帮助/报错文本,也无法排除极短生命周期的本地套接字操作。
4. 该二进制与公开的 gost 发布版高度一致,但不能排除编译时的少量源码改动;对具体投放行动归因需结合投递链与配置文件。

## 证据索引

<details>
<summary>展开 9 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:4460c0f41d` | 样本分诊 | 哈希/imphash/8 个节/导入 1 个 DLL 48 个符号,packing score=0,无结构异常 |
| `ref:f2fbf1962d` | PE 结构解析 | PE32+ AMD64 控制台程序,入口 RVA 0x7FB80,节表含 .symtab,无资源/调试/证书目录 |
| `ref:68f1be2122` | 导入表解析 | 仅 kernel32.dll 的 48 个运行时 API(VirtualAlloc/CreateThread/LoadLibraryW 等),符合 Go 静态链接特征 |
| `ref:de79c1bc9e` | 字符串提取 | 75801 条 ASCII/127 条 UTF16 字符串;'Go build ID'、'go 1.23'、gost 配置与协议文案、gin/swagger API 定义 |
| `ref:8397017d47` | disasm.function | VA 0x119b6e0 main.main: newobject(program) 后调用 go-svc.Run,失败走 log.Fatal |
| `ref:b4b4f0950e` | evidence.record | 脚本解析 Go buildinfo/pclntab:path=github[.]com/go-gost/gost/cmd/gost,x v0.3.1;36995 个函数;main 包无自定义加载器;无内嵌配置 |
| `ref:142372d0a4` | 动态分析平台 | 隔离动态环境引爆:pid 1480 启动并常驻,无子进程;三份内存转储;网络监控无该进程流量;整进程扫描 0 可疑 |
| `telemetry:aa2b80e8` | 动态遥测 | 动态遥测记录到：监控组件 进程/文件事件 105 条；ETW 短命进程事件 1 条；已过滤工具/系统噪声 24 条 |
| `etw:aa2b80e8:1480` | 进程事件监控 | 短命进程事件：aa2b80e886c4f93400f919ea0e15392cd2cb3d44320b1440cfbace17b3d2c673.exe（pid 1480；MD5=750E7BBFCDA2E5D39D31CCF82A376488,SHA256=AA2B80E886C4F93400F919EA0E15392CD2CB3D44320B1440CFBACE17B3D2C673,IMPHASH=B196866F0BF37F1F128FA153413B744F） |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
