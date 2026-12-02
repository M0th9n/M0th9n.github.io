---
title: "恶意样本分析：macOS ClickFix zsh loader — SHub · 候选（other · zsh · 1b7d288c）"
published: 2026-11-28
draft: false
description: "恶意（置信度低）：macOS ClickFix zsh loader (SHub candidate) · loader/dropper · 难度 medium · 纯静态分析"
tags: ["macOS ClickFix","loader","dropper","Script"]
behaviors: ["loader","dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **macOS ClickFix zsh loader (SHub candidate)**（存疑） · 置信度 **低**
> 
> 别名：SHub、ClickFix macOS stager、paste-and-run macOS loader
> 
> 脚本自身实现了一条完整的隐蔽加载链：用 printf 八进制转义拼出 md5/xxd/openssl/gunzip 等命令名，按数值公式派生 AES-128-CTR 密钥，解密内嵌的四段十六进制密文、gunzip 后通过管道直接交给 /bin/zsh 执行，并用 diagnostic log rotation、routine cache maintenance 等注释伪装成系统维护脚本。上述行为由静态代码直接读取，不依赖启发式猜测；正常软件不会以这种隐藏载荷并即时解释执行的方式运行。二阶段内容因密钥依赖脚本中未赋值的 _probe_tag 未能还原，但不影响对加载器行为的判定。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **macOS ClickFix zsh loader (SHub candidate)** · 别名 SHub、ClickFix macOS stager、paste-and-run macOS loader · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · dropper |
| 难度 | medium |
| 首次出现 | 2026-11-28 06:38:49 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/1b7d288cfcffed6d8703e358f1715a73277168e0c945f424ad93ebeb4ea22006/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">解密内嵌二阶段</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">管道执行解密脚本</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">八进制拆分命令名</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">枚举崩溃报告</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">检查磁盘与缓存</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `1b7d288cfcffed6d8703e358f1715a73277168e0c945f424ad93ebeb4ea22006` |
| MD5 | _未记录_ |
| 大小 | 3,331 字节（3.3 KB） |
| 类型 | other · `zsh` |

## 行为分析

共 **7** 条行为，每条都挂了证据，且全部静态可得。

### 1. 解密内嵌二阶段

`T1140` · 置信度 **高** · 静态

把 _z 数组中的四段十六进制常量按顺序用 xxd -r -p 还原为二进制，逐段以 MD5(_kb+序号+_probe_tag) 为密钥、全零 IV 做 AES-128-CTR 解密，再合并送入 gunzip。

> **证据**：off=2993 _z=( "$_probe_salt" "$_vendor_ref" "$_license_salt" "$_schema_id" )；off=3066 openssl enc -d -aes-128-ctr -K "$(printf '%s' "${_kb}${_i}${_probe_tag}" | md5)" -iv 00000000000000000000000000000000；off=3302 | gunzip
> 
> **来源**：`ev-000001` · `ev-000002`

### 2. 管道执行解密脚本

`T1059.004` · 置信度 **高** · 静态

把解密并解压得到的文本通过 print -r -- "$_r" | /bin/zsh 直接交给 zsh 执行，全程不写入磁盘，属于无文件式二阶段加载。

> **证据**：off=3302 print -r -- "$_r" | /bin/zsh；_r 来自前一条命令替换中的解密+gunzip 管线
> 
> **来源**：`ev-000001`

### 3. 八进制拆分命令名

`T1027.010` · 置信度 **高** · 静态

用 printf 八进制转义拼出 md5、gunzip，并把 xxd 拆成 'xx'+'d'、openssl 拆成 'ope'+'nssl'，使关键命令名不以完整明文出现在脚本中。

> **证据**：off=1216 r69ac=$(printf '\155\144\065')=md5；off=1247-1289 mj4n='xx' j8be='d' a2k3='ope' s2ym='nssl' vs4rk=$(printf '\147\165\156\172\151\160')=gunzip
> 
> **来源**：`ev-000001`

### 4. 枚举崩溃报告

`T1082` · 置信度 **高** · 静态

检查 $HOME/Library/Logs/DiagnosticReports 是否存在，并统计其中 *.ips 崩溃报告数量后打印，用于感知运行环境或调试/分析痕迹。

> **证据**：off=486 _report_dir="$HOME/Library/Logs/DiagnosticReports"；off=950 _count_reports 中 find "$1" -type f -name '*.ips'；off=1119 打印 report(s) on disk
> 
> **来源**：`ev-000001`

### 5. 检查磁盘与缓存

`T1082` · 置信度 **高** · 静态

用 df -m / 读取根分区可用空间，并在 $HOME/Library/Caches 统计 mtime 超过 18 天的文件数量与低于 817 MB 的磁盘告警，以维护脚本的形态输出。

> **证据**：off=2053 _min_free_mb=817；off=2070 _retention_days=18；off=2090 _cache_free_mb 中 df -m / | awk 'NR==2 {print $4}'；off=2221 find "$_cache_root" -type f -mtime +18
> 
> **来源**：`ev-000001`

### 6. 伪装运维脚本

`T1036` · 置信度 **高** · 静态

使用 'diagnostic log rotation'、'routine cache maintenance'、'probe parameters'、'assemble probe config' 等注释与 diagnostics/cache 日志文案，把解密执行链伪装成正常系统维护行为。

> **证据**：off=51 '# --- diagnostic log rotation ---'；off=1494 '# --- routine cache maintenance ---'；off=1333 '# probe parameters'；off=2969 '# assemble probe config'
> 
> **来源**：`ev-000001`

### 7. 密钥依赖外部标记

`T1480` · 置信度 **中** · 静态

每段密文的密钥都拼接一个脚本中从未赋值的 _probe_tag；在该独立样本里该变量展开为空，按此推导无法解出 gzip 载荷，说明正式载荷密钥依赖投放上下文或该构建缺少字段。

> **证据**：off=3066 "${_kb}${_i}${_probe_tag}" 是全文唯一一处 _probe_tag 引用，脚本无任何 _probe_tag 赋值；离线复算 md5('17491'..'17494') 均未得到 gzip 头 1f8b08
> 
> **来源**：`ev-000001` · `ev-000002`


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
| `encryption_algo` | `AES-128-CTR (key=MD5(str(_kb)+str(_i)+_probe_tag), IV=00000000000000000000000000000000) then gzip; plaintext piped to /bin/zsh` | 是 | 静态 |
| `key_material_kb` | `1749 = ( len('beta')*165 + len('manual')*7 + 47 ) % 90000 + 1000` | 是 | 静态 |
| `probe_tag` | `<在样本中从未赋值，引用处展开为空；实际载荷密钥依赖投放上下文或构建缺项>` | 是 | 静态 |
| `execution_method` | `解密+gunzip 结果通过 print -r -- "$_r" \| /bin/zsh 直接执行，不落地文件` | 是 | 静态 |
| `stage2_recovery` | `failed：按样本自身公式（_probe_tag 为空）及 17k+ 候选 tag 复算均未得到 gzip 头，二阶段与 C2 未还原` | 是 | 静态 |
| `inspected_paths` | `$HOME/Library/Logs/DiagnosticReports/*.ips ; $HOME/Library/Caches (mtime > 18 days) ; df -m /` | 否 | 静态 |
| `c2_hosts` | `-` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能声称已还原二阶段载荷或其 C2/下载地址：本样本的逐段密钥包含未定义的 _probe_tag，按样本自身公式与大量候选 tag 复算均未得到 gzip 载荷，C2 与二阶段功能未知。
- 不能断言样本属于 SHub、AMOS/Atomic Stealer、MacSync 或 Banshee 等具体家族：家族名仅为同模板样本的候选关联，缺少厂商命名、YARA 或配置级比对佐证。
- 不能声称样本已在真实 macOS 主机或动态沙箱中运行并联网：本次为纯静态分析，未执行样本，也没有任何网络会话或主机侧行为观测。
- 不能把 $HOME/Library/Logs/DiagnosticReports 与 $HOME/Library/Caches 当作落地 IOC：脚本只对它们做只读枚举，未观察到写入或持久化。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**局限与待验证**

1. 该格式没有可用的隔离动态通道，本次为纯静态分析，未在 macOS 主机上执行样本，无法观测实际进程、文件与网络行为。
2. 二阶段未能解密：密钥拼接了脚本中从未赋值的 _probe_tag，按样本自身逻辑（_probe_tag 展开为空）得到的 md5('17491'..'17494') 以及单密钥/分块顺序/IV 变体/17k+ 候选 tag 均未产生 gzip 头，说明载荷密钥依赖投放上下文或该构建不完整。
3. 因此 C2 域名、下载 URL、遥测头、二阶段类型（窃密器/后门等）与持久化方式均未取得，不能做进一步归因。
4. 家族归属仅有模板级相似性（八进制命令名、md5 数值派生 AES-128-CTR、gunzip 后 /bin/zsh 执行），没有厂商报告或 YARA 规则佐证。
5. 对同模板姊妹样本的离线复算（md5('115') → 1694 字节二阶段 zsh）仅用于验证本分析的解密方法正确，不代表本样本载荷已被还原。

## 证据索引

<details>
<summary>展开 2 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 对 .zsh 做 ASCII 字符串抽取，定位四段十六进制常量、八进制命令名拼接、_kb 公式、解密/解压/执行管线与伪装注释（off 0-3331）。 |
| `ev-000002` | evidence.record | 离线复算解密链：_kb=1749，逐段 md5('1749'+i) + AES-128-CTR(零 IV) + gunzip 未得到 gzip 头；17k+ tag 候选亦未命中；同方法在同模板姊妹样本上成功还原二阶段，证明方法正确。 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
