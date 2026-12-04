---
title: "恶意样本分析：macOS zsh AES loader（other · zsh · 7431fea0）"
listTitle: "macOS zsh AES loader · 7431fea0"
published: 2026-12-03
draft: false
description: "恶意（置信度低）：macOS zsh AES loader · loader/dropper · 难度 medium · 纯静态分析"
tags: ["macOS zsh AES loader", "loader", "dropper", "Script"]
family: "macOS zsh AES loader"
behaviors: ["loader", "dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **macOS zsh AES loader**（存疑） · 置信度 **低**
> 
> 样本是一个 zsh 文本脚本,把 md5/xxd/openssl/gunzip 等命令名拆成单字符变量拼接,再用 AES-128-CTR 解密四段内嵌十六进制负载、gunzip 解压后通过管道交给 /bin/zsh 直接执行;这种“加密内嵌负载→解码→交给 shell 执行”的机制是明确的加载器行为,并配有缓存维护/磁盘检查代码作伪装。其恶意意图在源码层面可直接观察。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **macOS zsh AES loader** · _存疑_ |
| 置信度 | **低** |
| 行为类 | loader · dropper |
| 难度 | medium |
| 首次出现 | 2026-11-30 20:48:47 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/7431fea04206b1372686c7abc78960b128deb1cda8895031469053511ad47bf3/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">拆分拼接命令名</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内嵌四段加密负载</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">MD5 派生 AES 密钥</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">解密并解压负载</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">管道交 zsh 执行</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `7431fea04206b1372686c7abc78960b128deb1cda8895031469053511ad47bf3` |
| MD5 | _未记录_ |
| 大小 | 3,276 字节（3.2 KB） |
| 类型 | other · `zsh` |
| TLSH | `T12F61FB7CDD045461E066CF1FA7CEF9AF0A64396247C575D4F24013AA513D530E59AC2B` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 拆分拼接命令名

`T1027` · 置信度 **高** · 静态

用单字符变量拼接出 md5/xxd/openssl/gunzip 命令名(q8pi+io2u='md5'、ixh8+w7a9='xxd'、nilb+kr88='openssl'、aup5e=gunzip),规避基于字符串的检测。

> **证据**：偏移 1107-1168:q8pi='md' io2u='5' ixh8='x' w7a9='xd' nilb='o' kr88='penssl' aup5e=printf '\147\165\156\172\151\160'
> 
> **来源**：`ev-000001`

### 2. 内嵌四段加密负载

`T1027` · 置信度 **高** · 静态

以四个十六进制大字符串(_vendor_ref/_license_salt/_probe_salt/_build_tag)把加密 stage2 内嵌在脚本中,无外部文件依赖。

> **证据**：偏移 282 起 _probe_salt、670 起 _vendor_ref、1721 起 _build_tag、2451 起 _license_salt,各含数百位十六进制串
> 
> **来源**：`ev-000001`

### 3. MD5 派生 AES 密钥

`T1140` · 置信度 **高** · 静态

对每个分块用 md5("1084" + 序号 + _relay_ix) 生成 128 位密钥,以全零 IV 进行 AES-128-CTR 解密(key 与 IV 由代码直接可见)。

> **证据**：偏移 1295 _kb=$(( ${#_cohort}*_timeout_s + ${#_suite}%_retry_limit + _retry_limit ))=1084;偏移 3003 -K "$(printf '%s' "${_kb}${_k1}${_relay_ix}" | md5)" -iv 000...000
> 
> **来源**：`ev-000001` · `ev-000002`

### 4. 解密并解压负载

`T1140` · 置信度 **高** · 静态

对每个十六进制分块执行 xxd -r -p 还原二进制后 openssl enc -d -aes-128-ctr 解密,四段拼接后交 gunzip 解压。

> **证据**：偏移 3003 管道:printf '%s' "$_c" | xxd -r -p | openssl enc -d -aes-128-ctr ... ; done | gunzip
> 
> **来源**：`ev-000001`

### 5. 管道交 zsh 执行

`T1059.004` · 置信度 **高** · 静态

把解密解压得到的文本通过 print -r -- "$_r" | /bin/zsh 直接交给 shell 执行,即 stage2 在内存中被解释运行。

> **证据**：偏移 3247:print -r -- "$_r" | /bin/zsh
> 
> **来源**：`ev-000001`

### 6. 伪装缓存维护

`T1036` · 置信度 **高** · 静态

脚本前半段执行 df/find -mtime 的缓存清理与磁盘空间检查,并设置 _dry_run=true、_log_level 等死值,制造“例行维护脚本”的外观。

> **证据**：偏移 1382-2344:_cache_root="$HOME/Library/Caches"、df -m /、find "$_cache_root" -type f -mtime +13;偏移 1090 _dry_run="true"
> 
> **来源**：`ev-000001`

### 7. 临时文件与退出清理

`T1070.004` · 置信度 **高** · 静态

用 mktemp -t xn425d 创建临时记账文件并写入启动时间戳,通过 trap 'rm -f' EXIT 在退出时删除,降低主机留痕。

> **证据**：偏移 77 _run_tmp=$(mktemp -t xn425d ...);偏移 141 trap 'rm -f "$_run_tmp"' EXIT;偏移 171 写入 date +%s
> 
> **来源**：`ev-000001`

### 8. 依赖运行时变量解密

`T1027` · 置信度 **高** · 静态

解密密钥中的 _relay_ix 在脚本内从未赋值,必须由宿主进程通过环境提供;缺失时解密结果非 gzip,gunzip 失败,stage2 不会执行。

> **证据**：全文 _relay_ix 仅在偏移 3003 出现一次,无赋值语句;空值及数值 0..20,000,000 穷举均未得到有效 gzip 明文
> 
> **来源**：`ev-000002`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `$HOME/Library/Caches`（高置信）
- `/tmp/xn425d.<pid>`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `encryption_algo` | `AES-128-CTR (openssl enc -d -aes-128-ctr), IV=00000000000000000000000000000000` | 是 | 静态 |
| `key_derivation` | `md5("$_kb" + "$_k1" + "$_relay_ix"); _kb=6*168+6%70+70=1084, _k1=1..4, _relay_ix 由运行时提供` | 是 | 静态 |
| `embedded_payload_chunks` | `_vendor_ref / _license_salt / _probe_salt / _build_tag 四个十六进制 blob` | 是 | 静态 |
| `stage2_compression` | `gzip (gunzip)` | 是 | 静态 |
| `interpreter` | `/bin/zsh` | 是 | 静态 |
| `delivery_platform` | `macOS (依赖 zsh 与 $HOME/Library/Caches)` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `$HOME/Library/Caches`、`/tmp/xn425d.<pid>` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 脚本内没有任何浏览器凭据读取、文件枚举上传或键盘记录代码,不能判定为 stealer。
- 脚本内没有 HTTP/DNS/socket 等网络请求代码,不能判定为 downloader,也没有观测到任何 C2。
- AES 仅用于保护内嵌 stage2,没有任何加密用户文件/勒索提示,不能报 ransomware。
- stage2 未能解密,不能断言其最终功能(如后门、窃密或挖矿)。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**局限与待验证**

1. 本次为纯静态档位,未执行样本,未取得任何运行时行为或网络观测。
2. _relay_ix 在样本内从未赋值,依赖外部运行时提供;按空值及数值 0..20,000,000 穷举均无法得到以 gzip 魔数(1f 8b 08)开头的有效明文,stage2 未能恢复,故无法确证最终载荷功能与真实家族。
3. family 仅为机制命名候选,不代表已确认的厂商命名,置信度低。
4. 样本面向 macOS(zsh 与 $HOME/Library/Caches),在 Windows 宿主环境无法原样运行;动态行为无法在本环境验证。
5. 未发现网络相关代码或 C2 配置,但不排除 stage2 才包含外联逻辑。

## 证据索引

<details>
<summary>展开 2 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 抽取 .zsh 文本的 47 条 ASCII 字符串,包含变量拆分定义、四个十六进制负载块、AES 解密管道与 print\|/bin/zsh 执行行,无 flag 命中。 |
| `ev-000002` | evidence.record | 纯静态反混淆脚本:还原命令拆分与解密链(_kb=1084、key=md5("1084"+k+_relay_ix)、AES-128-CTR、gunzip、/bin/zsh),并验证 _relay_ix 缺失导致 stage2 无法解密。 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
