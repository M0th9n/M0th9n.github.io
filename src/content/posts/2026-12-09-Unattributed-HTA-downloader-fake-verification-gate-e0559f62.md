---
title: "恶意样本分析：Unattributed HTA downloader / fake-verification gate（other · hta · e0559f62）"
listTitle: "downloader · e0559f62"
published: 2026-12-09
draft: false
description: "恶意（置信度中）：Unattributed HTA downloader / fake-verification gate · downloader · 难度 easy · 纯静态分析"
tags: ["downloader", "HTA", "Script"]
behaviors: ["downloader"]
formats: ["HTA", "Script"]
verdict: "恶意"
confidence: "中"
analysisMethod: "纯静态分析"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Unattributed HTA downloader / fake-verification gate**（存疑） · 置信度 **中**
> 
> 别名：Fake Cloudflare verification page、HTA dropper gate、Cloudflare-cloaked HTA delivery
> 
> 该文件虽以 .hta 扩展名分发，实际是一个仿 Cloudflare“One moment, please...”的浏览器校验页。去混淆后可见其采集 webdriver/headless、插件与 MIME 原型、语言、窗口尺寸等指纹；检测失败时把失败项回传，检测通过时把 URL 编码后的 hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta 作为 pdata 自动提交到同域随机端点，构成一条面向 HTA 载荷的投递/门禁链。文件本身不含本地命令执行或持久化代码，最终 HTA 未获取。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unattributed HTA downloader / fake-verification gate** · 别名 Fake Cloudflare verification page、HTA dropper gate、Cloudflare-cloaked HTA delivery · _存疑_ |
| 置信度 | **中** |
| 行为类 | downloader |
| 难度 | easy |
| 首次出现 | 2026-12-07 13:18:04 |
| 分析方法 | 纯静态分析 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/e0559f627ad93939ebe68e5e837a0950fb29ef7b47ba43bd7a8b5593ee25c20e/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">伪装验证页延时触发</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">检测自动化浏览器</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">校验插件语言指纹</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.001</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">轮转字符串表混淆</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">编码藏匿载荷地址</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `e0559f627ad93939ebe68e5e837a0950fb29ef7b47ba43bd7a8b5593ee25c20e` |
| MD5 | _未记录_ |
| 大小 | 12,381 字节（12.1 KB） |
| 类型 | other · `hta` |
| TLSH | `T11142284CE9D572E0E24353DD77AFA91A1265A5E32408CC40F84DADF47F1A38C822BF69` |

## 行为分析

共 **8** 条行为，每条都挂了证据，且全部静态可得。

### 1. 伪装验证页延时触发

`T1036.005` · 置信度 **高** · 静态

页面用 Cloudflare 风格“One moment, please...”加载动画伪装成真人校验页，并在 DOMContentLoaded 之后再用 setTimeout 等待 1000ms 才执行指纹检测与请求逻辑，拖延自动化分析。

> **证据**：off 406 <title>One moment, please...</title>；off 12280 引用 rocket-loader.min.js；主逻辑位于 0x3e8(1000ms) 的 setTimeout 内
> 
> **来源**：`ref:303667db9a` · `ref:c9cdabf190`

### 2. 检测自动化浏览器

`T1497.001` · 置信度 **高** · 静态

检查 window.webdriver、navigator.webdriver 以及 userAgent/appVersion 中的 headless、bytespider 关键字，识别无头浏览器、自动化驱动与部分爬虫。

> **证据**：off 7521/8587/8656 webdriver 判定；off 8715/8821 为 /headless|bytespider/i 正则；去混淆后对应 a0X.webdriverCheck/userAgentCheck/appVersionCheck
> 
> **来源**：`ref:c9cdabf190` · `ref:afe0864537`

### 3. 校验插件语言指纹

`T1497.001` · 置信度 **高** · 静态

比较 PluginArray/MimeTypeArray 的原型判断插件数组是否被伪造，检查 navigator.language 与 languages 是否为空，并检查 outerWidth/outerHeight 是否为 0，进一步筛除无头或伪装环境。

> **证据**：字符串表中 0x89=prototype、0x8a=mimeTypes、0x94=languages、0x8e=outerWidth；去混淆后对应 pluginArraySpoofing/mimeTypeArraySpoofing/noLanguage/zeroOuterDimensions
> 
> **来源**：`ref:afe0864537` · `ref:303667db9a`

### 4. 轮转字符串表混淆

`T1027` · 置信度 **高** · 静态

使用 64 项字符串数组、49 次轮转以及 parseInt 校验恢复字符串表，把 API 与属性名拆成 a0J(0xXX) 形式调用，增加静态阅读与特征匹配难度。

> **证据**：off 7521 起为 a0J/a0u 混淆函数与字符串数组；脚本执行前循环轮转 49 次，索引 0x64-0xa3 还原为真实字符串
> 
> **来源**：`ref:afe0864537` · `ref:c9cdabf190`

### 5. 编码藏匿载荷地址

`T1027` · 置信度 **高** · 静态

把外部 HTA 地址整体 URL 编码后存入变量 z（https%3A%2F%2Feasycryptos.org%2FNIR88J%2Ffuck_niggers_2.hta），避免明文 IOC 直接出现在常规字符串检索中。

> **证据**：off 11115 easycryptos[.]org、off 11142 fuck_niggers_2.hta；z 变量值为 URL 编码串，解码后为 hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta
> 
> **来源**：`ref:c9cdabf190` · `ref:c8d64b831f`

### 6. 回传失败指纹

`T1071.001` · 置信度 **高** · 静态

任一指纹检查返回 true 时，向 /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f 发起 GET，携带 id=a6105c0a611b41b08f1209506350279e、ts=1796649471、wsidchk=71、pdata 以及 failedChecks 失败项列表。

> **证据**：off 11166 /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f、off 11212 failedChecks；反混淆后为 new XMLHttpRequest.open('GET', l+'?'+V.toString) 并 send(null)
> 
> **来源**：`ref:c9cdabf190` · `ref:afe0864537`

### 7. 自动提交拉取载荷

`T1105` · 置信度 **高** · 静态

全部指纹检查通过时，构造隐藏表单字段 id=7fa3b767c460b54a2be4d49030b349c7、ts=1796649471、wsidchk=71、cttl=0、pdata=编码后的 HTA 地址，以 GET 提交到同域验证端点，由服务端在通过校验后返回/下发 HTA 载荷。

> **证据**：off 11456/11909 ts=1796649471；off 11212 failedChecks；pdata 字段写入 z 后 appendChild 并 form.submit，目标 action 为 off 11166 的 /z0f76… 路径
> 
> **来源**：`ref:c9cdabf190` · `ref:afe0864537`

### 8. 以 HTA 扩展诱导执行

`T1036.008` · 置信度 **高** · 静态

文件以 .hta 扩展名分发，内容却是 HTML/JS；在 Windows 上被双击时将由 mshta 解析执行，从而运行上述指纹校验与载荷投递逻辑。

> **证据**：文件名为 e0559f...c20e.hta；off 0 为 <!DOCTYPE html>，off 12280 引用 rocket-loader.min.js，未发现 PE/ELF 头
> 
> **来源**：`ref:3c724bb5a1` · `ref:c9cdabf190`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxps://easycryptos[.]org/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` | 443 | c2 | 静态 | ⏳ 未观测 |
| http | `hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta` | 443 | download | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `easycryptos[.]org` | 是 | 静态 |
| `c2_port` | `443` | 是 | 静态 |
| `c2_uri` | `/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f` | 是 | 静态 |
| `payload_url` | `hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta` | 是 | 静态 |
| `campaign_id` | `NIR88J` | 否 | 静态 |
| `challenge_id` | `7fa3b767c460b54a2be4d49030b349c7` | 否 | 静态 |
| `failed_report_id` | `a6105c0a611b41b08f1209506350279e` | 否 | 静态 |
| `verification_ts` | `1796649471` | 否 | 静态 |
| `wsidchk` | `71` | 否 | 静态 |
| `fingerprint_checks` | `webdriver,userAgent,appVersion,pluginArraySpoofing,mimeTypeArraySpoofing,noLanguage,zeroOuterDimensions` | 否 | 静态 |
| `encryption_algo` | `none（仅 URL 编码，无加密）` | 否 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxps://easycryptos[.]org/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f`、`hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta`（端口 443）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言该文件自身已下载、落地或执行了任何本地载荷；静态代码只发起浏览器表单/GET 请求，未包含本地命令执行、文件写入或持久化逻辑。
- 不能仅凭 pdata 中的 HTA 文件名归因到具体恶意家族（如 ClearFake、SocGholish、ClickFix 等），最终载荷未获取。
- 不能声称存在注册表写入、服务创建、计划任务或互斥体，这些在本文件中均未出现。
- 不能把浏览器侧的 webdriver/headless 检测写成“已在实际分析环境中检测到虚拟机”，本次未运行，只证明具备该检测能力。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 纯静态分析 |
| 脱壳 | 否 |

**未复现原因**：没有可用的动态宿主。

**局限与待验证**

1. 纯静态分析，未在浏览器或 mshta 宿主中引爆，未观察到任何网络请求、子进程或文件落地。
2. 外部载荷 hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta 未下载、未解析，无法确认其后续行为、持久化方式与最终家族。
3. 验证端点 /z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f 的实际响应未知；“提交 pdata 后由服务端下发 HTA”是基于参数语义与门禁结构的推断，未经网络验证。
4. 没有可用的遥测或运行产物（随附压缩包仅含该 .hta 本体），因此注册表、服务、计划任务等本地行为均未观测。
5. 所有网络 IOC 均来自静态字符串，未做真实解析或连接，标记为 static 且待动态复核。

## 证据索引

<details>
<summary>展开 6 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:c9cdabf190` | 静态字符串检索与哈希 | 定位 easycryptos[.]org(off 11115)、fuck_niggers_2.hta(off 11142)、/z0f76…(off 11166)、webdriver(off 7521)、headless(off 8715)、ts=1796649471(off 11456) 等关键偏移，并复核 sha256 与 md5。 |
| `ref:afe0864537` | 静态脚本去混淆 | 按样本自带的 64 项字符串数组与 49 次轮转算法重建字符串表，还原 a0X 指纹检测函数、GET 回传分支与隐藏表单提交分支。 |
| `ref:303667db9a` | 字符串抽取 | 抽取 131 条 ASCII 字符串，确认页面标题 One moment, please...、加载动画与脚本结构，未见 UTF-16 字符串。 |
| `ref:c8d64b831f` | 静态解码脚本 | 对 pdata 中的 URL 编码串解码，得到 hxxps://easycryptos[.]org/NIR88J/fuck_niggers_2[.]hta，并计算 wsidchk=71 与两个 id 常量。 |
| `ref:3c724bb5a1` | 文件类型识别 | file 识别为 HTML document（ASCII，超长行），扩展名为 .hta，大小 12381 字节。 |
| `ref:2c3395e934` | 随附压缩包清单 | 随附 zip 仅包含同名 .hta 一个文件，无额外载荷或运行产物。 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
