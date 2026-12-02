---
title: "恶意样本分析：Unattributed Go station-logistics simulator with Defender MpClient export masquerade（PE · exe · 19a702f6）"
published: 2026-11-29
draft: false
description: "灰色/PUA（置信度低）：Unknown Go station-logistics simulator with Defender MpClient export masquerade · benign · 难度 hard · 动态沙箱 + 静态反编译"
tags: ["PE"]
formats: ["PE"]
verdict: "灰色/PUA"
confidence: "低"
analysisMethod: "动态沙箱分析 + 静态反编译"
category: "恶意样本日报"
lang: "zh"
---

> [!CAUTION]
> **判定：灰色/PUA** · 家族 **Unknown Go station-logistics simulator with Defender MpClient export masquerade**（存疑） · 置信度 **低**
> 
> 样本是一个经强混淆的 Go 共享库，导出表刻意仿冒 Windows Defender 的 MpClient 组件接口，具备明显的伪装与规避分析特征；但静态反编译与纯仿真执行显示其可见功能是站点/货运库存模拟（初始化站点、记录货运、计算库存与审计），未观察到文件、注册表、网络、持久化或注入行为。因此判定为潜在不受欢迎程序，而非已证实功能的恶意软件。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Unknown Go station-logistics simulator with Defender MpClient export masquerade** · _存疑_ |
| 置信度 | **低** |
| 行为类 | benign |
| 难度 | hard |
| 首次出现 | 2026-11-29 06:40:23 |
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">仿冒 Defender 导出</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">混淆 Go 符号与模块名</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">以共享库等待宿主加载</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="184" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">加载时初始化并创建线程</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="173" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="188" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
<circle cx="26" cy="234" r="7" fill="#e11d48" fill-opacity="1"/>
<circle cx="26" cy="234" r="12" fill="none" stroke="#e11d48" stroke-opacity="0.35" stroke-width="2"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">输出站点模拟文本</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<rect x="586" y="223" width="54" height="22" rx="11" fill="#e11d48" fill-opacity="0.12" stroke="#e11d48" stroke-opacity="0.5"/>
<text x="613" y="238" fill="#e11d48" font-size="11.5" text-anchor="middle" font-weight="600">动态观测</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a` |
| MD5 | _未记录_ |
| 大小 | 5,821,832 字节（5.6 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **8** 条行为，每条都挂了证据；其中 **6** 条静态可得、**2** 条经动态分析取得。

### 1. 仿冒 Defender 导出

`T1036` · 置信度 **高** · 静态

样本导出表包含 MpAllocMemory、MpClientUtilExportFunctions、MpConfigOpen/MpConfigGetValue/MpConfigSetValue 等与 Windows Defender MpClient 组件同名的接口，但导出 DLL 名称为通用的 file.exe，不是 MpClient.dll。

> **证据**：PE 导出目录 .edata：MpConfigOpen rva 0x2b7d00、MpAllocMemory rva 0x2b7c40；导出 DLL 名 file.exe
> 
> **来源**：`ref:f47bb68ca7` · `ref:365a480530`

### 2. 混淆 Go 符号与模块名

`T1027` · 置信度 **高** · 静态

二进制由 Go 1.25.4 构建，主包函数名被替换为随机标识（如 main.kvolu、main.Ozpttjg.Saicnzv），模块路径为随机串 YukgvKfLRDaiDlQeF，并启用 -trimpath 与 c-shared 构建。

> **证据**：Go buildinf：path YukgvKfLRDaiDlQeF，build -trimpath=true -buildmode=c-shared；pclntab 中 main.* 随机命名
> 
> **来源**：`ref:3ed7ec0669` · `ref:68115b8667` · `ref:d44102ccf3`

### 3. 以共享库等待宿主加载

`T1574.002` · 置信度 **中** · 静态

PE 头标记 IMAGE_FILE_DLL，入口为 DllMainCRTStartup，构建模式为 c-shared，设计为由外部宿主加载后运行 Go 主逻辑；本次未发现具体宿主或侧加载落点。

> **证据**：characteristics=IMAGE_FILE_DLL；entry rva 0x1350 DllMainCRTStartup；build -buildmode=c-shared
> 
> **来源**：`ref:1d99bcc175` · `ref:3ed7ec0669`

### 4. 加载时初始化并创建线程

`T1106` · 置信度 **高** · 动态

仿真执行时初始化临界区、分配 TLS、创建运行时线程并动态加载 bcryptprimitives.dll，随后进入主逻辑。

> **证据**：动态仿真：InitializeCriticalSection / TlsAlloc / CreateThread / LoadLibraryExW(bcryptprimitives.dll)
> 
> **来源**：`ref:c03b8c3e01`

### 5. 输出站点模拟文本

`T1106` · 置信度 **高** · 动态

主逻辑通过 WriteFile 向标准输出写入大量站点/货运模拟字符串（如 STATION OVERVIEW、Orbital freight ... complete、Inventory ... after moves），随后调用 ExitProcess(2) 结束进程。

> **证据**：动态仿真：GetStdHandle/WriteFile 约 100 次，末尾 ExitProcess(2)
> 
> **来源**：`ref:c03b8c3e01`

### 6. 含反调试探测特征

`T1622` · 置信度 **低** · 静态

静态特征扫描命中 GetThreadContext 导入以及 rdtsc、int 2Dh、cpuid 指令片段，可能具备调试/虚拟机探测能力，但这些也可能是 Go 运行时与编译器生成的代码。

> **证据**：静态扫描：GetThreadContext 导入；rdtsc @rva 0x2d259；int 2Dh @rva 0xca0af；cpuid @rva 0x2c28
> 
> **来源**：`ref:d0e81fc250`

### 7. 维护商品库存账本

`T1106` · 置信度 **高** · 静态

Ybusadii 按商品名在结构表中查找并累加库存，负库存时返回 movement rejected: negative stock for 错误，并生成 %s %s %+d -> %d 形式的移动记录。

> **证据**：反编译 main.(*Ozpttjg).Ybusadii：字符串 "movement rejected: negative stock for "、格式 "%s %s %+d -> %d"
> 
> **来源**：`ref:974fbbbdf6`

### 8. 对库存结构排序

`T1106` · 置信度 **高** · 静态

Saicnzv 复制商品结构切片并使用 sort.Slice 按比较器排序，结果回传给报表/审计逻辑。

> **证据**：反编译 main.(*Ozpttjg).Saicnzv：runtime.growslice + sort.Slice + 比较器 func1
> 
> **来源**：`ref:a216c73c5d`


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
| `embedded_station_id` | `SID-ORBITAL-VAULT-7F3A91` | 否 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能仅凭导出表出现 MpAllocMemory/MpClientUtilExportFunctions/MpConfig* 就断定样本会篡改或关闭 Windows Defender——未观察到任何 Defender 配置访问、注册表写入或相关调用链。
- 不能仅凭 Go 符号混淆、c-shared 形态和带反调试指令片段就判定其为恶意加载器或注入器——未观察到注入、持久化或网络行为。
- 不能把仿真中写入标准输出的站点/货运文本当作 C2 通信或加密配置——字符串语义与代码逻辑均指向本地物流模拟。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 动态沙箱分析 + 静态反编译 |
| 脱壳 | 否 |

**局限与待验证**

1. 样本是 IMAGE_FILE_DLL 共享库，未在真实 Windows 沙箱中由宿主加载引爆，reproduced=false；动态行为仅来自仿真执行。
2. 主函数体量很大（单文件 main.go 行号超过 1.7 万行），仅对排序、库存移动、C 导出包装和主流程的一部分进行了反编译核对，未逐行穷尽全部函数。
3. 仿真环境下标准输出句柄无效，控制台文本存在指针解析误差与截断，程序以退出码 2 结束，因此输出内容的完整语义无法完全还原。
4. 未获得厂商引擎、签名或公开沙箱情报，family 只能给出候选描述，无法确认具体家族。

## 证据索引

<details>
<summary>展开 15 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ref:3d384b1160` | 样本分诊 | 哈希、节区熵、导入导出规模与加壳评分（无壳） |
| `ref:1d99bcc175` | PE 结构解析 | PE64 DLL 结构：19 个节、entry rva 0x1350、IMAGE_FILE_DLL |
| `ref:f47bb68ca7` | pe.exports | 13 个导出，含 MpAllocMemory/MpClientUtilExportFunctions/MpConfig*，dll_name=file.exe |
| `ref:3d4ea6d919` | 导入表解析 | 仅 KERNEL32/msvcrt 共 80 个导入，含 GetThreadContext/VirtualAlloc/VirtualProtect 等 |
| `ref:3ed7ec0669` | script | 解析 Go buildinf：go1.25.4、path YukgvKfLRDaiDlQeF、-buildmode=c-shared、-trimpath=true |
| `ref:68115b8667` | script | 解析 pclntab，定位 main.main 及主包函数 RVA；main.main rva 0x13bf60 |
| `ref:8f7f89874b` | script | 字符串扫描命中 SID-ORBITAL-VAULT-7F3A91、STATION OVERVIEW、Orbital freight 等 |
| `ref:77a14da6ac` | 字符串提取 | ASCII 字符串 11857 条、无 flag 命中，主题为站点/货运模拟 |
| `ref:325bcc32f8` | 密码学常量识别 | 未命中 AES/SHA/MD5/TEA/CRC/base64 常量 |
| `ref:d0e81fc250` | unpack.antidebug | 静态命中 GetThreadContext、rdtsc、int 2Dh、cpuid 片段 |
| `ref:c03b8c3e01` | dyn.run | 仿真执行：创建线程、加载 bcryptprimitives.dll、约 100 次 WriteFile 输出模拟文本、ExitProcess(2)，无文件/网络/注册表事件 |
| `ref:0a139657b8` | unpack.detect | 未发现加壳，packing score 0 |
| `ref:974fbbbdf6` | decompile.function | main.(*Ozpttjg).Ybusadii：商品库存累加与负库存错误 |
| `ref:a216c73c5d` | decompile.function | main.(*Ozpttjg).Saicnzv：复制切片并 sort.Slice 排序 |
| `ref:365a480530` | decompile.function | MpConfigOpen：cgo crosscall2 包装，调用 Go 侧 MpConfigOpen 回调 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
