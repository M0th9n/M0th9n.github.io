---
title: "恶意样本分析：libEGL Proxy DLL Loader（PE · exe · fb4d3907）"
listTitle: "libEGL Proxy DLL Loader · fb4d3907"
published: 2026-12-17
draft: false
description: "恶意（置信度中）：libEGL Proxy DLL Loader · loader/downloader/injector · 难度 medium · 静态反编译（动态执行未取得运行时行为）"
tags: ["libEGL Proxy DLL Loader", "loader", "downloader", "injector", "PE"]
family: "libEGL Proxy DLL Loader"
behaviors: ["loader", "downloader", "injector"]
formats: ["PE"]
verdict: "恶意"
confidence: "中"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **libEGL Proxy DLL Loader**（存疑） · 置信度 **中**
> 
> 别名：libEGL.dll proxy loader、PayloadThread downloader
> 
> 静态反编译完整还原恶意调用链：DllMain 在进程附加时创建 PayloadThread，休眠 5000 毫秒后向 api[.]lelele[.]kdns[.]fr:8001 发起 HTTP GET /payload.bin 下载第二阶段；下载内容大于 511 字节时，通过 NtCreateSection/NtMapViewOfSection 映射系统 DLL，遍历可执行节并以 VirtualProtect 改为可写后 memcpy 覆写，再恢复可执行权限并 CreateThread 执行，属于代理 DLL 加载器与模块覆写注入链。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **libEGL Proxy DLL Loader** · 别名 libEGL.dll proxy loader、PayloadThread downloader · _存疑_ |
| 置信度 | **中** |
| 行为类 | loader · downloader · injector |
| 难度 | medium |
| 首次出现 | 2026-12-16 18:15:23 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/fb4d390710f0c87507979ad156ac2e2ff3cb961b463c4baa7d30919c2fb0f5e8/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">转发 libEGL 导出</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">加载即创建线程</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">延时五秒再回连</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1497.003</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">HTTP 拉取第二阶段</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1071.001</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">调用 ntdll 节映射</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1106</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `fb4d390710f0c87507979ad156ac2e2ff3cb961b463c4baa7d30919c2fb0f5e8` |
| MD5 | _未记录_ |
| 大小 | 66,264 字节（64.7 KB） |
| 类型 | PE · `exe` |
| IMPHASH | `edd5f0ea5189d76f30c9c32bd9e26714` |
| TLSH | `T1F35373D5BFC85D97EE45237823FA81622BBEB99046134F636524C6310F03BE279E9706` |
| 编译时间 | 2026-12-12 11:44:34 UTC |
| 数字签名 | 无签名表 |
| 节区最高熵 | 5.65（`.text`） |
| PDB 路径 | _未记录_ |

## 行为分析

共 **7** 条行为，每条都挂了证据，且全部静态可得。

### 1. 转发 libEGL 导出

`T1574.002` · 置信度 **高** · 静态

样本以 libEGL.dll 名义提供 115 个 egl* 导出，全部为转发器并指向 libEGL_orig.<同名函数>，可被依赖 EGL 的宿主程序正常加载而保持导出面完整。

> **证据**：.edata 导出表 115 个命名转发器（libEGL_orig.*）；字符串偏移 15526 为 'libEGL.dll'
> 
> **来源**：`ev-000021` · `call:call_0eab0944a1b64dd583b767c6` · `call:call_349e16c0c4b54fe087cbd7e9`

### 2. 加载即创建线程

`T1106` · 置信度 **高** · 静态

DllMain 在 DLL_PROCESS_ATTACH（param_2 == 1）分支调用 DisableThreadLibraryCalls，并 CreateThread 启动 PayloadThread 后立即 CloseHandle，使宿主加载 DLL 时自动进入后台逻辑。

> **证据**：DllMain @ 0x253091b40（RVA 0x1b40）调用 CreateThread(PayloadThread)；PayloadThread 入口 0x253091820（RVA 0x1820）
> 
> **来源**：`ev-000022` · `call:call_87ac50b9c583454994577336`

### 3. 延时五秒再回连

`T1497.003` · 置信度 **高** · 静态

PayloadThread 入口先执行 Sleep(5000)，固定延迟后再进入下载逻辑，属于基于时间的执行延迟规避。

> **证据**：PayloadThread @ 0x253091820 开头 call Sleep(5000)
> 
> **来源**：`ev-000023` · `call:call_868fcd090b724d5bb0a34673`

### 4. HTTP 拉取第二阶段

`T1071.001` · 置信度 **高** · 静态

http_get.constprop.0 调用 WSAStartup 与 getaddrinfo 解析 api[.]lelele[.]kdns[.]fr:8001，connect 成功后发送 GET /payload.bin HTTP/1.1（Host: api[.]lelele[.]kdns[.]fr、User-Agent: Mozilla/5.0、Accept: */*、Connection: close），循环 recv 并用 realloc 扩容缓冲；随后定位 CRLFCRLF 并 memmove 剥离响应头，仅当正文长度大于 511 字节时返回给上层。

> **证据**：http_get.constprop.0 @ 0x2530915a0；字符串偏移 10851 'api[.]lelele[.]kdns[.]fr'、10870 '/payload.bin'、10888 'GET %s HTTP/1.1'；导入 getaddrinfo/connect/send/recv
> 
> **来源**：`ev-000024` · `ev-000021` · `call:call_87535b913d4c4137b330bc33`

### 5. 调用 ntdll 节映射

`T1106` · 置信度 **高** · 静态

PayloadThread 通过 GetModuleHandleW(L"ntdll.dll") 与 GetProcAddress 动态解析 NtCreateSection 和 NtMapViewOfSection，绕过导入表直接使用原生节对象映射接口。

> **证据**：PayloadThread @ 0x253091820: GetModuleHandleW("ntdll.dll") -> GetProcAddress("NtCreateSection") -> GetProcAddress("NtMapViewOfSection")
> 
> **来源**：`ev-000023` · `ev-000021`

### 6. 映射五个系统 DLL

`T1055` · 置信度 **高** · 静态

依次尝试 CreateFileW 打开 C:\Windows\System32\ 下的 shell32.dll、comctl32.dll、mshtml.dll、ole32.dll、msvcrt.dll，经 NtCreateSection/NtMapViewOfSection 映射为映像并校验 MZ/PE 头与节表，选择第一个可执行且节大小不小于载荷长度的节区作为载体。

> **证据**：STOMP_HOSTS 指针数组位于 RVA 0x5360（结束于 0x5288 之后的数据边界）；5 个 UTF-16 路径文件偏移 11032/11096/11168/11232/11296；PayloadThread @ 0x253091820 节表遍历 (*(byte*)(lVar9+0x27) & 0x20)
> 
> **来源**：`ev-000023` · `ev-000021` · `call:call_b7ef3ac2c8c5492989d0a3be`

### 7. 覆写可执行节执行

`T1055` · 置信度 **高** · 静态

对选中的可执行节先 VirtualProtect 设为 PAGE_EXECUTE_READWRITE（0x40），memcpy 写入下载载荷，再 VirtualProtect 恢复 PAGE_EXECUTE_READ（0x20），最后 CreateThread 以节区起始地址为入口执行并 CloseHandle，构成模块覆写注入。

> **证据**：PayloadThread @ 0x253091820: VirtualProtect(0x40) -> memcpy(_Src,_Size) -> VirtualProtect(0x20) -> CreateThread(sectionVA)
> 
> **来源**：`ev-000023` · `call:call_868fcd090b724d5bb0a34673`


## IOC（已去武器化）

### 网络

> 分级口径：网络目标均为样本特异地址，按 **高置信** 处理；「动态观测」列标出是否已在受控环境验证。

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| http | `hxxp://api[.]lelele[.]kdns[.]fr:8001/payload[.]bin` | 8001 | download | 静态 | ⏳ 未观测 |

### 主机

- **未恢复任何主机 IOC。**

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `api[.]lelele[.]kdns[.]fr` | 是 | 静态 |
| `c2_port` | `8001` | 是 | 静态 |
| `c2_uri` | `/payload[.]bin` | 是 | 静态 |
| `http_method` | `GET` | 是 | 静态 |
| `http_user_agent` | `Mozilla/5.0` | 否 | 静态 |
| `load_delay_ms` | `5000` | 否 | 静态 |
| `minimum_payload_size` | `512` | 否 | 静态 |
| `proxy_export_count` | `115（全部转发至 libEGL_orig.<egl*>）` | 是 | 静态 |
| `stomp_hosts` | `C:\Windows\System32\shell32.dll; C:\Windows\System32\comctl32.dll; C:\Windows\System32\mshtml.dll; C:\Windows\System32\ole32.dll; C:\Windows\System32\msvcrt.dll` | 是 | 静态 |
| `injection_apis` | `NtCreateSection; NtMapViewOfSection; VirtualProtect; memcpy; CreateThread` | 是 | 静态 |

## 检测与缓解建议

- **网络侧**：阻断或重点监控 `hxxp://api[.]lelele[.]kdns[.]fr:8001/payload[.]bin`（端口 8001）；结合 DNS/代理日志回溯同目标的历史解析与连接。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不得宣称已观测到第二阶段载荷 /payload.bin 的下载、执行或持久化：本次分析未取得真实运行时会话或载荷内容，相关行为仅由静态反编译推得。
- 不得将 overlay（31960 字节）判定为反射加载器或可执行第二阶段：其起始为 .file 的 DWARF 调试信息段，未发现 MZ/PE 头。
- 不得仅凭导入表中存在 GetProcAddress/LoadLibraryA 或 TLS 回调，就断言样本执行了 DLL 侧载或持久化；导出转发与 DllMain 线程创建须结合 0x253091b40 / 0x253091820 调用链理解。
- 不得将 api[.]lelele[.]kdns[.]fr 标为已建立会话的 C2；当前仅有静态配置证据，pending_dynamic_verify 为 true。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**未复现原因**：没有可用的动态宿主。

**局限与待验证**

1. 未开展可取得运行时行为的动态沙箱分析，未观测实际网络会话、内存覆写或第二阶段执行；reproduced 为 false，所有行为结论均来自静态反编译与控制流证据。
2. 本次样本为 DLL，需外部宿主加载后由 DllMain 触发；动态通道未取得运行时行为，按 no_host 记录 behavior_cause。
3. C2 域名、端口与 URI 为静态字符串及反编译提取，未取得 HTTP 响应或会话，recoverability 为 static 且 pending_dynamic_verify 为 true。
4. 第二阶段载荷未获取，其具体功能、持久化与后续行为未知；家族名称无法与公开命名核对，family 为候选名并标记 uncertain 为 true。
5. 五条系统 DLL 路径为样本内嵌的注入载体候选；样本仅在映射后的内存视图覆写可执行节，静态分析不能证明其修改磁盘文件。
6. TLS 回调 0/1 为 MinGW CRT 初始化例程，存在 TLS 回调本身不构成持久化或恶意行为证据。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000022` | decompile.function | 反编译 DllMain @ RVA 0x1b40：DLL_PROCESS_ATTACH 时创建 PayloadThread |
| `ev-000023` | decompile.function | 反编译 PayloadThread @ RVA 0x1820：Sleep 后下载并覆写系统 DLL 可执行节执行 |
| `ev-000024` | decompile.function | 反编译 http_get.constprop.0 @ RVA 0x15a0：连接 api[.]lelele[.]kdns[.]fr:8001 获取 /payload.bin |
| `ev-000021` | 字符串提取 | 提取 C2 域名、URI、HTTP 请求模板与 5 个系统 DLL 路径 |
| `ev-000025` | decompile.function | TLS 回调 0 为 MinGW CRT 初始化逻辑，非恶意入口 |
| `ev-000026` | decompile.function | TLS 回调 1 为 MinGW CRT 初始化逻辑，非恶意入口 |
| `call:call_0eab0944a1b64dd583b767c6` | PE 结构解析 | PE 结构：AMD64 DLL，入口 RVA 0x12ef，18 节，115 导出，存在 overlay |
| `call:call_87535b913d4c4137b330bc33` | 导入表解析 | 导入 WS2_32 网络 API 与 KERNEL32 线程/内存 API |
| `call:call_349e16c0c4b54fe087cbd7e9` | decompile.symbols | 函数/字符串清单：PayloadThread、http_get、STOMP 宿主路径与转发导出 |
| `call:call_b7ef3ac2c8c5492989d0a3be` | script | overlay 位于文件偏移 34304，共 31960 字节，以 .file (DWARF) 开头且无 MZ/PE 头；确认 STOMP_HOSTS 指针数组位于 RVA 0x5360 |
| `call:call_f0ce7d9358c54282933eb288` | unpack.detect | 未检测到加壳/保护器信号 |
| `call:call_f6d0773f8b3d4cb19cc45efa` | 样本分诊 | 哈希/熵/分诊：无结构异常、packing score 0，导入含 WS2_32 |
| `dynamic_plan:fb4d3907` | PE 结构解析 | 纯字节预检类型 pe_dll，建议档位 windows_sandbox，反调试分级 none |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
