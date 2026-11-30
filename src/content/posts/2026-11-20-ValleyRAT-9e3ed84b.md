---
title: "恶意样本分析：ValleyRAT（PE · exe · 9e3ed84b）"
published: 2026-11-20
draft: true
description: "恶意（置信度中）：ValleyRAT · dropper/loader/rat · 难度 hard · 静态反编译（动态执行未取得运行时行为）"
tags: ["ValleyRAT", "dropper", "loader", "rat", "PE"]
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **ValleyRAT**（存疑） · 置信度 **中**
> 
> 别名：Winos 4.0、Silver Fox RAT、银狐
> 
> 样本是完整的多级投递/侧加载/远控加载链：外层为 Nuitka onefile 封装，内含经 zlib 压缩并分片 base64 编码的 ZIP；解压后得到伪造版本的 Program.exe 与腾讯签名的 CrossLiveUpdate.exe、无签名的伪造 dbghelp.dll、Update.log。伪造 dbghelp.dll 借 CrossLiveUpdate.exe 的导入实现 DLL 侧加载，安装 LocalSystem 自启动服务、复制文件到 Program Files (x86)，并用内置 AES-256-CBC 密钥解密 Update.log 中的 shellcode 后执行；该 shellcode 连接 afsdsa[.]com:1380、发送握手 '23' 并接收/解密下一阶段。各层均由直接解码、解密和反汇编验证。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **ValleyRAT** · 别名 Winos 4.0、Silver Fox RAT、银狐 · _存疑_ |
| 置信度 | **中** |
| 行为类 | dropper · loader · rat |
| 难度 | hard |
| 首次出现 | 2026-11-20 01:10:12 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/9e3ed84b69ab04fa39b8218997cc14c3d429c895f66fe4550487ec0ba289ce99/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Nuitka一体化封装</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">内置载荷落地文档</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.009</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">侧加载伪造dbghelp</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1574.002</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">伪装正规软件版本</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1036.005</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">安装自启动服务</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1543.003</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `9e3ed84b69ab04fa39b8218997cc14c3d429c895f66fe4550487ec0ba289ce99` |
| MD5 | _未记录_ |
| 大小 | 4,872,704 字节（4.6 MB） |
| 类型 | PE · `exe` |

## 行为分析

共 **10** 条行为，每条都挂了证据，且全部静态可得。

### 1. Nuitka一体化封装

`T1027.009` · 置信度 **高** · 静态

外层 PE 为 Nuitka onefile 启动器，.rsrc 中 4.7MB RCDATA 载荷熵 7.999（zstd 压缩，KAY 签名），运行后释放 Program.exe 与 python39.dll、_socket.pyd 等 Python 运行时。

> **证据**：outer .rsrc 熵 7.999（ev-000009）；字符串 NUITKA_ONEFILE_PARENT / onefile_{PID}（0x24bb6、0x24c30）；KAY+28B52FFD @文件偏移 0x2ed6c，解压得 13,446,204 字节 onefile payload
> 
> **来源**：`ev-000009` · `ref:2ce24a6df9` · `ref:5b72a26e87`

### 2. 内置载荷落地文档

`T1027.009` · 置信度 **高** · 静态

Program.py 将 352 段 base64 常量（CHUNKS）拼接、zlib 解压为 316,813 字节 ZIP，并解压到 %USERPROFILE%\Documents\CodeFlow IDE，随后 subprocess.Popen 以该目录为 cwd 启动 CrossLiveUpdate.exe。

> **证据**：Program.exe 常量名 full_b64/raw_bin/zip_raw/base_dir/extract_dir/SUB_TARGET/Popen（0x357b85 起）；字符串 'uCodeFlow IDE'@0x3bf359、'upython.exe'@0x357ad7；脚本复现：352 段 base64→zlib(78da)→ZIP，含 CrossLiveUpdate.exe/dbghelp.dll/msvcp140.dll/Update.log
> 
> **来源**：`ref:2ce24a6df9` · `ref:5b72a26e87`

### 3. 侧加载伪造dbghelp

`T1574.002` · 置信度 **高** · 静态

内嵌的腾讯签名 CrossLiveUpdate.exe 仅导入 dbghelp.dll!MiniDumpWriteDump；同目录无签名伪造 dbghelp.dll 除该导出外还导出 RunPayload/CleanPayload，加载即执行恶意逻辑。

> **证据**：dbghelp.dll 导出 [CleanPayload 0x37c0, DebugCreate 0x1270, MiniDumpWriteDump 0x1280, RunPayload 0x37e0]；CrossLiveUpdate.exe 导入表仅 dbghelp!MiniDumpWriteDump；dbghelp 证书目录大小 0（未签名）
> 
> **来源**：`ref:5b72a26e87` · `ref:8153943eda` · `ref:d3da506d5d`

### 4. 伪装正规软件版本

`T1036.005` · 置信度 **高** · 静态

Program.exe 的版本信息伪装成 'TechSolutions Inc. / CodeFlow IDE / Professional productivity tool 1.13.162[.]0'；投递包内 CrossLiveUpdate.exe 为腾讯 iGame 平台自更新程序的合法签名二进制品，用来降低杀软与用户警觉。

> **证据**：Program.exe VS_VERSIONINFO；CrossLiveUpdate.exe 版本信息 '腾讯游戏iGame平台自更新程序' 与 DigiCert/Tencent Technology (Shenzhen) 签名链；PDB 路径 e:\Publish\Cross_proj\trunk\...\CrossLiveUpdate.pdb
> 
> **来源**：`ref:5b72a26e87` · `ref:10da3c1ddd`

### 5. 安装自启动服务

`T1543.003` · 置信度 **高** · 静态

伪造 dbghelp.dll 通过 OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA 创建并启动名为 'CrossLiveUpdate Service (Auto Run)' 的服务，服务账户为 LocalSystem（S-1-5-18），实现开机自启。

> **证据**：XOR(0x93)@RVA 0x1bc24 = 'CrossLiveUpdate Service (Auto Run)'；XOR(0x93)@0x1bbd4 = 'S-1-5-18'/'LocalSystem'；IAT ADVAPI32!OpenSCManagerA/CreateServiceA/ChangeServiceConfig2A/StartServiceA（0x326a/0x33b4/0x30f0）
> 
> **来源**：`ref:5b72a26e87` · `ref:d3da506d5d`

### 6. 投放文件到程序目录

`T1036.005` · 置信度 **高** · 静态

将 dbghelp.dll、msvcp140.dll、vcruntime140.dll、CrossLiveUpdate.exe 与 Update.log 复制到 C:\Program Files (x86)\，并用 CopyFileA/SetFileAttributesA 处理文件属性，为侧加载与服务持久化准备目录。

> **证据**：XOR(0x7d)@RVA 0x1bc92 = 'C:\Program Files (x86)\dbghelp.dll'；XOR(0x7d)@0x1bc70 区域含 dbghelp.dll/msvcp140.dll/Update.log；IAT KERNEL32!CopyFileA/SetFileAttributesA
> 
> **来源**：`ref:ed5d125d55` · `ref:d3da506d5d`

### 7. AES解密执行载荷

`T1027` · 置信度 **高** · 静态

从磁盘读取 Update.log（2,384 字节），用硬编码的 AES-256-CBC 密钥/IV 解密为 x86 shellcode，再 VirtualProtect 为可执行并 CreateThread 运行。

> **证据**：key=547256b719c07efa4d60dd9b890029aaad26f25fdbbfc1c088d19a551341bc17、iv=6d29efe0e68250ac5a348af37a0e79bf 由 0x36af 起 12 个 mov 立即数拼出；0x2330 BCryptOpenAlgorithmProvider/BCryptDecrypt + PKCS7 去填充；0x28d5 call kernel32!CreateThread(0,0,shellcode,0,0,0)
> 
> **来源**：`ref:6f44a29e55` · `ref:4e58c3552f` · `ref:5b72a26e87`

### 8. 连接C2下发指令

`T1095` · 置信度 **高** · 静态

解密出的 shellcode 动态解析 ws2_32 API，连接 afsdsa[.]com:1380，发送 3 字节握手 '23'，随后接收 C2 下发数据并按内置算法解密后在内存中调用，构成远程加载器。

> **证据**：shellcode 头 0x800 结构：host_len=11、port=0x564(1380)、flag=1，两段 'afsdsa[.]com'；握手 mov word [ebp-4],0x3233 @sc+0x340；反向配置 |p1:afsdsa[.]com|o1:1380|t1:1|p2:afsdsa[.]com|o2:1380|t2:1|...；recv 循环后 call 解密缓冲区
> 
> **来源**：`ref:5b72a26e87` · `ref:ff1db061e4`

### 9. 规避杀软与反调试

`T1622, T1518.001` · 置信度 **中** · 静态

模块调用 IsDebuggerPresent/CheckRemoteDebuggerPresent 检测调试器，并遍历进程查找 360tray.exe、360safe.exe、ZhuDongFangYu.exe（360 安全卫士主动防御）以规避安全软件。

> **证据**：IAT KERNEL32!IsDebuggerPresent；XOR(0x5b)@RVA 0x1bc54 + 邻接串 = 'CheckRemoteDebuggerPresent'；XOR(0xbf) 解出 360tray.exe/360safe.exe，XOR(0xbf) 解出 ZhuDongFangYu.exe；IAT CreateToolhelp32Snapshot/Process32FirstW/Process32NextW
> 
> **来源**：`ref:8153943eda` · `ref:d3da506d5d`

### 10. 切换用户会话执行

`T1134.001` · 置信度 **高** · 静态

通过 OpenProcessToken/DuplicateTokenEx/CreateProcessAsUserA 复制交互用户令牌，并以 WinSta0\Default 桌面在用户会话中启动进程，规避 Session 0 隔离。

> **证据**：IAT ADVAPI32!OpenProcessToken/DuplicateTokenEx/CreateProcessAsUserA、USERENV!CreateEnvironmentBlock、KERNEL32!WTSGetActiveConsoleSessionId；XOR(0x93)@RVA 0x1bbb4 = 'WinSta0\Default'
> 
> **来源**：`ref:d3da506d5d` · `ref:5b72a26e87`


## IOC（已去武器化）

### 网络

:::caution
**待动态验证**：上述地址为静态分析所得，分析环境网络隔离下未观察到成功的连接或会话，真实 C2 的响应与下发内容仍未知。
:::

| 类型 | 值 | 端口 | 角色 | 证据来源 | 动态观测 |
|:--|:--|--:|:--|:--|:--|
| tcp | `afsdsa[.]com` | 1380 | c2 | 静态 | ⏳ 未观测 |
| tcp | `afsdsa[.]com` | 1380 | c2 | 静态 | ⏳ 未观测 |

### 主机

**落地路径**

- `%USERPROFILE%\Documents\CodeFlow IDE\`
- `%USERPROFILE%\Documents\CodeFlow IDE\CrossLiveUpdate.exe`
- `%USERPROFILE%\Documents\CodeFlow IDE\dbghelp.dll`
- `%USERPROFILE%\Documents\CodeFlow IDE\Update.log`
- `C:\Program Files (x86)\dbghelp.dll`
- `C:\Program Files (x86)\CrossLiveUpdate.exe`
- `C:\Program Files (x86)\msvcp140.dll`
- `C:\Program Files (x86)\vcruntime140.dll`
- `C:\Program Files (x86)\Update.log`

**服务**

- `CrossLiveUpdate Service (Auto Run)`

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `afsdsa[.]com（p1/p2 两个端点同值）` | 是 | 静态 |
| `c2_port` | `1380（0x564，p1/p2 均为 1380）` | 是 | 静态 |
| `c2_transport` | `raw TCP；连接后发送 3 字节握手 '23' 再接收任务` | 是 | 静态 |
| `campaign_id` | `fz=单码; bb=1.0; bz=2026.11.12; jp=1` | 否 | 静态 |
| `encryption_algo` | `AES-256-CBC（Update.log shellcode；密钥/IV 硬编码于 dbghelp.dll RVA 0x36af）` | 是 | 静态 |
| `service_name` | `CrossLiveUpdate Service (Auto Run)` | 是 | 静态 |
| `install_path` | `C:\Program Files (x86)\` | 是 | 静态 |
| `drop_dir` | `%USERPROFILE%\Documents\CodeFlow IDE` | 是 | 静态 |

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 样本中未见文件加密、卷影删除或挖矿相关逻辑，不应归类为 ransomware、wiper 或 miner。
- 本次未取得任何真实 C2 会话或成功外联证据（动态沙箱未完成引爆），不能声称 afsdsa[.]com 已确认存活或样本已成功回连。
- 外层 Nuitka 程序仅是投递器，不应将其单独命名为独立家族；家族归属是基于 TTP 的候选并标注不确定。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 是（stage2 `ead8c7582f9c1087bdafdf6492c74d572fd21291540ec78437ab6ce2d0440f42`） |

**局限与待验证**

1. 动态沙箱在样本投放准备阶段失败（客体侧运行环境未就绪），未能取得进程、网络、内存或注册表/服务遥测；因此 reproduced=false，C2 与配置均来自静态解密，pending_dynamic_verify=true。
2. C2 域名 afsdsa[.]com 未做真实解析或外联（默认无网），端口/协议来自 shellcode 头部与反向配置的直接解码。
3. 最终远控模块由 C2 运行时下发，样本内不含完整 RAT 功能；家族归属（ValleyRAT/Winos 4.0）是基于 TTP 的候选，已标 uncertain。
4. 外层 Program.py 的 OPEN_URL 常量未能在二进制中定位，可能未被使用或由运行时拼接；未影响主投递链结论。
5. Program.exe 的 .rsrc 内另有约 3.5MB 数据块未完全归因，可能为构建残留或附加数据。
6. 本次未执行真机动态（PE 动态通道未成功），所有行为结论均为静态解码/反汇编证据。

## 证据索引

<details>
<summary>展开 13 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 哈希与指纹 | 样本 sha256/md5/sha1、imphash 4589b33620752985d6b49781e2a560d3、Rich header |
| `ev-000009` | scan.entropy | .rsrc 熵 7.999（4.7MB 压缩 onefile 载荷） |
| `ev-000013` | 字符串提取 | UTF-16 'onefile_{PID}'、NUITKA_ONEFILE_* 标识 |
| `ref:2ce24a6df9` | 字符串提取 | 外层字符串与 flag 候选（Nuitka onefile 特征） |
| `ref:fde75e9db5` | PE 结构解析 | 外层 PE 结构：AMD64/GUI/7 节，RCDATA 资源 4.7MB |
| `ref:5d0616e578` | 导入表解析 | 外层导入 SHFileOperationW/CreateProcessW/FindResourceA 等 83 项 |
| `ref:5b72a26e87` | script:analyze_stage2.py | 复现 onefile 解包、CHUNKS 解码、ZIP 解压、dbghelp 导出/字符串解码、AES 解密 Update.log、shellcode C2 配置提取 |
| `ref:ed5d125d55` | script:dbghelp_strings | XOR 解码得到 C:\Program Files (x86)\dbghelp.dll 等路径 |
| `ref:6f44a29e55` | script:disasm | 定位 0x36af 硬编码 AES 密钥/IV 写入 |
| `ref:4e58c3552f` | script:aes | AES-256-CBC 解密 Update.log，得到 x86 shellcode |
| `ref:ff1db061e4` | script:cfg | shellcode 反向配置 p1:afsdsa[.]com\|o1:1380\|... 与 C2 头部 |
| `ref:d3da506d5d` | script:iat | dbghelp IAT 解析：服务/令牌/进程/BCrypt API |
| `ref:10da3c1ddd` | script:version | Program.exe/CrossLiveUpdate.exe/dbghelp.dll 版本与签名目录信息 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
