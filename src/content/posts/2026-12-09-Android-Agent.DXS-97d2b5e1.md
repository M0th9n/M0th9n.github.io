---
title: "恶意样本分析：Android/Agent.DXS（ELF · elf · 97d2b5e1）"
listTitle: "stealer/rat/banker · 97d2b5e1"
published: 2026-12-09
draft: false
description: "恶意（置信度低）：Android/Agent.DXS · stealer/rat/banker · 难度 hard · 静态反编译（动态执行未取得运行时行为）"
tags: ["stealer", "rat", "banker", "ELF"]
behaviors: ["stealer", "rat"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "静态反编译（动态执行未取得运行时行为）"
category: "恶意样本日报"
lang: "zh"
---

> [!WARNING]
> **判定：恶意** · 家族 **Android/Agent.DXS**（存疑） · 置信度 **低**
> 
> 别名：Mark5u、owldbj、DXS
> 
> 对该 Android AArch64 JNI 共享库的反编译与内置数据静态解密显示：JNI_OnLoad 先调用伴生库初始化，再注册 native 方法 classesIiemx(I)V；该方法用混淆表继续动态注册大量 native 接口，并以 0xCB99 处 32 字节密钥循环 XOR 解密 .data 中 0x2C91C 字节资源表。解密表明确包含支付/凭据采集(InputExtractEngine、PaymentDataStore、password_capture)、无障碍 UI 自动化与遮挡层、屏幕/摄像头采集、短信读写、文件上传、HTTP/WebSocket+HMAC/Token 通信、无线 ADB 开启及 libdxs.so 部署到 /data/local/tmp 等能力，具备明确的远程控制与信息窃取意图，判定为恶意。

## 速览

| 项目 | 内容 |
|:--|:--|
| 家族 | **Android/Agent.DXS** · 别名 Mark5u、owldbj、DXS · _存疑_ |
| 置信度 | **低** |
| 行为类 | stealer · rat · banker |
| 难度 | hard |
| 首次出现 | 2026-12-06 20:02:02 |
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 来源 | [MalwareBazaar](https://bazaar.abuse.ch/sample/97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a/) |

## 攻击链

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="攻击链概览" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">XOR解密内置资源</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">动态注册JNI方法</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1575</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">加载混淆伴生库</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1407</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">无障碍驱动UI自动化</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1417</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">屏幕与摄像头采集</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1512</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">静态</text>
</svg>

## 样本标识

| 项目 | 值 |
|:--|:--|
| SHA-256 | `97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a` |
| MD5 | _未记录_ |
| 大小 | 1,206,288 字节（1.2 MB） |
| 类型 | ELF · `elf` |
| TLSH | `T1AB454A59AAC8BF2FC8D79CF54AC800FBC137D908AF0B9A573E669967B8933D41711214` |

## 行为分析

共 **11** 条行为，每条都挂了证据，且全部静态可得。

### 1. XOR解密内置资源

`T1027` · 置信度 **高** · 静态

FUN_001a3544 以 .rodata 0xCB99 处 32 字节密钥对 .data(rva 0xFB6B0、长度 0x2C91C) 循环 XOR 解密，把 182556 字节密文还原为 UTF-8 字符串/资源表，解密后熵由 7.84 降至 5.77。

> **证据**：0x1a3544 处 XOR 循环（uVar2 & 0x1f），密钥 0xCB99，数据 0x1FB6B0，长度 0x2C91C；解密脚本输出 stage1_data_dec.bin
> 
> **来源**：`ev-000004` · `ev-000010`

### 2. 动态注册JNI方法

`T1575` · 置信度 **高** · 静态

JNI_OnLoad 取得 JNIEnv 后调用伴生库初始化函数 xecoUe6qV5V2q，并通过 RegisterNatives 注册 classesIiemx(I)V；该入口(FUN_001a363c)再按混淆描述表为多个类动态注册 native 方法，隐藏真实导出面。

> **证据**：JNI_OnLoad @0x1f10ec 调用 (*env+0x6b8)=RegisterNatives；FUN_001a363c @0x1a363c 按 param_3 索引 0xC BBC 表构建方法表；方法名 classesIiemx 签名 (I)V
> 
> **来源**：`ev-000002` · `ev-000007`

### 3. 加载混淆伴生库

`T1407` · 置信度 **高** · 静态

样本 DT_NEEDED 包含 libnmmsw.so 与 libnmwp.so，并从其中导入 ue0TkpaOnkYP、onjv3lNNajwvjJ、xecoUe6qV5V2q、gVm 等随机命名符号；核心逻辑被拆分到伴生库，主库仅承担 JNI 桥接与初始化。

> **证据**：elf_imports: needed=[libnmmsw.so,libnmwp.so,...]，随机符号 ue0TkpaOnkYP/onjv3lNNajwvjJ/xecoUe6qV5V2q/gVm；JNI_OnLoad 首调 xecoUe6qV5V2q
> 
> **来源**：`ref:4bde6c8e85` · `ev-000002`

### 4. 无障碍驱动UI自动化

`T1417` · 置信度 **高** · 静态

解密表包含 AccessibilityNodeInfo、UiAutomation、TouchOverlay/ServerOverlay、点击/滑动/查找控件与“无障碍服务未连接”等字符串，表明通过无障碍服务读取界面节点并自动点击、输入与覆盖窗口。

> **证据**：解密表偏移 0x9c00/0xdd00/0x13200 附近：AccessibilityNodeInfo、TouchOverlay、ServerOverlay、findAccessibilityNodeInfosByViewId、无障碍服务未连接
> 
> **来源**：`ev-000010`

### 5. 屏幕与摄像头采集

`T1512` · 置信度 **高** · 静态

解密表包含 ScreenModule、MediaProjection、createVirtualDisplay、createCaptureSession、ImageReader 与摄像头枚举错误信息，具备屏幕串流与摄像头取图能力。

> **证据**：解密表 ScreenModule 类描述符与 createVirtualDisplay/createCaptureSession/createCaptureRequest/acquireLatestImage 等 API 名
> 
> **来源**：`ev-000010`

### 6. 读取与发送短信

`T1582` · 置信度 **高** · 静态

解密表包含 content://sms 各表、SmsManager、SMS_READ/SMS_SEND/SMS_SEND_ALL 与 READ_SMS/SEND_SMS 权限字符串，可读取会话并代发短信。

> **证据**：解密表 content://sms/inbox、content://mms-sms/conversations、SMS_READ、SMS_SEND、android.permission.SEND_SMS
> 
> **来源**：`ev-000010`

### 7. 窃取支付与凭据

`T1417` · 置信度 **中** · 静态

解密表包含 features/payment/InputExtractEngine、PaymentDataStore、PaymentCapture、payment_strategies、password_capture 与锁屏口令输入节点，指向支付输入与设备凭据采集。

> **证据**：解密表 com/mark5u/owldbj/set/features/payment/* 与 credential/*、password_capture、payment_data、:id/pinEntry
> 
> **来源**：`ev-000010`

### 8. 开启无线ADB并投放

`T1623` · 置信度 **高** · 静态

解密表包含 settings put global adb_enabled 1 / adb_wifi_enabled 1、ADB TLS 配对(_adb-tls-connect._tcp)、adb_cert.pem/adb_key.pk8，以及把 libdxs.so 写入 /data/local/tmp/dxs、chmod 755、pidof/pkill 的 shell 命令，用于开启无线调试并投放本地模块。

> **证据**：解密表 /data/local/tmp/dxs、lib/arm64-v8a/libdxs.so、settings put global adb_enabled 1、chmod 755 /data/local/tmp/dxs；.rodata 0x3C6B8 附近存在 AUTH/CNXN/STLS/OKAY 等 ADB 协议常量
> 
> **来源**：`ev-000010` · `ev-000001`

### 9. 上传数据到远端

`T1041` · 置信度 **高** · 静态

解密表包含 FILE_UPLOAD、data_upload_cache、deleteAfterSend、x-k/x-t/x-v 请求头、HMAC/Token 刷新与 ws/wss 通道，显示采集数据经 HTTP/WebSocket 上传并在成功后删除本地缓存。

> **证据**：解密表 FILE_UPLOAD、data_upload_cache、deleteAfterSend、x-k/x-t/x-v、generateSignature、Token 刷新异常、ws://、wss://
> 
> **来源**：`ev-000010`

### 10. 探测设备与模拟器

`T1426` · 置信度 **高** · 静态

解密表包含 ro.kernel.qemu、ro.boot.qemu、generic_x86/genymotion、厂商与机型字段(ro.product.*、brand、manufacturer、sdk)采集，用于设备画像与运行环境识别。

> **证据**：解密表 ro.kernel.qemu、ro.boot.qemu、generic_x86、genymotion、ro.product.marketname、manufacturer、sdk
> 
> **来源**：`ev-000010`

### 11. 配置后台自启动

`T1398` · 置信度 **中** · 静态

解密表包含 BOOT_COMPLETED、ANR_RESTART/CRASH_RESTART/FAST_RESTART 组件名及“自启动”“后台运行”“电池优化”设置流程，表明具备开机与崩溃后自启的持久化设计。

> **证据**：解密表 com.mark5u.owldbj.set.ANR_RESTART/CRASH_RESTART/FAST_RESTART、BOOT_COMPLETED、自启动、后台运行
> 
> **来源**：`ev-000010`


## IOC（已去武器化）

### 网络

:::note
**未恢复任何 C2 / 网络 IOC**（原因见文末「分析方法与局限」）。
:::

### 主机

> 自动分级：**高置信** = 样本特异、可直接用于告警/阻断；**上下文** = 受影响路径/环境依赖，仅作排查参考。

**落地路径**

- `/data/local/tmp/dxs`（高置信）
- `/data/local/tmp/tpx`（高置信）
- `/data/local/tmp/dxs.log`（高置信）
- `/data/local/tmp/dxs.port`（高置信）
- `/data/local/tmp/adb_debug_port`（高置信）
- `lib/arm64-v8a/libdxs.so`（高置信）

### 配置

| 键 | 值 | 必需 | 证据来源 |
|:--|:--|:--|:--|
| `c2_hosts` | `未内置；运行时由远端下发（解密表含“服务器地址未配置”“无服务器地址 跳过配置推送”）` | 是 | 静态 |
| `transport` | `HTTP 与 WebSocket（解密表含 ws://、wss://、hxxp://、SocketClient、WebSocket未连接）` | 是 | 静态 |
| `auth_scheme` | `token 刷新 + HMAC/签名，请求头 x-k / x-t / x-v（解密表含 generateSignature、generateNonce、hmac、sign、Token 刷新异常）` | 是 | 静态 |
| `encryption_algo` | `AES/RSA/Ed25519（BouncyCastle、Cipher、KeyFactory、X509）与自定义 decryptZM26/decryptZM27，配置项含 xorKey` | 否 | 静态 |
| `deployed_module` | `libdxs.so → /data/local/tmp/dxs（另部署 /data/local/tmp/tpx）` | 否 | 静态 |
| `install_path` | `/data/local/tmp/dxs` | 否 | 静态 |
| `adb_settings` | `settings put global adb_enabled 1; settings put global adb_wifi_enabled 1` | 否 | 静态 |
| `local_api` | `hxxp://127.0.0[.]1:<dxsPort>（DXS HTTP 本地控制接口）` | 否 | 静态 |
| `campaign_id` | `-` | 否 | 静态 |

## 检测与缓解建议

- **主机侧**：排查 `/data/local/tmp/dxs`、`/data/local/tmp/tpx`、`/data/local/tmp/dxs.log` 的创建/写入与父进程链，确认是否为样本落地或持久化位置。

> 以上为基于本报告证据的处置建议草案，阻断/告警规则部署前需在目标环境验证。

## 不应误判

:::important
以下结论**容易被误判**，引用本报告时请注意。

- 不能断言该 .so 自身直连公网 C2：明文与解密字符串中只有 hxxp://127.0.0[.]1:<port> 本地 DXS 接口和 play[.]google[.]com 链接，服务器地址由 Java 层远程下发。
- 不能断言存在挖矿或勒索行为：未发现 stratum/miner、文件加密或勒索提示等证据。
- 不能把本次运行当成已取得动态行为：样本作为共享库在无 Android/JNI 宿主环境下入口即 SIGILL 退出，未产生网络或 API 事件。
- 不能把解密字符串中的 ADB 与 /data/local/tmp 命令当作已真实执行的证据，它们是静态资源表中的能力描述。
:::

## 分析方法与局限

| 项目 | 内容 |
|:--|:--|
| 分析方法 | 静态反编译（动态执行未取得运行时行为） |
| 脱壳 | 否 |

**未复现原因**：没有可用的动态宿主。

**局限与待验证**

1. 动态通道未取得行为：在隔离执行环境直接执行该共享库，因缺少 Android 运行时/JNI 宿主，在入口处触发 SIGILL 退出(exit 132)，未观测到 socket/connect、文件或 API 事件，reproduced=false。
2. 未获得 APK/DEX、libnmmsw.so/libnmwp.so 与 libdxs.so，无法还原 Java 层服务器地址、密钥、签名算法参数与模块投放后的实际行为。
3. 外部 C2 未内置：解密表只有 127.0.0[.]1 本地 DXS HTTP 接口；所有 config/host_ioc 均为静态恢复，待动态验证。
4. 离线环境无公开家族命名库可比对，family 为基于内部命名空间的候选名，置信度低。
5. 静态工具不支持 ELF 反调试识别；仅见模拟器探测字符串，未证实存在主动反调试。

## 证据索引

<details>
<summary>展开 6 条工具证据</summary>

| 证据 ID | 工具 | 摘要 |
|:--|:--|:--|
| `ev-000001` | 字符串提取 | 抽取 ASCII/UTF-16 字符串，含 JNI_OnLoad、libnmmsw.so、ADB 协议常量 AUTH/CNXN/STLS/OKAY |
| `ev-000002` | decompile.ghidra | 反编译 JNI_OnLoad @0x1f10ec：GetEnv→xecoUe6qV5V2q→FUN_001a3544，RegisterNatives 注册 classesIiemx |
| `ev-000004` | decompile.ghidra | 反编译 FUN_001a3544 @0x1a3544：32 字节密钥循环 XOR 解密 .data 0x2C91C 字节 |
| `ev-000007` | decompile.ghidra | 反编译 FUN_001a363c @0x1a363c：按混淆表动态构建并注册 native 方法 |
| `ev-000009` | dyn.exec | 隔离环境执行：入口 SIGILL，exit=132，无网络/API 事件 |
| `ev-000010` | evidence.record | 静态解密复现：stage1_data_dec.bin，能力字符串与本地 DXS 接口 |

</details>

---

_本报告样本不公开，IOC 已去武器化，仅供安全研究。_
