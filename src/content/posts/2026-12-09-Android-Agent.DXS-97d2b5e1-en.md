---
title: "Malware Sample Analysis: Android/Agent.DXS (ELF · elf · 97d2b5e1)"
listTitle: "stealer/rat/banker · 97d2b5e1"
published: 2026-12-09
draft: false
description: "Malicious (low confidence): Android/Agent.DXS · stealer/rat/banker · difficulty hard · static decompilation (dynamic execution produced no runtime behavior)"
tags: ["stealer", "rat", "banker", "ELF"]
behaviors: ["stealer", "rat"]
formats: ["ELF"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static decompilation (dynamic execution produced no runtime behavior)"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-09-Android-Agent.DXS-97d2b5e1"
---

> [!WARNING]
> **Verdict: Malicious** · Family **Android/Agent.DXS** (uncertain) · Confidence **Low**
> 
> Aliases: Mark5u, owldbj, DXS
> 
> Decompilation of this Android AArch64 JNI shared library and static decryption of its embedded data show: JNI_OnLoad first calls the companion-library initializer, then registers the native method classesIiemx(I)V; that method continues to dynamically register a large number of native interfaces from an obfuscation table, and circular-XOR-decrypts the 0x2C91C-byte resource table in .data with the 32-byte key at 0xCB99. The decrypted table explicitly contains payment/credential collection (InputExtractEngine, PaymentDataStore, password_capture), accessibility UI automation and overlay layers, screen/camera capture, SMS read/write, file upload, HTTP/WebSocket+HMAC/Token communication, wireless ADB enabling and deployment of libdxs.so to /data/local/tmp, so it has a clear intent of remote control and information theft and is judged malicious.

## At a Glance

| Item | Content |
|:--|:--|
| Family | **Android/Agent.DXS** · aliases Mark5u, owldbj, DXS · _uncertain_ |
| Confidence | **Low** |
| Behavior class | stealer · rat · banker |
| Difficulty | hard |
| First seen | 2026-12-06 20:02:02 |
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">XOR-decrypt embedded resources</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Dynamically register JNI methods</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1575</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Load obfuscated companion libraries</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1407</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Accessibility-driven UI automation</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1417</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Screen and camera capture</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1512</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `97d2b5e10bd366dc10906f09b911384397d5fb41aa00be87614f704a2f34d20a` |
| MD5 | _Not recorded_ |
| Size | 1,206,288 bytes (1.2 MB) |
| Type | ELF · `elf` |
| TLSH | `T1AB454A59AAC8BF2FC8D79CF54AC800FBC137D908AF0B9A573E669967B8933D41711214` |

## Behavioral Analysis

**11** behaviors in total, each backed by evidence, and all are statically available.

### 1. XOR-decrypt embedded resources

`T1027` · Confidence **High** · Static

FUN_001a3544 circular-XOR-decrypts .data (rva 0xFB6B0, length 0x2C91C) with the 32-byte key at .rodata 0xCB99, restoring 182556 bytes of ciphertext to a UTF-8 string/resource table; entropy drops from 7.84 to 5.77 after decryption.

> **Evidence**: XOR loop at 0x1a3544 (uVar2 & 0x1f), key 0xCB99, data 0x1FB6B0, length 0x2C91C; decryption script output stage1_data_dec.bin
> 
> **Source**: `ev-000004` · `ev-000010`

### 2. Dynamically register JNI methods

`T1575` · Confidence **High** · Static

After obtaining JNIEnv, JNI_OnLoad calls the companion-library initializer xecoUe6qV5V2q and registers classesIiemx(I)V through RegisterNatives; that entry point (FUN_001a363c) then dynamically registers native methods for multiple classes from the obfuscated descriptor table, hiding the real export surface.

> **Evidence**: JNI_OnLoad @0x1f10ec calls (*env+0x6b8)=RegisterNatives; FUN_001a363c @0x1a363c indexes the 0xC BBC table by param_3 to build the method table; method name classesIiemx signature (I)V
> 
> **Source**: `ev-000002` · `ev-000007`

### 3. Load obfuscated companion libraries

`T1407` · Confidence **High** · Static

The sample's DT_NEEDED lists libnmmsw.so and libnmwp.so, from which it imports randomly named symbols such as ue0TkpaOnkYP, onjv3lNNajwvjJ, xecoUe6qV5V2q and gVm; the core logic is split into the companion libraries, while the main library only handles JNI bridging and initialization.

> **Evidence**: elf_imports: needed=[libnmmsw.so,libnmwp.so,...], random symbols ue0TkpaOnkYP/onjv3lNNajwvjJ/xecoUe6qV5V2q/gVm; JNI_OnLoad first calls xecoUe6qV5V2q
> 
> **Source**: `ref:4bde6c8e85` · `ev-000002`

### 4. Accessibility-driven UI automation

`T1417` · Confidence **High** · Static

The decrypted table contains strings such as AccessibilityNodeInfo, UiAutomation, TouchOverlay/ServerOverlay, click/swipe/find-control and "accessibility service not connected", indicating that it reads UI nodes through the accessibility service and automatically clicks, types and overlays windows.

> **Evidence**: decrypted table near offsets 0x9c00/0xdd00/0x13200: AccessibilityNodeInfo, TouchOverlay, ServerOverlay, findAccessibilityNodeInfosByViewId, accessibility service not connected
> 
> **Source**: `ev-000010`

### 5. Screen and camera capture

`T1512` · Confidence **High** · Static

The decrypted table contains ScreenModule, MediaProjection, createVirtualDisplay, createCaptureSession, ImageReader and camera-enumeration error messages, providing screen streaming and camera image capture capability.

> **Evidence**: decrypted table ScreenModule class descriptor and API names such as createVirtualDisplay/createCaptureSession/createCaptureRequest/acquireLatestImage
> 
> **Source**: `ev-000010`

### 6. Read and send SMS

`T1582` · Confidence **High** · Static

The decrypted table contains the content://sms tables, SmsManager, SMS_READ/SMS_SEND/SMS_SEND_ALL and READ_SMS/SEND_SMS permission strings, so it can read conversations and send SMS on the user's behalf.

> **Evidence**: decrypted table content://sms/inbox, content://mms-sms/conversations, SMS_READ, SMS_SEND, android.permission.SEND_SMS
> 
> **Source**: `ev-000010`

### 7. Steal payment data and credentials

`T1417` · Confidence **Medium** · Static

The decrypted table contains features/payment/InputExtractEngine, PaymentDataStore, PaymentCapture, payment_strategies, password_capture and lock-screen PIN entry nodes, pointing to payment-input and device-credential collection.

> **Evidence**: decrypted table com/mark5u/owldbj/set/features/payment/* and credential/*, password_capture, payment_data, :id/pinEntry
> 
> **Source**: `ev-000010`

### 8. Enable wireless ADB and deploy modules

`T1623` · Confidence **High** · Static

The decrypted table contains settings put global adb_enabled 1 / adb_wifi_enabled 1, ADB TLS pairing (_adb-tls-connect._tcp), adb_cert.pem/adb_key.pk8, and shell commands that write libdxs.so to /data/local/tmp/dxs, chmod 755 and pidof/pkill, used to enable wireless debugging and deploy local modules.

> **Evidence**: decrypted table /data/local/tmp/dxs, lib/arm64-v8a/libdxs.so, settings put global adb_enabled 1, chmod 755 /data/local/tmp/dxs; ADB protocol constants AUTH/CNXN/STLS/OKAY exist near .rodata 0x3C6B8
> 
> **Source**: `ev-000010` · `ev-000001`

### 9. Upload data to remote

`T1041` · Confidence **High** · Static

The decrypted table contains FILE_UPLOAD, data_upload_cache, deleteAfterSend, x-k/x-t/x-v request headers, HMAC/Token refresh and ws/wss channels, showing that collected data is uploaded over HTTP/WebSocket and the local cache is deleted after success.

> **Evidence**: decrypted table FILE_UPLOAD, data_upload_cache, deleteAfterSend, x-k/x-t/x-v, generateSignature, Token refresh exception, ws://, wss://
> 
> **Source**: `ev-000010`

### 10. Probe device and emulator

`T1426` · Confidence **High** · Static

The decrypted table contains ro.kernel.qemu, ro.boot.qemu, generic_x86/genymotion and collection of vendor and model fields (ro.product.*, brand, manufacturer, sdk), used for device profiling and runtime-environment identification.

> **Evidence**: decrypted table ro.kernel.qemu, ro.boot.qemu, generic_x86, genymotion, ro.product.marketname, manufacturer, sdk
> 
> **Source**: `ev-000010`

### 11. Configure background autostart

`T1398` · Confidence **Medium** · Static

The decrypted table contains BOOT_COMPLETED, ANR_RESTART/CRASH_RESTART/FAST_RESTART component names and "autostart", "background running", "battery optimization" setting flows, indicating persistence designed to start at boot and after crashes.

> **Evidence**: decrypted table com.mark5u.owldbj.set.ANR_RESTART/CRASH_RESTART/FAST_RESTART, BOOT_COMPLETED, autostart, background running
> 
> **Source**: `ev-000010`


## IOC (defanged)

### Network

:::note
**No C2 / network IOC was recovered** (see "Analysis Method and Limitations" at the end for the reason).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Drop paths**

- `/data/local/tmp/dxs` (High confidence)
- `/data/local/tmp/tpx` (High confidence)
- `/data/local/tmp/dxs.log` (High confidence)
- `/data/local/tmp/dxs.port` (High confidence)
- `/data/local/tmp/adb_debug_port` (High confidence)
- `lib/arm64-v8a/libdxs.so` (High confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `c2_hosts` | `Not embedded; delivered remotely at runtime (decrypted table contains "server address not configured" and "no server address, skipping config push")` | Yes | Static |
| `transport` | `HTTP and WebSocket (decrypted table contains ws://, wss://, hxxp://, SocketClient, WebSocket not connected)` | Yes | Static |
| `auth_scheme` | `token refresh + HMAC/signature, request headers x-k / x-t / x-v (decrypted table contains generateSignature, generateNonce, hmac, sign, Token refresh exception)` | Yes | Static |
| `encryption_algo` | `AES/RSA/Ed25519 (BouncyCastle, Cipher, KeyFactory, X509) and custom decryptZM26/decryptZM27; config items include xorKey` | No | Static |
| `deployed_module` | `libdxs.so → /data/local/tmp/dxs (also deploys /data/local/tmp/tpx)` | No | Static |
| `install_path` | `/data/local/tmp/dxs` | No | Static |
| `adb_settings` | `settings put global adb_enabled 1; settings put global adb_wifi_enabled 1` | No | Static |
| `local_api` | `hxxp://127.0.0[.]1:<dxsPort> (DXS local HTTP control interface)` | No | Static |
| `campaign_id` | `-` | No | Static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes of `/data/local/tmp/dxs`, `/data/local/tmp/tpx` and `/data/local/tmp/dxs.log` and their parent-process chains to determine whether they are sample drop or persistence locations.

> The above is a draft remediation recommendation based on this report's evidence; validate blocking/alerting rules in the target environment before deployment.

## Do Not Misjudge

:::important
The following conclusions are **easy to misjudge**; keep them in mind when citing this report.

- It cannot be asserted that the .so itself connects directly to a public C2: among the plaintext and decrypted strings there are only the local DXS interface hxxp://127.0.0[.]1:<port> and a play[.]google[.]com link, while the server address is delivered remotely by the Java layer.
- It cannot be asserted that mining or ransomware behavior exists: no evidence such as stratum/miner, file encryption or ransom notes was found.
- This run must not be treated as having obtained dynamic behavior: as a shared library in an environment without an Android/JNI host, the sample exits with SIGILL at its entry point and produced no network or API events.
- The ADB and /data/local/tmp commands in the decrypted strings must not be treated as evidence of actual execution; they are capability descriptions in the static resource table.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Static decompilation (dynamic execution produced no runtime behavior) |
| Unpacking | No |

**Reason not reproduced**: no usable dynamic host.

**Limitations and pending verification**

1. The dynamic channel produced no behavior: executing the shared library directly in the isolated execution environment triggers a SIGILL exit (exit 132) at the entry point due to the missing Android runtime/JNI host; no socket/connect, file or API events were observed, reproduced=false.
2. The APK/DEX, libnmmsw.so/libnmwp.so and libdxs.so were not obtained, so the Java-layer server address, keys, signature-algorithm parameters and the actual behavior after module deployment could not be recovered.
3. No external C2 is embedded: the decrypted table only contains the local DXS HTTP interface at 127.0.0[.]1; all config/host_ioc entries are statically recovered and pending dynamic verification.
4. The offline environment has no public family-naming database for comparison; the family is a candidate name based on the internal namespace, with low confidence.
5. The static tooling does not support ELF anti-debugging identification; only emulator-probing strings were seen, and active anti-debugging was not confirmed.

## Evidence Index

<details>
<summary>Expand 6 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracts ASCII/UTF-16 strings, including JNI_OnLoad, libnmmsw.so and the ADB protocol constants AUTH/CNXN/STLS/OKAY |
| `ev-000002` | decompile.ghidra | Decompiles JNI_OnLoad @0x1f10ec: GetEnv→xecoUe6qV5V2q→FUN_001a3544, RegisterNatives registers classesIiemx |
| `ev-000004` | decompile.ghidra | Decompiles FUN_001a3544 @0x1a3544: 32-byte-key circular XOR decryption of the 0x2C91C bytes in .data |
| `ev-000007` | decompile.ghidra | Decompiles FUN_001a363c @0x1a363c: dynamically builds and registers native methods from the obfuscation table |
| `ev-000009` | dyn.exec | Isolated-environment execution: SIGILL at entry, exit=132, no network/API events |
| `ev-000010` | evidence.record | Static decryption reproduction: stage1_data_dec.bin, capability strings and the local DXS interface |

</details>

---

_The sample in this report is not public; IOCs have been defanged and are for security research only._
