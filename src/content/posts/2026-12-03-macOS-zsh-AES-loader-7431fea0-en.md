---
title: "Malware Sample Analysis: macOS zsh AES loader (other · zsh · 7431fea0)"
listTitle: "macOS zsh AES loader · 7431fea0"
published: 2026-12-03
draft: false
description: "Malicious (low confidence): macOS zsh AES loader · loader/dropper · difficulty medium · Pure static analysis"
tags: ["macOS zsh AES loader", "loader", "dropper", "Script"]
family: "macOS zsh AES loader"
behaviors: ["loader", "dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Pure static analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-12-03-macOS-zsh-AES-loader-7431fea0"
---

> [!WARNING]
> **Verdict: Malicious** · Family **macOS zsh AES loader** (doubtful) · Confidence **Low**
> 
> The sample is a zsh text script that splits the command names md5/xxd/openssl/gunzip into single-character variables and reassembles them, then uses AES-128-CTR to decrypt four embedded hexadecimal payload chunks, gunzips them, and pipes the result directly to /bin/zsh for execution; this "encrypt an embedded payload → decode → hand to the shell for execution" mechanism is clear loader behavior, accompanied by cache-maintenance/disk-check code as camouflage. Its malicious intent is directly observable at the source level.

## Overview

| Item | Content |
|:--|:--|
| Family | **macOS zsh AES loader** · _doubtful_ |
| Confidence | **Low** |
| Behaviors | loader · dropper |
| Difficulty | medium |
| First seen | 2026-11-30 20:48:47 |
| Analysis method | Pure static analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/7431fea04206b1372686c7abc78960b128deb1cda8895031469053511ad47bf3/) |

## Attack Chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="Attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Split and reassemble command names</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Four embedded encrypted payload chunks</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Derive AES key via MD5</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Decrypt and decompress payload</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Pipe to zsh for execution</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample Identification

| Item | Value |
|:--|:--|
| SHA-256 | `7431fea04206b1372686c7abc78960b128deb1cda8895031469053511ad47bf3` |
| MD5 | _Not recorded_ |
| Size | 3,276 bytes (3.2 KB) |
| Type | other · `zsh` |
| TLSH | `T12F61FB7CDD045461E066CF1FA7CEF9AF0A64396247C575D4F24013AA513D530E59AC2B` |

## Behavior Analysis

There are **8** behaviors in total, each backed by evidence, and all statically available.

### 1. Split and reassemble command names

`T1027` · Confidence **High** · Static

Command names md5/xxd/openssl/gunzip are assembled from single-character variables (q8pi+io2u='md5', ixh8+w7a9='xxd', nilb+kr88='openssl', aup5e=gunzip) to evade string-based detection.

> **Evidence**: offsets 1107-1168: q8pi='md' io2u='5' ixh8='x' w7a9='xd' nilb='o' kr88='penssl' aup5e=printf '\147\165\156\172\151\160'
> 
> **Sources**: `ev-000001`

### 2. Four embedded encrypted payload chunks

`T1027` · Confidence **High** · Static

The encrypted stage2 is embedded in the script as four large hexadecimal strings (_vendor_ref/_license_salt/_probe_salt/_build_tag), with no external file dependencies.

> **Evidence**: _probe_salt at offset 282, _vendor_ref at 670, _build_tag at 1721, _license_salt at 2451, each containing several hundred hex characters
> 
> **Sources**: `ev-000001`

### 3. Derive AES key via MD5

`T1140` · Confidence **High** · Static

For each chunk, a 128-bit key is generated with md5("1084" + index + _relay_ix), and AES-128-CTR decryption is performed with an all-zero IV (key and IV are directly visible in the code).

> **Evidence**: offset 1295 _kb=$(( ${#_cohort}*_timeout_s + ${#_suite}%_retry_limit + _retry_limit ))=1084; offset 3003 -K "$(printf '%s' "${_kb}${_k1}${_relay_ix}" | md5)" -iv 000...000
> 
> **Sources**: `ev-000001` · `ev-000002`

### 4. Decrypt and decompress the payload

`T1140` · Confidence **High** · Static

Each hex chunk is converted back to binary with xxd -r -p and decrypted with openssl enc -d -aes-128-ctr; the four chunks are concatenated and passed to gunzip.

> **Evidence**: offset 3003 pipeline: printf '%s' "$_c" | xxd -r -p | openssl enc -d -aes-128-ctr ... ; done | gunzip
> 
> **Sources**: `ev-000001`

### 5. Pipe to zsh for execution

`T1059.004` · Confidence **High** · Static

The decrypted and decompressed text is passed directly to the shell for execution via print -r -- "$_r" | /bin/zsh, so stage2 is interpreted in memory.

> **Evidence**: offset 3247: print -r -- "$_r" | /bin/zsh
> 
> **Sources**: `ev-000001`

### 6. Masquerades as cache maintenance

`T1036` · Confidence **High** · Static

The first half of the script performs cache cleanup and disk-space checks with df/find -mtime, and sets dead values such as _dry_run=true and _log_level to create the appearance of a "routine maintenance script".

> **Evidence**: offsets 1382-2344: _cache_root="$HOME/Library/Caches", df -m /, find "$_cache_root" -type f -mtime +13; offset 1090 _dry_run="true"
> 
> **Sources**: `ev-000001`

### 7. Temporary file and exit cleanup

`T1070.004` · Confidence **High** · Static

Creates a temporary bookkeeping file with mktemp -t xn425d and writes a start timestamp into it, deleting it on exit via trap 'rm -f' EXIT to leave fewer traces on the host.

> **Evidence**: offset 77 _run_tmp=$(mktemp -t xn425d ...); offset 141 trap 'rm -f "$_run_tmp"' EXIT; offset 171 writes date +%s
> 
> **Sources**: `ev-000001`

### 8. Decryption depends on a runtime variable

`T1027` · Confidence **High** · Static

The _relay_ix component of the decryption key is never assigned within the script and must be supplied by the host process through the environment; when it is missing the decrypted result is not gzip, gunzip fails, and stage2 never executes.

> **Evidence**: _relay_ix appears only once in the entire script, at offset 3003, with no assignment statement; neither an empty value nor exhaustive numeric values 0..20,000,000 yielded valid gzip plaintext
> 
> **Sources**: `ev-000002`


## IOC (Defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (see "Analysis Method and Limitations" at the end of this report).
:::

### Host

> Automatic grading: **high confidence** = sample-specific, directly usable for alerting/blocking; **context** = affected path/environment dependency, for investigation reference only.

**Dropped paths**

- `$HOME/Library/Caches` (high confidence)
- `/tmp/xn425d.<pid>` (high confidence)

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `encryption_algo` | `AES-128-CTR (openssl enc -d -aes-128-ctr), IV=00000000000000000000000000000000` | yes | static |
| `key_derivation` | `md5("$_kb" + "$_k1" + "$_relay_ix"); _kb=6*168+6%70+70=1084, _k1=1..4, _relay_ix supplied at runtime` | yes | static |
| `embedded_payload_chunks` | `_vendor_ref / _license_salt / _probe_salt / _build_tag — four hex blobs` | yes | static |
| `stage2_compression` | `gzip (gunzip)` | yes | static |
| `interpreter` | `/bin/zsh` | yes | static |
| `delivery_platform` | `macOS (requires zsh and $HOME/Library/Caches)` | no | static |

## Detection and Mitigation Recommendations

- **Host side**: investigate the creation/writes of and parent process chains for `$HOME/Library/Caches` and `/tmp/xn425d.<pid>` to confirm whether they are sample drop or persistence locations.

> The above is a draft of handling recommendations based on this report's evidence; verify in the target environment before deploying blocking/alerting rules.

## Common Misjudgments

:::important
The following conclusions are **easy to misjudge**; note them when citing this report.

- The script contains no browser-credential reading, file enumeration/upload, or keylogging code, so it cannot be judged a stealer.
- The script contains no HTTP/DNS/socket or other network request code, so it cannot be judged a downloader, and no C2 was observed.
- AES is used only to protect the embedded stage2; there is no encryption of user files or ransom note, so it cannot be reported as ransomware.
- stage2 could not be decrypted, so its ultimate functionality (such as backdoor, credential theft, or mining) cannot be asserted.
:::

## Analysis Method and Limitations

| Item | Content |
|:--|:--|
| Analysis method | Pure static analysis |
| Unpacking | No |

**Limitations and pending verification**

1. This analysis is pure static; the sample was not executed, and no runtime behavior or network observations were obtained.
2. _relay_ix is never assigned within the sample and depends on external runtime supply; neither an empty value nor exhaustive numeric values 0..20,000,000 produced valid plaintext beginning with the gzip magic (1f 8b 08), so stage2 could not be recovered, and the final payload's functionality and true family cannot be confirmed.
3. The family name is only a candidate named after the mechanism; it does not represent a confirmed vendor naming, and confidence is low.
4. The sample targets macOS (zsh and $HOME/Library/Caches) and cannot run as-is on a Windows host; dynamic behavior cannot be verified in this environment.
5. No network-related code or C2 configuration was found, but it cannot be ruled out that only stage2 contains outbound communication logic.

## Evidence Index

<details>
<summary>Expand 2 tool evidence items</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | String extraction | Extracted 47 ASCII strings from the .zsh text, including variable-splitting definitions, the four hex payload blocks, the AES decryption pipeline, and the print\|/bin/zsh execution line; no flags hit. |
| `ev-000002` | evidence.record | Pure static deobfuscation script: restored the command splitting and decryption chain (_kb=1084, key=md5("1084"+k+_relay_ix), AES-128-CTR, gunzip, /bin/zsh) and verified that the missing _relay_ix prevents stage2 from being decrypted. |

</details>

---

_This report's sample is not public; IOCs are defanged and for security research only._
