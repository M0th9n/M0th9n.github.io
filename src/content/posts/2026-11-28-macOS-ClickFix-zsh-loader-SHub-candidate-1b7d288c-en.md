---
title: "Malware Sample Analysis: macOS ClickFix zsh loader (SHub candidate) (other · zsh · 1b7d288c)"
published: 2026-11-28
draft: false
description: "Malicious (low confidence): macOS ClickFix zsh loader (SHub candidate) · loader/dropper · difficulty medium · static-only analysis"
tags: ["macOS ClickFix","loader","dropper","Script"]
behaviors: ["loader","dropper"]
formats: ["Script"]
verdict: "恶意"
confidence: "低"
analysisMethod: "Static-only analysis"
category: "恶意样本日报"
lang: "en"
translationOf: "2026-11-28-macOS-ClickFix-zsh-loader-SHub-candidate-1b7d288c"
---

> [!WARNING]
> **Verdict: malicious** · family **macOS ClickFix zsh loader (SHub candidate)** (disputed) · confidence **low**
> 
> Aliases: SHub, ClickFix macOS stager, paste-and-run macOS loader
> 
> The script itself implements a complete stealthy loading chain: it assembles command names such as md5/xxd/openssl/gunzip from printf octal escapes, derives an AES-128-CTR key from a numeric formula, decrypts the four embedded hex ciphertext segments, gunzips them and pipes the result directly into /bin/zsh for execution, while comments such as diagnostic log rotation and routine cache maintenance disguise it as a system maintenance script. These behaviors are read directly from the static code and do not rely on heuristic guessing; legitimate software does not hide a payload and interpret it immediately in this way. The second-stage content could not be recovered because the key depends on _probe_tag, which is never assigned in the script, but this does not affect the verdict on the loader's behavior.

## At a glance

| Item | Content |
|:--|:--|
| Family | **macOS ClickFix zsh loader (SHub candidate)** · aliases SHub, ClickFix macOS stager, paste-and-run macOS loader · _disputed_ |
| Confidence | **low** |
| Behavior class | loader · dropper |
| Difficulty | medium |
| First seen | 2026-11-28 06:38:49 |
| Analysis method | Static-only analysis |
| Source | [MalwareBazaar](https://bazaar.abuse.ch/sample/1b7d288cfcffed6d8703e358f1715a73277168e0c945f424ad93ebeb4ea22006/) |

## Attack chain

<svg viewBox="0 0 720 302" width="100%" role="img" aria-label="attack chain overview" xmlns="http://www.w3.org/2000/svg" style="font-family:inherit;font-size:13px;line-height:1.2">
<defs><marker id="acArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="currentColor" fill-opacity="0.55"/></marker></defs>
<line x1="26" y1="34" x2="26" y2="234" stroke="currentColor" stroke-opacity="0.22" stroke-width="2"/>
<circle cx="26" cy="34" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="39" fill="currentColor" font-weight="600" font-size="13.5">Decrypt embedded stage 2</text>
<text x="470" y="39" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1140</text>
<text x="613" y="38" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="84" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="89" fill="currentColor" font-weight="600" font-size="13.5">Pipe decrypted script to shell</text>
<text x="470" y="89" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1059.004</text>
<text x="613" y="88" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="134" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="139" fill="currentColor" font-weight="600" font-size="13.5">Split command names in octal</text>
<text x="470" y="139" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1027.010</text>
<text x="613" y="138" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="184" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="189" fill="currentColor" font-weight="600" font-size="13.5">Enumerate crash reports</text>
<text x="470" y="189" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="188" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
<circle cx="26" cy="234" r="7" fill="currentColor" fill-opacity="0.55"/>
<text x="56" y="239" fill="currentColor" font-weight="600" font-size="13.5">Check disk and caches</text>
<text x="470" y="239" fill="currentColor" fill-opacity="0.45" font-size="11" font-family="ui-monospace,monospace">T1082</text>
<text x="613" y="238" fill="currentColor" fill-opacity="0.45" font-size="11.5" text-anchor="middle">Static</text>
</svg>

## Sample identification

| Item | Value |
|:--|:--|
| SHA-256 | `1b7d288cfcffed6d8703e358f1715a73277168e0c945f424ad93ebeb4ea22006` |
| MD5 | _Not recorded_ |
| Size | 3,331 bytes (3.3 KB) |
| Type | other · `zsh` |

## Behavior analysis

**7** behaviors in total, each backed by evidence, all available statically.

### 1. Decrypt the embedded stage 2

`T1140` · confidence **high** · static

It converts the four hex constants in the _z array back to binary in order with xxd -r -p, decrypts each segment with AES-128-CTR using MD5(_kb+index+_probe_tag) as the key and an all-zero IV, then merges them and feeds the result to gunzip.

> **Evidence**: off=2993 _z=( "$_probe_salt" "$_vendor_ref" "$_license_salt" "$_schema_id" ); off=3066 openssl enc -d -aes-128-ctr -K "$(printf '%s' "${_kb}${_i}${_probe_tag}" | md5)" -iv 00000000000000000000000000000000; off=3302 | gunzip
> 
> **Source**: `ev-000001` · `ev-000002`

### 2. Pipe the decrypted script into execution

`T1059.004` · confidence **high** · static

It hands the decrypted and decompressed text directly to zsh via print -r -- "$_r" | /bin/zsh for execution, never writing to disk, a fileless second-stage load.

> **Evidence**: off=3302 print -r -- "$_r" | /bin/zsh; _r comes from the decrypt+gunzip pipeline in the preceding command substitution
> 
> **Source**: `ev-000001`

### 3. Split command names into octal escapes

`T1027.010` · confidence **high** · static

It assembles md5 and gunzip from printf octal escapes, and splits xxd into 'xx'+'d' and openssl into 'ope'+'nssl', so the key command names never appear in full plaintext in the script.

> **Evidence**: off=1216 r69ac=$(printf '\155\144\065')=md5; off=1247-1289 mj4n='xx' j8be='d' a2k3='ope' s2ym='nssl' vs4rk=$(printf '\147\165\156\172\151\160')=gunzip
> 
> **Source**: `ev-000001`

### 4. Enumerate crash reports

`T1082` · confidence **high** · static

It checks whether $HOME/Library/Logs/DiagnosticReports exists and prints the count of *.ips crash reports in it, used to sense the runtime environment or debugging/analysis traces.

> **Evidence**: off=486 _report_dir="$HOME/Library/Logs/DiagnosticReports"; off=950 in _count_reports find "$1" -type f -name '*.ips'; off=1119 prints report(s) on disk
> 
> **Source**: `ev-000001`

### 5. Check disk and caches

`T1082` · confidence **high** · static

It reads the root partition's available space with df -m / and counts files with an mtime older than 18 days under $HOME/Library/Caches, plus a disk warning below 817 MB, output in the form of a maintenance script.

> **Evidence**: off=2053 _min_free_mb=817; off=2070 _retention_days=18; off=2090 in _cache_free_mb df -m / | awk 'NR==2 {print $4}'; off=2221 find "$_cache_root" -type f -mtime +18
> 
> **Source**: `ev-000001`

### 6. Masquerade as an operations script

`T1036` · confidence **high** · static

It uses comments such as 'diagnostic log rotation', 'routine cache maintenance', 'probe parameters' and 'assemble probe config' plus diagnostics/cache log text to disguise the decrypt-and-execute chain as normal system maintenance behavior.

> **Evidence**: off=51 '# --- diagnostic log rotation ---'; off=1494 '# --- routine cache maintenance ---'; off=1333 '# probe parameters'; off=2969 '# assemble probe config'
> 
> **Source**: `ev-000001`

### 7. Key depends on an external marker

`T1480` · confidence **medium** · static

Each ciphertext segment's key concatenates a _probe_tag that is never assigned in the script; in this standalone sample the variable expands to empty, so the gzip payload cannot be derived this way, indicating that the real payload key depends on the delivery context or that this build is missing the field.

> **Evidence**: off=3066 "${_kb}${_i}${_probe_tag}" is the only reference to _probe_tag in the whole file, and the script has no _probe_tag assignment; offline recalculation of md5('17491'..'17494') never produced the gzip header 1f8b08
> 
> **Source**: `ev-000001` · `ev-000002`


## IOC (defanged)

### Network

:::note
**No C2 / network IOCs were recovered** (reason in "Analysis method and limitations" at the end).
:::

### Host

- **No host IOCs were recovered.**

### Configuration

| Key | Value | Required | Evidence source |
|:--|:--|:--|:--|
| `encryption_algo` | `AES-128-CTR (key=MD5(str(_kb)+str(_i)+_probe_tag), IV=00000000000000000000000000000000) then gzip; plaintext piped to /bin/zsh` | yes | static |
| `key_material_kb` | `1749 = ( len('beta')*165 + len('manual')*7 + 47 ) % 90000 + 1000` | yes | static |
| `probe_tag` | `<never assigned in the sample, expands to empty at the reference; the real payload key depends on the delivery context or a missing build field>` | yes | static |
| `execution_method` | `decrypted+gunzipped result is executed directly via print -r -- "$_r" \| /bin/zsh without writing files` | yes | static |
| `stage2_recovery` | `failed: neither the sample's own formula (_probe_tag empty) nor 17k+ candidate tags recalculated produced a gzip header; stage 2 and C2 were not recovered` | yes | static |
| `inspected_paths` | `$HOME/Library/Logs/DiagnosticReports/*.ips ; $HOME/Library/Caches (mtime > 18 days) ; df -m /` | no | static |
| `c2_hosts` | `-` | yes | static |

## Do not misinterpret

:::important
The following conclusions are **easy to misinterpret**; keep them in mind when citing this report.

- Do not claim the second-stage payload or its C2/download address was recovered: each segment key in this sample includes an undefined _probe_tag, and neither the sample's own formula nor a large set of candidate tags produced a gzip payload; the C2 and second-stage functionality are unknown.
- Do not assert that the sample belongs to a specific family such as SHub, AMOS/Atomic Stealer, MacSync or Banshee: the family name is only a candidate association with same-template samples and lacks vendor naming, YARA or configuration-level comparison support.
- Do not claim the sample ran and connected to the network on a real macOS host or in a dynamic sandbox: this was static-only analysis, the sample was not executed, and no network sessions or host-side behavior were observed.
- Do not treat $HOME/Library/Logs/DiagnosticReports and $HOME/Library/Caches as dropped IOCs: the script only enumerates them read-only, with no writes or persistence observed.
:::

## Analysis method and limitations

| Item | Content |
|:--|:--|
| Analysis method | Static-only analysis |
| Unpacking | no |

**Limitations and pending verification**

1. No isolated dynamic channel is available for this format, so this was static-only analysis; the sample was not executed on a macOS host, and actual process, file and network behavior could not be observed.
2. Stage 2 could not be decrypted: the key concatenates a _probe_tag never assigned in the script; md5('17491'..'17494') from the sample's own logic (_probe_tag expanding to empty), as well as single-key/chunk-order/IV variants and 17k+ candidate tags, never produced a gzip header, indicating that the payload key depends on the delivery context or that this build is incomplete.
3. Consequently the C2 domain, download URL, telemetry headers, second-stage type (stealer/backdoor, etc.) and persistence method were not obtained, and no further attribution can be made.
4. Family attribution rests only on template-level similarity (octal command names, numeric md5-derived AES-128-CTR, execution via /bin/zsh after gunzip), with no vendor report or YARA rule support.
5. The offline recalculation on a sister sample from the same template (md5('115') → 1694-byte stage-2 zsh) only verifies that this analysis's decryption method is correct; it does not mean this sample's payload was recovered.

## Evidence index

<details>
<summary>Expand 2 tool evidence entries</summary>

| Evidence ID | Tool | Summary |
|:--|:--|:--|
| `ev-000001` | string extraction | ASCII string extraction on the .zsh, locating the four hex constants, octal command-name assembly, the _kb formula, the decrypt/decompress/execute pipeline and the masquerade comments (off 0-3331). |
| `ev-000002` | evidence.record | Offline recalculation of the decryption chain: _kb=1749, per-segment md5('1749'+i) + AES-128-CTR(zero IV) + gunzip produced no gzip header; 17k+ tag candidates also missed; the same method successfully recovered stage 2 on a sister sample from the same template, proving the method correct. |

</details>

---

_The sample in this report is not public; IOCs have been defanged; for security research only._
