# 报告标签与归档

## 兼容规则

- `src/utils/tag-utils.ts` 是标签 ID、展示名、别名和分组的唯一入口。ID 不区分大小写；展示名保留家族惯用拼写。
- 已核对的大小写、截短标签通过别名兼容，旧 `?tag=CatStorm`、`?tag=catstorm` 等 URL 都可继续使用。文章 slug 和报告正文不变。
- 不自动合并疑似家族别名。`Lumma` 候选与 `LummaC2`、`FleetDeck` 与 `FleetDeck Agent` 仍独立；规范化不代表提高归因置信度。
- 家族 / 研究对象允许自由新增，单次出现也可在完整归档搜索。侧栏最多显示 6 个高频行为/格式和 6 个高频研究对象（至少两篇）。
- 计数按原文逐篇去重，生产环境排除草稿与译文。

## 新报告可选元数据

旧的 `tags` 仍有效；以下字段可以逐步采用，不要求批量重写文章：

```yaml
title: '完整报告标题（包括候选归因等限定）'
listTitle: '用于列表的简洁研究对象或核心发现'
family: '已确认的家族或研究对象'
behaviors: ['loader', 'backdoor']
formats: ['PE']
verdict: '恶意'
confidence: '中'
analysisMethod: '静态反编译；动态执行未取得行为'
```

`family` 不确定时可以不填写，不能从标题硬截取。`behaviors` 与 `formats` 的受控值见工具文件；PE/ELF 是格式而不是平台。`family`、`behaviors`、`formats` 会与旧标签合并去重，出现在计数和筛选中。判定、置信度和分析范围只显示作者填写的内容，不从描述字符串推断。`listTitle` 仅影响列表；原始标题和 SEO 保留。未填写时只移除模板前缀及末尾格式/短哈希，不移除 candidate 等归因限定。

## 归档

- `tag` 可重复，同一维度取并集，跨维度取交集。
- `q` 搜索标题、描述和标签；`month=YYYY-MM` 按 UTC 发布月份筛选。
- `category`、`uncategorized=true` 旧链接继续支持。
- `page` 为 24 篇一页；更改筛选回到第一页。
- 所有内容筛选同步到 URL，刷新、分享、前进/后退可恢复。标签词表搜索只是本地查找控件，不改变内容筛选。

## 日报生成规范

自动化生成或手动新增每日样本分析报告时，应遵循以下格式与元数据约束（由 `pnpm test` 自动校验）：

- **标题前缀**：中文主报告统一使用 `恶意样本分析：`，英文译文统一使用 `Malware Sample Analysis: `。
- **中文标题标点**：正文与限定说明使用全角或 ` — ` 分隔，禁止出现半角括号 `()` 与相邻双括号 `）（`。
- **列表去重（`listTitle`）**：同家族出现多篇样本时，在 `listTitle` 中附加短哈希（如 `Mirai · 1909c5e5`）以保证首页与归档列表标题唯一。
- **标签与格式**：禁止按空格截断家族名（如保留 `RevStealer`、`NIK RAT`）；按样本扩展名补全对应格式标签（`exe`/`dll` → `PE`、`elf` → `ELF`、`vbe`/`ps1`/`vbs`/`bat`/`sh`/`py`/`js` → `Script`、`msi` → `MSI`、`hta` → `HTA`、`wsf` → `WSF`、`jse` → `JSE`、`iso` → `ISO`、`xlam` → `XLAM`）。
- **结构化元数据**：同步写入 `behaviors`、`formats`、`verdict`、`confidence`、`analysisMethod`，仅在家族归因明确时填写 `family`。

## 验证

Node 22.18+：`pnpm test`、`pnpm check`、`pnpm build`。标签测试同时扫描当前 frontmatter，检查逐篇去重、别名、旧 URL、组合规则、草稿/译文排除、日期处理及上述日报生成规范。

Windows 深目录如果 Node 无法解析 pnpm 的长依赖路径，可本地运行 `pnpm install --frozen-lockfile --force --config.virtual-store-dir-max-length=40` 后重试；无需变更锁文件。
