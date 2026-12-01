<script lang="ts">
import { onMount } from "svelte";
import {
	type ArchiveFilters,
	type ArchivePost,
	filterArchivePosts,
	getListTitle,
	getMonthKey,
	readArchiveFilters,
	writeArchiveFilters,
} from "../utils/archive-utils";
import {
	TAG_KIND_LABELS,
	type TagOption,
	canonicalTag,
	getTagId,
} from "../utils/tag-utils";
import { getPostUrlBySlug, url } from "../utils/url-utils";

export let sortedPosts: ArchivePost[] = [];
export let initialPosts: ArchivePost[] = [];
export let totalCount: number | undefined = undefined;
export let availableMonths: string[] = [];
export let tagOptions: TagOption[] = [];

const PAGE_SIZE = 24;
const tagKinds = ["family", "behavior", "format"] as const;
const emptyFilters = (): ArchiveFilters => ({
	tags: [],
	categories: [],
	uncategorized: false,
	query: "",
	month: "",
	page: 1,
});

let allPosts: ArchivePost[] = sortedPosts.length > 0 ? sortedPosts : initialPosts;
let indexLoaded = sortedPosts.length > 0;
let filters = emptyFilters();
let queryInput = "";
let tagSearch = "";

function clampPage(page: number, maxPage: number): number {
	return Number.isFinite(page)
		? Math.min(Math.max(1, Math.floor(page)), maxPage)
		: 1;
}

function normalizePage(next: ArchiveFilters): ArchiveFilters {
	const maxPage = Math.max(
		1,
		Math.ceil(filterArchivePosts(allPosts, next).length / PAGE_SIZE),
	);
	return { ...next, page: clampPage(next.page, maxPage) };
}

function syncSwupLocation(url: URL) {
	// Swup's Location extends URL; preserve its getters by updating href.
	const swup = window.swup as unknown as { location?: URL } | undefined;
	if (swup?.location) swup.location.href = url.href;
}

// Called only from onMount or user events; no browser globals during rendering.
function syncUrl(next: ArchiveFilters, replace = false) {
	const url = new URL(window.location.href);
	url.search = writeArchiveFilters(next).toString();
	if (url.href === window.location.href) return;
	const state = { ...window.history.state, url: url.pathname + url.search + url.hash };
	if (replace) {
		window.history.replaceState(state, "", url);
	} else {
		window.history.pushState(state, "", url);
	}
	syncSwupLocation(url);
}

function restoreFromUrl(syncIfClamped = true) {
	const incoming = readArchiveFilters(new URLSearchParams(window.location.search));
	filters = normalizePage(incoming);
	queryInput = filters.query;
	if (syncIfClamped && indexLoaded && filters.page !== incoming.page) {
		syncUrl(filters, true);
	}
}

function updateFilters(patch: Partial<ArchiveFilters>, resetPage = true) {
	filters = normalizePage({
		...filters,
		...patch,
		page: resetPage ? 1 : (patch.page ?? filters.page),
	});
	queryInput = filters.query;
	syncUrl(filters);
}

function toggleTag(tag: TagOption, checked: boolean) {
	const remaining = filters.tags.filter((value) => getTagId(value) !== tag.id);
	updateFilters({ tags: checked ? [...remaining, tag.name] : remaining });
}

function tagLabel(tag: string): string {
	return tagOptions.find((option) => option.id === getTagId(tag))?.name ?? canonicalTag(tag);
}

function removeTag(tag: string) {
	updateFilters({ tags: filters.tags.filter((value) => getTagId(value) !== getTagId(tag)) });
}

function clearFilters() {
	tagSearch = "";
	updateFilters(emptyFilters());
}

function matchesTag(option: TagOption, search: string): boolean {
	const needle = search.trim().toLocaleLowerCase();
	if (!needle) return true;
	const canonical = canonicalTag(search.trim()).toLocaleLowerCase();
	return [option.name, option.id, canonicalTag(option.name)].some((value) => {
		const text = value.toLocaleLowerCase();
		return text.includes(needle) || text.includes(canonical);
	});
}

function formatMonth(month: string): string {
	const [year, number] = month.split("-");
	return `${year} 年 ${Number(number)} 月`;
}

function formatDate(value: Date | string): string {
	const date = new Date(value);
	return `${String(date.getUTCMonth() + 1).padStart(2, "0")}-${String(date.getUTCDate()).padStart(2, "0")}`;
}

function groupByMonth(posts: ArchivePost[]) {
	const groups: { month: string; posts: ArchivePost[] }[] = [];
	for (const post of posts) {
		const month = getMonthKey(post.data.published);
		let group = groups.find((item) => item.month === month);
		if (!group) {
			group = { month, posts: [] };
			groups.push(group);
		}
		group.posts.push(post);
	}
	return groups;
}

$: monthOptions =
	availableMonths.length > 0 && !indexLoaded
		? availableMonths
		: [...new Set(allPosts.map((post) => getMonthKey(post.data.published)))].sort().reverse();
$: totalPostsCount = totalCount !== undefined && !indexLoaded ? totalCount : allPosts.length;
$: visibleTagGroups = tagKinds.map((kind) => ({
	kind,
	label: kind === "family" ? "家族/研究对象" : TAG_KIND_LABELS[kind],
	options: tagOptions.filter((option) => option.kind === kind && matchesTag(option, tagSearch)),
}));
$: selectedTagIds = new Set(filters.tags.map(getTagId));
$: filteredPosts = filterArchivePosts(allPosts, filters);
$: totalPages = Math.max(
	1,
	Math.ceil((hasFilters || indexLoaded ? filteredPosts.length : totalPostsCount) / PAGE_SIZE),
);
$: currentPage = clampPage(filters.page, totalPages);
$: pagePosts = filteredPosts.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
$: groups = groupByMonth(pagePosts);
$: hasFilters = filters.tags.length > 0 || filters.categories.length > 0 || filters.uncategorized || Boolean(filters.query || filters.month);

onMount(() => {
	const archivePath = window.location.pathname;
	const focusTagBrowserIfTargeted = () => {
		if (window.location.hash !== "#tag-browser") return;
		requestAnimationFrame(() => {
			document.getElementById("archive-tag-search")?.focus({ preventScroll: false });
		});
	};
	restoreFromUrl(false);
	focusTagBrowserIfTargeted();
	const controller = new AbortController();
	if (!indexLoaded) {
		fetch(url("/archive-index.json"), { signal: controller.signal })
			.then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res.status}`))))
			.then((payload: { posts?: ArchivePost[] }) => {
				if (Array.isArray(payload.posts)) {
					allPosts = payload.posts;
				}
				indexLoaded = true;
				restoreFromUrl(true);
			})
			.catch((error) => {
				if (error?.name !== "AbortError") {
					indexLoaded = true;
				}
			});
	}
	const restoreArchive = () => {
		if (window.location.pathname !== archivePath) return;
		restoreFromUrl(true);
		syncSwupLocation(new URL(window.location.href));
	};
	// Restore same-page filters before Swup's bubbling popstate listener.
	window.addEventListener("popstate", restoreArchive, true);
	window.addEventListener("hashchange", focusTagBrowserIfTargeted);
	return () => {
		controller.abort();
		window.removeEventListener("popstate", restoreArchive, true);
		window.removeEventListener("hashchange", focusTagBrowserIfTargeted);
	};
});
</script>

<section class="card-base min-w-0 px-4 py-6 sm:px-8" aria-labelledby="archive-heading">
	<header class="mb-6 flex flex-wrap items-baseline justify-between gap-3">
		<h1 id="archive-heading" class="text-2xl font-bold text-90">研究归档</h1>
		<p class="text-sm text-50" aria-live="polite" aria-atomic="true">
			{#if hasFilters && !indexLoaded}
				共 {totalPostsCount} 篇报告 · 正在筛选完整归档…
			{:else}
				共 {totalPostsCount} 篇报告 · 找到 {hasFilters || indexLoaded ? filteredPosts.length : totalPostsCount} 篇
			{/if}
		</p>
	</header>

	<div id="archive-filters" class="mb-6 space-y-4 rounded-xl border border-[var(--primary)]/20 bg-[var(--btn-plain-bg-hover)] p-4">
		<form class="grid min-w-0 gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,12rem)]" on:submit|preventDefault={() => updateFilters({ query: queryInput.trim() })}>
			<div class="min-w-0">
				<label for="archive-query" class="mb-2 block text-sm font-bold text-75">报告关键词（标题 / 描述 / 标签）</label>
				<div class="flex min-w-0 flex-wrap gap-2">
					<input id="archive-query" type="search" class="archive-control min-w-0 flex-1" placeholder="输入关键词（正文全文请用顶部搜索框）" bind:value={queryInput} on:change={() => updateFilters({ query: queryInput.trim() })} />
					<button type="submit" class="archive-button">筛选</button>
				</div>
			</div>
			<div class="min-w-0">
				<label for="archive-month" class="mb-2 block text-sm font-bold text-75">发布月份（UTC）</label>
				<select id="archive-month" class="archive-control w-full min-w-0" value={filters.month} on:change={(event) => updateFilters({ month: event.currentTarget.value })}>
					<option value="">全部月份</option>
					{#if filters.month && !monthOptions.includes(filters.month)}
						<option value={filters.month}>{formatMonth(filters.month)}</option>
					{/if}
					{#each monthOptions as month}
						<option value={month}>{formatMonth(month)}</option>
					{/each}
				</select>
			</div>
		</form>

		<div id="tag-browser">
			<label for="archive-tag-search" class="mb-2 block text-sm font-bold text-75">查找标签（完整词表，含单篇标签）</label>
			<input id="archive-tag-search" type="search" class="archive-control w-full min-w-0" placeholder="搜索规范名或旧别名" bind:value={tagSearch} />
		</div>
		<p class="text-sm text-50">同一标签维度内多选满足任一项（OR），不同维度及关键词、月份之间需同时满足（AND）。</p>
		<div class="grid min-w-0 gap-3 lg:grid-cols-3">
			{#each visibleTagGroups as group}
				<details class="min-w-0 rounded-lg border border-[var(--primary)]/20 p-3" open={Boolean(tagSearch.trim()) || group.options.some((option) => selectedTagIds.has(option.id))}>
					<summary class="cursor-pointer font-bold text-75">
						{group.label} <span class="text-sm font-normal text-50">（{group.options.length}）</span>
					</summary>
					<div class="mt-3 max-h-64 space-y-1 overflow-y-auto overscroll-contain">
						{#each group.options as option (option.id)}
							<label for={`archive-tag-${encodeURIComponent(option.id)}`} class="flex min-w-0 cursor-pointer items-start gap-2 rounded p-2 text-sm text-75 hover:bg-[var(--card-bg)]">
								<input id={`archive-tag-${encodeURIComponent(option.id)}`} type="checkbox" class="mt-1 shrink-0 accent-[var(--primary)]" checked={selectedTagIds.has(option.id)} on:change={(event) => toggleTag(option, event.currentTarget.checked)} />
								<span class="min-w-0 flex-1 break-words">{option.name}</span>
								<span class="shrink-0 text-50">{option.count} 篇</span>
							</label>
						{:else}
							<p class="py-2 text-sm text-50">没有匹配的标签</p>
						{/each}
					</div>
				</details>
			{/each}
		</div>
	</div>

	{#if hasFilters}
		<div class="mb-6 flex min-w-0 flex-wrap items-center gap-2" aria-label="已选筛选条件">
			{#each filters.tags as tag}
				<button type="button" class="archive-chip" aria-label={`移除标签：${tagLabel(tag)}`} on:click={() => removeTag(tag)}>标签：{tagLabel(tag)} <span aria-hidden="true">×</span></button>
			{/each}
			{#if filters.query}
				<button type="button" class="archive-chip" aria-label={`移除关键词：${filters.query}`} on:click={() => updateFilters({ query: "" })}>关键词：{filters.query} <span aria-hidden="true">×</span></button>
			{/if}
			{#if filters.month}
				<button type="button" class="archive-chip" aria-label={`移除月份：${formatMonth(filters.month)}`} on:click={() => updateFilters({ month: "" })}>月份：{formatMonth(filters.month)} <span aria-hidden="true">×</span></button>
			{/if}
			{#each filters.categories as category}
				<button type="button" class="archive-chip" aria-label={`移除分类：${category}`} on:click={() => updateFilters({ categories: filters.categories.filter((value) => value !== category) })}>分类：{category} <span aria-hidden="true">×</span></button>
			{/each}
			{#if filters.uncategorized}
				<button type="button" class="archive-chip" aria-label="移除分类：未分类" on:click={() => updateFilters({ uncategorized: false })}>分类：未分类 <span aria-hidden="true">×</span></button>
			{/if}
			<button type="button" class="archive-button" on:click={clearFilters}>清除全部筛选</button>
		</div>
	{/if}

	{#each groups as group (group.month)}
		<section class="mb-6 min-w-0" aria-label={formatMonth(group.month)}>
			<h2 class="mb-2 flex flex-wrap items-baseline gap-3 border-b border-[var(--primary)]/20 py-3 text-xl font-bold text-75">
				{formatMonth(group.month)}
				<span class="text-sm font-normal text-50">本页 {group.posts.length} 篇</span>
			</h2>
			<ul class="min-w-0 space-y-1">
				{#each group.posts as post (post.slug)}
					<li class="min-w-0">
						<a href={getPostUrlBySlug(post.slug)} aria-label={post.data.title} class="group flex min-w-0 flex-col gap-2 rounded-lg px-3 py-4 transition hover:bg-[var(--btn-plain-bg-hover)] sm:flex-row sm:gap-5">
							<time datetime={new Date(post.data.published).toISOString()} class="shrink-0 text-sm tabular-nums text-50 sm:pt-1">{formatDate(post.data.published)}</time>
							<div class="min-w-0 flex-1">
								<div class="break-words font-bold leading-relaxed text-75 transition group-hover:text-[var(--primary)]">{getListTitle(post.data)}</div>
								{#if post.data.description}
									<p class="mt-1 break-words text-sm leading-relaxed text-50">{post.data.description}</p>
								{/if}
							</div>
						</a>
					</li>
				{/each}
			</ul>
		</section>
	{:else}
		<div class="rounded-xl bg-[var(--btn-plain-bg-hover)] px-4 py-12 text-center">
			{#if hasFilters && !indexLoaded}
				<h2 class="text-lg font-bold text-75">正在加载完整归档索引…</h2>
			{:else}
				<h2 class="text-lg font-bold text-75">没有找到符合条件的报告</h2>
				<p class="mt-2 text-sm text-50">试试减少标签、调整关键词或切换月份。</p>
				{#if hasFilters}<button type="button" class="archive-button mt-4" on:click={clearFilters}>清除全部筛选</button>{/if}
			{/if}
		</div>
	{/each}

	{#if (hasFilters || indexLoaded ? filteredPosts.length : totalPostsCount) > 0}
		<nav class="mt-6 flex flex-wrap items-center justify-center gap-3 border-t border-[var(--primary)]/20 pt-5" aria-label="归档分页">
			<button type="button" class="archive-button" disabled={currentPage <= 1} on:click={() => updateFilters({ page: currentPage - 1 }, false)}>上一页</button>
			<span class="text-sm text-50" aria-live="polite" aria-atomic="true">第 {currentPage} / {totalPages} 页 · 每页 {PAGE_SIZE} 篇</span>
			<button type="button" class="archive-button" disabled={currentPage >= totalPages} on:click={() => updateFilters({ page: currentPage + 1 }, false)}>下一页</button>
		</nav>
	{/if}
</section>

<style>
	.archive-control {
		border: 1px solid color-mix(in srgb, var(--primary) 30%, transparent);
		border-radius: 0.5rem;
		background: var(--card-bg);
		color: rgb(0 0 0 / 0.9);
		padding: 0.6rem 0.75rem;
	}

	:global(.dark) .archive-control {
		color: rgb(255 255 255 / 0.9);
	}

	.archive-control::placeholder {
		color: rgb(0 0 0 / 0.45);
	}

	:global(.dark) .archive-control::placeholder {
		color: rgb(255 255 255 / 0.5);
	}

	.archive-control option {
		background: var(--card-bg);
		color: inherit;
	}

	.archive-button,
	.archive-chip {
		max-width: 100%;
		border-radius: 0.5rem;
		background: var(--btn-plain-bg-hover);
		color: var(--btn-content);
		padding: 0.5rem 0.75rem;
		overflow-wrap: anywhere;
		text-align: left;
		transition: background-color 150ms;
	}

	.archive-chip {
		border: 1px solid color-mix(in srgb, var(--primary) 30%, transparent);
		font-size: 0.875rem;
	}

	.archive-button:hover:not(:disabled),
	.archive-chip:hover {
		background: var(--btn-plain-bg-active);
	}

	.archive-button:disabled {
		cursor: not-allowed;
		opacity: 0.4;
	}

	:where(input, select, button, summary, a):focus-visible {
		outline: 2px solid var(--primary);
		outline-offset: 3px;
	}

	summary,
	a {
		overflow-wrap: anywhere;
	}
</style>
