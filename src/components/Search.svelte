<script lang="ts">
import Icon from "@iconify/svelte";
import { url } from "@utils/url-utils.ts";
import { onMount } from "svelte";
import type { SearchResult } from "@/global";

const MAX_RESULTS = 12;

let keywordDesktop = "";
let keywordMobile = "";
let result: SearchResult[] = [];
let totalResults = 0;
let isSearching = false;
let hasSearched = false;
let activeKeyword = "";
let pagefindLoaded = false;
let initialized = false;
let debounceTimer: ReturnType<typeof setTimeout> | undefined;

const fakeResult: SearchResult[] = [
	{
		url: url("/"),
		meta: {
			title: "This Is a Fake Search Result",
		},
		excerpt:
			"Because the search cannot work in the <mark>dev</mark> environment.",
	},
	{
		url: url("/"),
		meta: {
			title: "If You Want to Test the Search",
		},
		excerpt: "Try running <mark>pnpm build && pnpm preview</mark> instead.",
	},
];

const togglePanel = () => {
	const panel = document.getElementById("search-panel");
	panel?.classList.toggle("float-panel-closed");
};

const setPanelVisibility = (show: boolean, isDesktop: boolean): void => {
	const panel = document.getElementById("search-panel");
	if (!panel || !isDesktop) return;

	if (show) {
		panel.classList.remove("float-panel-closed");
	} else {
		panel.classList.add("float-panel-closed");
	}
};

const search = async (keyword: string, isDesktop: boolean): Promise<void> => {
	const trimmed = keyword.trim();
	if (!trimmed) {
		setPanelVisibility(false, isDesktop);
		result = [];
		totalResults = 0;
		hasSearched = false;
		activeKeyword = "";
		isSearching = false;
		return;
	}

	if (!initialized) {
		return;
	}

	activeKeyword = trimmed;
	isSearching = true;
	setPanelVisibility(true, isDesktop);

	try {
		let searchResults: SearchResult[] = [];

		if (import.meta.env.PROD && pagefindLoaded && window.pagefind) {
			const response = await window.pagefind.search(trimmed);
			totalResults = response.results.length;
			searchResults = await Promise.all(
				response.results.slice(0, MAX_RESULTS).map((item) => item.data()),
			);
		} else if (import.meta.env.DEV) {
			searchResults = fakeResult;
			totalResults = fakeResult.length;
		} else {
			searchResults = [];
			totalResults = 0;
			console.error("Pagefind is not available in production environment.");
		}

		// Ignore stale responses if the user changed the query while awaiting Pagefind.
		if (activeKeyword !== trimmed) return;
		result = searchResults;
		hasSearched = true;
		setPanelVisibility(true, isDesktop);
	} catch (error) {
		console.error("Search error:", error);
		result = [];
		totalResults = 0;
		hasSearched = true;
		setPanelVisibility(true, isDesktop);
	} finally {
		if (activeKeyword === trimmed) {
			isSearching = false;
		}
	}
};

const scheduleSearch = (keyword: string, isDesktop: boolean) => {
	if (debounceTimer) clearTimeout(debounceTimer);
	if (!keyword.trim()) {
		void search("", isDesktop);
		return;
	}
	debounceTimer = setTimeout(() => {
		void search(keyword, isDesktop);
	}, 150);
};

onMount(() => {
	const initializeSearch = () => {
		initialized = true;
		pagefindLoaded =
			typeof window !== "undefined" &&
			!!window.pagefind &&
			typeof window.pagefind.search === "function";
		if (keywordDesktop.trim()) void search(keywordDesktop, true);
		if (keywordMobile.trim()) void search(keywordMobile, false);
	};

	if (import.meta.env.DEV) {
		initializeSearch();
	} else {
		document.addEventListener("pagefindready", initializeSearch);
		document.addEventListener("pagefindloaderror", initializeSearch);

		// Fallback in case events are not caught or pagefind is already loaded by the time this script runs
		setTimeout(() => {
			if (!initialized) {
				initializeSearch();
			}
		}, 2000);
	}

	const handleDocumentClick = (event: MouseEvent) => {
		const target = event.target as Node | null;
		const bar = document.getElementById("search-bar");
		const panel = document.getElementById("search-panel");
		const switcher = document.getElementById("search-switch");
		if (
			target &&
			!bar?.contains(target) &&
			!panel?.contains(target) &&
			!switcher?.contains(target)
		) {
			panel?.classList.add("float-panel-closed");
		}
	};

	const handleKeydown = (event: KeyboardEvent) => {
		if (event.key === "Escape") {
			document.getElementById("search-panel")?.classList.add("float-panel-closed");
		}
	};

	document.addEventListener("click", handleDocumentClick);
	document.addEventListener("keydown", handleKeydown);

	return () => {
		if (debounceTimer) clearTimeout(debounceTimer);
		document.removeEventListener("pagefindready", initializeSearch);
		document.removeEventListener("pagefindloaderror", initializeSearch);
		document.removeEventListener("click", handleDocumentClick);
		document.removeEventListener("keydown", handleKeydown);
	};
});
</script>

<!-- search bar for desktop view -->
<div id="search-bar" class="hidden lg:flex relative transition-all items-center h-11 mr-2 rounded-lg
      bg-black/[0.04] hover:bg-black/[0.06] focus-within:bg-black/[0.06]
      dark:bg-white/5 dark:hover:bg-white/10 dark:focus-within:bg-white/10
">
    <Icon icon="material-symbols:search" class="absolute text-[1.25rem] pointer-events-none ml-3 transition my-auto text-50"></Icon>
    <input
        type="search"
        aria-label="全文检索"
        placeholder="全文检索（正文 / IOC / 偏移）"
        bind:value={keywordDesktop}
        on:input={() => scheduleSearch(keywordDesktop, true)}
        on:focus={() => {
            if (keywordDesktop.trim()) void search(keywordDesktop, true);
        }}
        on:keydown={(event) => {
            if (event.key === "Enter") {
                if (debounceTimer) clearTimeout(debounceTimer);
                void search(keywordDesktop, true);
            }
        }}
        class="transition-all pl-10 pr-3 text-sm bg-transparent outline-0
         h-full w-48 focus:w-64 text-90 placeholder:text-50"
    >
</div>

<!-- toggle btn for phone/tablet view -->
<button on:click={togglePanel} aria-label="Search Panel" id="search-switch"
        class="btn-plain scale-animation lg:!hidden rounded-lg w-11 h-11 active:scale-90">
    <Icon icon="material-symbols:search" class="text-[1.25rem]"></Icon>
</button>

<!-- search panel -->
<div id="search-panel" class="float-panel float-panel-closed search-panel absolute md:w-[30rem]
top-20 left-4 md:left-[unset] right-4 shadow-2xl rounded-2xl p-2">

    <!-- search bar inside panel for phone/tablet -->
    <div id="search-bar-inside" class="flex relative lg:hidden transition-all items-center h-11 rounded-xl
      bg-black/[0.04] hover:bg-black/[0.06] focus-within:bg-black/[0.06]
      dark:bg-white/5 dark:hover:bg-white/10 dark:focus-within:bg-white/10
  ">
        <Icon icon="material-symbols:search" class="absolute text-[1.25rem] pointer-events-none ml-3 transition my-auto text-50"></Icon>
        <input
            type="search"
            aria-label="全文检索"
            placeholder="全文检索（正文 / IOC / 偏移）"
            bind:value={keywordMobile}
            on:input={() => scheduleSearch(keywordMobile, false)}
            on:keydown={(event) => {
                if (event.key === "Enter") {
                    if (debounceTimer) clearTimeout(debounceTimer);
                    void search(keywordMobile, false);
                }
            }}
            class="pl-10 pr-3 absolute inset-0 text-sm bg-transparent outline-0
               text-90 placeholder:text-50"
        >
    </div>

    <!-- search status / results -->
    {#if isSearching}
        <div class="px-3 py-4 text-sm text-50">正在检索正文…</div>
    {:else if hasSearched && result.length === 0}
        <div class="px-3 py-4 text-sm text-50">
            {#if import.meta.env.PROD && !pagefindLoaded}
                全文索引暂未就绪，请前往归档页按标题或标签筛选。
            {:else}
                未在正文中找到「{activeKeyword}」相关内容。
            {/if}
        </div>
    {:else}
        {#each result as item}
            <a href={item.url}
               on:click={() => setPanelVisibility(false, true)}
               class="transition first-of-type:mt-2 lg:first-of-type:mt-0 group block
           rounded-xl text-lg px-3 py-2 hover:bg-[var(--btn-plain-bg-hover)] active:bg-[var(--btn-plain-bg-active)]">
                <div class="transition text-90 inline-flex font-bold group-hover:text-[var(--primary)]">
                    {item.meta.title}<Icon icon="fa6-solid:chevron-right" class="transition text-[0.75rem] translate-x-1 my-auto text-[var(--primary)]"></Icon>
                </div>
                <div class="transition text-sm text-50">
                    {@html item.excerpt}
                </div>
            </a>
        {/each}
        {#if totalResults > result.length}
            <div class="px-3 pt-2 pb-1 text-xs text-50">已显示前 {result.length} / {totalResults} 条正文匹配</div>
        {/if}
    {/if}

    {#if activeKeyword && !isSearching}
        <a href={url(`/archive/?q=${encodeURIComponent(activeKeyword)}`)}
           on:click={() => setPanelVisibility(false, true)}
           class="mt-1 block rounded-xl border-t border-[var(--line-divider)] px-3 py-2.5 text-sm font-medium text-[var(--primary)] transition hover:bg-[var(--btn-plain-bg-hover)]">
            在归档中按标题 / 标签筛选「{activeKeyword}」→
        </a>
    {/if}
</div>

<style>
  input:focus {
    outline: 0;
  }
  .search-panel {
    max-height: calc(100vh - 100px);
    overflow-y: auto;
  }
</style>
