import {
	canonicalTag,
	getPostTags,
	getTagId,
	getTagKind,
} from "./tag-utils.ts";

export type ArchivePost = {
	slug: string;
	data: {
		title: string;
		listTitle?: string;
		tags: string[];
		category?: string | null;
		published: Date | string;
		description?: string;
		draft?: boolean;
		translationOf?: string;
		family?: string;
		behaviors?: string[];
		formats?: string[];
	};
};
export type ArchiveFilters = {
	tags: string[];
	categories: string[];
	uncategorized: boolean;
	query: string;
	month: string;
	page: number;
};

export function readArchiveFilters(params: URLSearchParams): ArchiveFilters {
	const page = Number(params.get("page") ?? 1);
	const month = params.get("month") ?? "";
	return {
		tags: [...new Set(params.getAll("tag").map(getTagId).filter(Boolean))],
		categories: [
			...new Set(
				params
					.getAll("category")
					.map((c) => c.trim())
					.filter(Boolean),
			),
		],
		uncategorized: params.get("uncategorized") === "true",
		query: (params.get("q") ?? "").trim(),
		month: /^\d{4}-(0[1-9]|1[0-2])$/.test(month) ? month : "",
		page: Number.isSafeInteger(page) && page > 0 ? page : 1,
	};
}

export function writeArchiveFilters(filters: ArchiveFilters): URLSearchParams {
	const params = new URLSearchParams();
	for (const tag of filters.tags) params.append("tag", getTagId(tag));
	for (const category of filters.categories)
		params.append("category", category);
	if (filters.uncategorized) params.set("uncategorized", "true");
	if (filters.query.trim()) params.set("q", filters.query.trim());
	if (filters.month) params.set("month", filters.month);
	if (filters.page > 1) params.set("page", String(filters.page));
	return params;
}

export function getMonthKey(date: Date | string): string {
	return new Date(date).toISOString().slice(0, 7);
}

export function filterArchivePosts(
	posts: readonly ArchivePost[],
	filters: ArchiveFilters,
): ArchivePost[] {
	const groups = new Map<string, Set<string>>();
	for (const tag of filters.tags) {
		const kind = getTagKind(tag);
		if (!groups.has(kind)) groups.set(kind, new Set());
		groups.get(kind)?.add(getTagId(tag));
	}
	const query = filters.query.toLocaleLowerCase();
	return posts.filter(({ data }) => {
		if (data.draft || data.translationOf) return false;
		const tags = getPostTags(data);
		const ids = new Set(tags.map(getTagId));
		for (const selected of groups.values()) {
			if (![...selected].some((id) => ids.has(id))) return false;
		}
		if (
			filters.categories.length &&
			!filters.categories.includes(data.category?.trim() ?? "")
		)
			return false;
		if (filters.uncategorized && data.category?.trim()) return false;
		if (filters.month && getMonthKey(data.published) !== filters.month)
			return false;
		if (query) {
			const text = [data.title, data.listTitle, data.description, ...tags]
				.join(" ")
				.toLocaleLowerCase();
			// Also resolve a legacy tag spelling entered in the search box.
			if (!text.includes(query) && !ids.has(getTagId(filters.query)))
				return false;
		}
		return true;
	});
}

/** Shorten only the template prefix and final format/hash suffix, not attribution. */
export function getListTitle(data: ArchivePost["data"]): string {
	if (data.listTitle?.trim()) return data.listTitle.trim();
	return (
		data.title
			.replace(
				/^(?:恶意样本分析|Malware(?:\s+Sample)?\s+Analysis|Malicious\s+Sample\s+Analysis)\s*[:：]\s*/i,
				"",
			)
			.replace(
				/\s*[（(](?:PE|ELF|other|Script|MSI|HTA|WSF|JSE|ISO|XLAM)\s*·[^（）()]+·\s*[a-f\d]{8}[）)]\s*$/i,
				"",
			)
			.trim() || data.title
	);
}

export function toArchivePost(post: ArchivePost): ArchivePost {
	return {
		slug: post.slug,
		data: {
			title: post.data.title,
			...(post.data.listTitle ? { listTitle: post.data.listTitle } : {}),
			tags: post.data.tags,
			...(post.data.category ? { category: post.data.category } : {}),
			published: post.data.published,
			...(post.data.description ? { description: post.data.description } : {}),
			...(post.data.family ? { family: post.data.family } : {}),
			...(post.data.behaviors?.length ? { behaviors: post.data.behaviors } : {}),
			...(post.data.formats?.length ? { formats: post.data.formats } : {}),
		},
	};
}

export function getTagLabel(
	id: string,
	options: readonly { id: string; name: string }[],
): string {
	return (
		options.find((tag) => tag.id === getTagId(id))?.name ?? canonicalTag(id)
	);
}
