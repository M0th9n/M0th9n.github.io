import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import {
	filterArchivePosts,
	getListTitle,
	getMonthKey,
	readArchiveFilters,
	writeArchiveFilters,
} from "../src/utils/archive-utils.ts";
import {
	canonicalTag,
	collectTagOptions,
	getPopularTags,
	getPostTags,
	getTagId,
	normalizeTags,
} from "../src/utils/tag-utils.ts";

function loadPosts() {
	return readdirSync(new URL("../src/content/posts/", import.meta.url))
		.filter((name) => name.endsWith(".md"))
		.map((name) => {
			const content = readFileSync(
				new URL(`../src/content/posts/${name}`, import.meta.url),
				"utf8",
			);
			const fm = content.split(/^---\s*$/m)[1];
			const field = (key) =>
				fm.match(new RegExp(`^${key}:\\s*(.*)$`, "m"))?.[1]?.trim();
			const scalar = (key) => (field(key) ?? "").replace(/^["']|["']$/g, "");
			const list = (key) => (field(key) ? JSON.parse(field(key)) : []);
			return {
				slug: name.slice(0, -3),
				data: {
					title: scalar("title"),
					...(scalar("listTitle") ? { listTitle: scalar("listTitle") } : {}),
					description: scalar("description"),
					tags: list("tags"),
					...(scalar("family") ? { family: scalar("family") } : {}),
					behaviors: list("behaviors"),
					formats: list("formats"),
					category: scalar("category"),
					published: scalar("published"),
					draft: field("draft") === "true",
					translationOf: scalar("translationOf"),
				},
			};
		});
}
const posts = loadPosts();
const filters = (query = "") => readArchiveFilters(new URLSearchParams(query));

test("reviewed aliases have stable IDs and deduplicate within a post", () => {
	assert.equal(canonicalTag(" AOKIGAHARA "), "Aokigahara");
	assert.equal(canonicalTag("Gu"), "GuLoader");
	assert.equal(canonicalTag("语言 SSH"), "Go SSH/PAM（未归因）");
	assert.equal(getTagId("语言 SSH"), getTagId(canonicalTag("语言 SSH")));
	assert.deepEqual(normalizeTags(["catstorm", " CatStorm ", "PE", "pe", ""]), [
		"CatStorm",
		"PE",
	]);
	assert.notEqual(getTagId("Lumma"), getTagId("LummaC2"));
	assert.equal(getTagId("__proto__"), "__proto__");
	assert.equal(getTagId("constructor"), "constructor");
	assert.equal(getTagId("FleetDeck"), getTagId("FleetDeck Agent"));
	assert.equal(canonicalTag("Rev"), "RevStealer");
	assert.equal(canonicalTag("Private"), "PrivateLoader");
	assert.equal(canonicalTag("Zig"), "ZigStealer");
	assert.equal(canonicalTag("XOR"), "XorDDoS");
	assert.equal(canonicalTag("WannaCrypt"), "WannaCry");
});

test("published corpus counts merge spelling variants but exclude drafts and translations", () => {
	const counts = collectTagOptions(posts);
	const originals = posts.filter(
		({ data }) => !data.draft && !data.translationOf,
	);
	for (const name of ["Aokigahara", "CatStorm", "XorDDoS"]) {
		const expected = originals.filter(({ data }) =>
			data.tags.some((tag) => tag.toLowerCase() === name.toLowerCase()),
		).length;
		assert.equal(
			counts.find((tag) => tag.id === getTagId(name))?.count,
			expected,
		);
		for (const alias of [name, name.toUpperCase(), name.toLowerCase()]) {
			assert.equal(
				filterArchivePosts(posts, filters(`tag=${encodeURIComponent(alias)}`))
					.length,
				expected,
			);
		}
	}
	assert.equal(filterArchivePosts(posts, filters()).length, originals.length);
	assert.equal(
		counts.length,
		new Set(originals.flatMap(({ data }) => data.tags.map(getTagId))).size,
	);
	assert.ok(counts.some((tag) => tag.count === 1));
	const popular = getPopularTags(counts);
	assert.equal(popular.length, 12);
	assert.ok(popular.every((tag) => tag.count >= 2));
	assert.equal(new Set(popular.map((tag) => tag.id)).size, popular.length);
});

test("counting is once per original per identity", () => {
	const data = { tags: ["CatStorm", "catstorm"] };
	assert.equal(
		collectTagOptions([
			{ data },
			{ data: { ...data, draft: true } },
			{ data: { ...data, translationOf: "original" } },
		])[0].count,
		1,
	);
	assert.deepEqual(
		getPostTags({
			tags: ["PE"],
			family: "Gu",
			behaviors: ["loader"],
			formats: ["PE"],
		}),
		["PE", "GuLoader", "loader"],
	);
});

test("same dimension is OR, different dimensions are AND", () => {
	const f = filters("tag=PE&tag=ELF&tag=loader&tag=downloader");
	const matches = filterArchivePosts(posts, f);
	assert.ok(matches.length > 0);
	assert.ok(
		matches.every(
			({ data }) =>
				data.tags.some((tag) => ["PE", "ELF"].includes(tag)) &&
				data.tags.some((tag) => ["loader", "downloader"].includes(tag)),
		),
	);
	const catStorm = posts.filter(
		({ data }) =>
			!data.draft &&
			!data.translationOf &&
			data.tags.some((tag) => tag.toLowerCase() === "catstorm") &&
			data.tags.includes("ELF"),
	);
	assert.equal(
		filterArchivePosts(posts, filters("tag=CatStorm&tag=ELF")).length,
		catStorm.length,
	);
	assert.equal(filterArchivePosts(posts, filters("tag=nonexistent")).length, 0);
});

test("URL state round-trips legacy category, month, search, tags and page", () => {
	const f = filters(
		"tag=catstorm&tag=CATSTORM&category=恶意样本日报&q= ELF &month=2026-11&page=2",
	);
	assert.equal(f.tags.length, 1);
	assert.deepEqual(readArchiveFilters(writeArchiveFilters(f)), f);
	assert.equal(filters("page=-1&month=2026-99").page, 1);
	assert.equal(filters("month=2026-99").month, "");
	assert.equal(filters("page=Infinity").page, 1);
	assert.equal(
		filterArchivePosts(posts, filters("uncategorized=true")).length,
		posts.filter(
			({ data }) => !data.draft && !data.translationOf && !data.category,
		).length,
	);
	assert.equal(
		filterArchivePosts(posts, filters("month=2026-10")).length,
		posts.filter(
			({ data }) =>
				!data.draft &&
				!data.translationOf &&
				data.published.startsWith("2026-10"),
		).length,
	);
	assert.equal(
		filterArchivePosts(posts, filters("q=Gu")).some(({ data }) =>
			data.tags.includes("GuLoader"),
		),
		true,
	);
});

test("dates are timezone independent and compact titles preserve attribution", () => {
	assert.equal(getMonthKey("2026-11-01T00:00:00Z"), "2026-11");
	const data = {
		title: "恶意样本分析：Lumma (candidate)（PE · exe · 1234abcd）",
		tags: [],
		published: "2026-11-01",
	};
	assert.equal(getListTitle(data), "Lumma (candidate)");
	assert.equal(
		getListTitle({
			...data,
			title: "Malware Analysis: Mirai (ELF · elf · 1909c5e5)",
		}),
		"Mirai",
	);
	assert.equal(
		getListTitle({
			...data,
			title: "Malicious sample analysis: Test (PE · exe · 1234abcd)",
		}),
		"Test",
	);
	assert.equal(
		getListTitle({ ...data, listTitle: "明确的核心发现" }),
		"明确的核心发现",
	);
	assert.equal(
		data.title,
		"恶意样本分析：Lumma (candidate)（PE · exe · 1234abcd）",
	);
});

test("published daily reports follow title, tag, format, and listTitle conventions", () => {
	const extFormatMap = {
		exe: "PE",
		dll: "PE",
		elf: "ELF",
		msi: "MSI",
		hta: "HTA",
		wsf: "WSF",
		jse: "JSE",
		iso: "ISO",
		xlam: "XLAM",
		vbe: "Script",
		vbs: "Script",
		ps1: "Script",
		bat: "Script",
		sh: "Script",
		py: "Script",
		js: "Script",
	};
	const originals = posts.filter(
		({ data }) => !data.draft && !data.translationOf,
	);
	const translations = posts.filter(
		({ data }) => !data.draft && Boolean(data.translationOf),
	);

	const listTitles = new Set();
	for (const { slug, data } of originals) {
		assert.match(data.title, /^恶意样本分析：/, `${slug}: ZH prefix`);
		assert.doesNotMatch(data.title, /[()]/, `${slug}: no ASCII parens in ZH title`);
		assert.doesNotMatch(data.title, /）（/, `${slug}: no adjacent parens`);
		assert.deepEqual(
			data.tags,
			normalizeTags(data.tags),
			`${slug}: tags must be canonical and deduplicated`,
		);
		const extMatch = data.title.match(/·\s*([a-z0-9]+)\s*·\s*[a-f\d]{8}[）)]\s*$/i);
		if (extMatch) {
			const expectedFormat = extFormatMap[extMatch[1].toLowerCase()];
			if (expectedFormat) {
				assert.ok(
					getPostTags(data).includes(expectedFormat),
					`${slug}: missing format tag ${expectedFormat} for .${extMatch[1]}`,
				);
			}
		}
		const lt = getListTitle(data);
		assert.ok(!listTitles.has(lt), `${slug}: duplicate listTitle "${lt}"`);
		listTitles.add(lt);
	}

	for (const { slug, data } of translations) {
		assert.match(
			data.title,
			/^Malware Sample Analysis:\s+/,
			`${slug}: EN prefix`,
		);
		assert.deepEqual(
			data.tags,
			normalizeTags(data.tags),
			`${slug}: translation tags must be canonical`,
		);
	}
});
