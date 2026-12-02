export type TagKind = "family" | "behavior" | "format";
export type TagOption = {
	id: string;
	name: string;
	kind: TagKind;
	count: number;
};

export const TAG_KIND_LABELS: Record<TagKind, string> = {
	family: "家族 / 研究对象",
	behavior: "行为",
	format: "文件格式",
};

export const BEHAVIORS = [
	"loader",
	"backdoor",
	"downloader",
	"rat",
	"stealer",
	"dropper",
	"botnet",
	"miner",
	"injector",
	"implant",
	"ransomware",
	"pua",
	"spyware",
	"adware",
	"crypter",
] as const;
export const FORMATS = [
	"PE",
	"ELF",
	"Script",
	"MSI",
	"HTA",
	"WSF",
	"JSE",
	"ISO",
	"XLAM",
] as const;

// Only reviewed spelling variants/truncated labels belong here. Similar names
// (e.g. Lumma candidate and LummaC2) do not establish a family attribution.
const aliases: Record<string, string> = {
	aokigahara: "Aokigahara",
	catstorm: "CatStorm",
	xorddos: "XorDDoS",
	xor: "XorDDoS",
	gu: "GuLoader",
	guloader: "GuLoader",
	x: "xminer",
	xminer: "xminer",
	exe: "ExeBuilder",
	exebuilder: "ExeBuilder",
	rev: "RevStealer",
	revstealer: "RevStealer",
	dark: "DarkStealer",
	darkstealer: "DarkStealer",
	chicken: "ChickenStealer",
	chickenstealer: "ChickenStealer",
	geting: "getingminer",
	getingminer: "getingminer",
	mints: "MintsLoader",
	mintsloader: "MintsLoader",
	nik: "NIK RAT",
	"nik rat": "NIK RAT",
	"pcyybsdk side": "PcyybSDK Side-Loader",
	"pcyybsdk side-loader": "PcyybSDK Side-Loader",
	depression: "DepressionLoader",
	depressionloader: "DepressionLoader",
	private: "PrivateLoader",
	privateloader: "PrivateLoader",
	zig: "ZigStealer",
	zigstealer: "ZigStealer",
	wannacrypt: "WannaCry",
	wannacry: "WannaCry",
	"fleetdeck agent": "FleetDeck",
	"phantom-labs vrm": "VRM",
	"easyshell http": "EasyShell",
	"etherhiding 区块链载荷加载器": "EtherHiding",
	"rawbeacon 装载器": "RawBeacon",
	"未分类 delphi": "Delphi（未归因）",
	"vbkrypt 类": "VBKrypt",
	"语言 ssh": "Go SSH/PAM（未归因）",
	"语言 socks5": "Go SOCKS5（未归因）",
};
for (const name of [...BEHAVIORS, ...FORMATS])
	aliases[name.toLowerCase()] = name;

export function canonicalTag(value: string): string {
	const name = value.trim();
	return Object.hasOwn(aliases, name.toLowerCase())
		? aliases[name.toLowerCase()]
		: name;
}

export function getTagId(value: string): string {
	return canonicalTag(value).toLowerCase();
}

export function normalizeTags(tags: readonly string[]): string[] {
	const names = new Map<string, string>();
	for (const tag of tags) {
		const name = canonicalTag(tag);
		if (name && !names.has(getTagId(name))) names.set(getTagId(name), name);
	}
	return [...names.values()];
}

export function getTagKind(value: string): TagKind {
	const name = canonicalTag(value);
	if ((BEHAVIORS as readonly string[]).includes(name)) return "behavior";
	if ((FORMATS as readonly string[]).includes(name)) return "format";
	// This group includes descriptive/unattributed research subjects; membership
	// is not a claim that every label is a confirmed malware family.
	return "family";
}

export type TaggedData = {
	tags: string[];
	family?: string;
	behaviors?: string[];
	formats?: string[];
	draft?: boolean;
	translationOf?: string;
};

export function getPostTags(data: TaggedData): string[] {
	return normalizeTags([
		...data.tags,
		...(data.family ? [data.family] : []),
		...(data.behaviors ?? []),
		...(data.formats ?? []),
	]);
}

export function collectTagOptions(
	posts: readonly { data: TaggedData }[],
	includeDrafts = false,
): TagOption[] {
	const counts = new Map<string, TagOption>();
	for (const { data } of posts) {
		if (data.translationOf || (!includeDrafts && data.draft)) continue;
		for (const name of getPostTags(data)) {
			const id = getTagId(name);
			const option = counts.get(id);
			if (option) option.count++;
			else counts.set(id, { id, name, kind: getTagKind(name), count: 1 });
		}
	}
	return [...counts.values()].sort((a, b) =>
		a.name.localeCompare(b.name, "zh-CN"),
	);
}

/** Six technical filters and six recurring research subjects, at most 12. */
export function getPopularTags(options: readonly TagOption[]): TagOption[] {
	const ranked = options
		.filter((tag) => tag.count >= 2)
		.sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
	return [
		...ranked.filter((tag) => tag.kind !== "family").slice(0, 6),
		...ranked.filter((tag) => tag.kind === "family").slice(0, 6),
	];
}
