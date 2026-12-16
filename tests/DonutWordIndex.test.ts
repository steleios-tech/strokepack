import { describe, expect, test } from "bun:test";
import languages from "../config/languages.json";
import { ValidationError } from "../src/domain/validation.ts";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import {
	type DonutEntry,
	DonutWordIndex,
	MAX_ALPHABET,
	MAX_RESULTS,
} from "../src/services/donut/DonutWordIndex.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { alignedCosine, coordinates, random } from "./helpers.ts";

const build = (entries: Iterable<DonutEntry>) =>
	DonutWordIndex.build(coordinates, entries);
const en = (...words: string[]): DonutEntry[] =>
	words.map((word) => ({ word, language: "en" }));
const addresses = (e: DonutEntry) =>
	coordinates.wordAddresses(e.word, e.language);
/** One entry per distinct word, keeping the first. */
const distinct = (entries: DonutEntry[]): DonutEntry[] => {
	const byKey = new Map<string, DonutEntry>();
	for (const e of entries) {
		const key = addresses(e).join();
		if (!byKey.has(key)) byKey.set(key, e);
	}
	return [...byKey.values()];
};

const next = random(42);
const LATIN = "abcdefghijklmnop";
const SCRIPTS = [
	LATIN,
	"अइउऊएकखगघ",
	"абвгдежзи",
	"文字化漢",
	"🚀🎉😀",
	"∑∫√",
	"!?-_",
];
const pick = <T>(xs: readonly T[]): T =>
	xs[Math.floor(next() * xs.length)] as T;

function randomEntry(mixed: boolean): DonutEntry {
	const length = 1 + Math.floor(next() * 8);
	const script = mixed ? pick(SCRIPTS) : LATIN;
	let word = "";
	for (let i = 0; i < length; i++) {
		const from = mixed && next() < 0.3 ? pick(SCRIPTS) : script;
		word += pick([...from]);
	}
	return { word, language: mixed ? pick(["en", "fr", "de", "tr"]) : "en" };
}

describe("search", () => {
	test.each([
		["one plane", false],
		["many planes", true],
	] as const)("%s: agrees with a brute-force sphere search", (_, mixed) => {
		const entries = distinct(
			Array.from({ length: 1_500 }, () => randomEntry(mixed)),
		);
		const index = build(entries);
		expect(index.size).toBe(entries.length);
		for (let t = 0; t < 40; t++) {
			const query = randomEntry(mixed);
			const q = addresses(query);
			const matches = index.search(query, 12);
			const ranked = entries
				.map((e) => alignedCosine(q, addresses(e)))
				.sort((a, b) => b - a);
			expect(matches).toHaveLength(12);
			matches.forEach((m, r) => {
				const real = alignedCosine(q, addresses(m));
				expect(Math.abs(m.cosine - real)).toBeLessThan(1e-11);
				expect(Math.abs(real - (ranked[r] as number))).toBeLessThan(1e-11);
			});
		}
	});

	test.each([
		["one plane", false],
		["many planes", true],
	] as const)("%s: skipping blocks never changes a result", (_, mixed) => {
		const entries = distinct(
			Array.from({ length: 1_000 }, () => randomEntry(mixed)),
		).slice(0, MAX_RESULTS);
		const plain = build(entries);
		const ordered = plain.hilbertOrdered();
		for (let t = 0; t < 40; t++) {
			const query = t % 3 === 0 ? pick(entries) : randomEntry(mixed);
			// Asking for every word skips nothing, so this is the full ranking.
			const all = plain.searchCounted(query, MAX_RESULTS);
			expect(all.scored).toBe(entries.length);
			expect(all.matches).toHaveLength(entries.length);
			for (const limit of [1, 2, 10, 300, entries.length]) {
				const want = all.matches.slice(0, limit);
				expect(plain.search(query, limit)).toEqual(want);
				expect(ordered.search(query, limit)).toEqual(want);
			}
		}
	});

	test("Hilbert order keeps every word and lets most blocks be skipped", () => {
		const entries = distinct(
			Array.from({ length: 20_000 }, () => randomEntry(true)),
		);
		const plain = build(entries);
		const ordered = plain.hilbertOrdered();
		const sorted = (index: DonutWordIndex) =>
			Array.from({ length: index.size }, (_, i) =>
				addresses(index.entry(i)).join(),
			).sort();
		expect(sorted(ordered)).toEqual(sorted(plain));
		let before = 0;
		let after = 0;
		for (let t = 0; t < 30; t++) {
			const query = pick(entries);
			const a = plain.searchCounted(query, 1);
			const b = ordered.searchCounted(query, 1);
			expect(b.matches).toEqual(a.matches);
			before += a.scored;
			after += b.scored;
		}
		expect(after).toBeLessThan(before / 2);
	});

	test("the order words are added in does not matter", () => {
		const entries = distinct(
			Array.from({ length: 400 }, () => randomEntry(true)),
		);
		const forward = build(entries);
		const backward = build([...entries].reverse());
		for (let t = 0; t < 20; t++) {
			const query = randomEntry(true);
			expect(backward.search(query, 25)).toEqual(forward.search(query, 25));
		}
	});

	test("finds every word itself first, with cosine 1", () => {
		const index = build([
			...en("cat", "car", "🚀", "a+b", "जयपुर"),
			{ word: "chat", language: "fr" },
		]);
		for (let i = 0; i < index.size; i++) {
			const [best] = index.search(index.entry(i), 1);
			expect(best).toMatchObject(index.entry(i));
			expect(best?.cosine).toBeCloseTo(1, 12);
		}
	});

	test("the same letters score exactly alike in every language", () => {
		const words = ["fr", "vi", "en", "de"].map((language) => ({
			word: "chat",
			language,
		}));
		const index = build([...en("char", "that"), ...words]);
		const order = (language: string) =>
			index.search({ word: "chat", language }).map((m) => [m.word, m.language]);
		// The query's own language first, then the others by code.
		expect(order("vi").slice(0, 4)).toEqual([
			["chat", "vi"],
			["chat", "de"],
			["chat", "en"],
			["chat", "fr"],
		]);
		expect(order("en")[0]).toEqual(["chat", "en"]);
		for (const m of index.search({ word: "chat", language: "tr" }, 4)) {
			expect(m.word).toBe("chat");
			expect(m.cosine).toBeCloseTo(1, 12);
		}
	});

	test("the order of the language list does not matter", () => {
		const other = new DonutCoordinates(
			new LanguageSphereService().build([
				...languages.slice(0, -1).reverse(),
				...languages.slice(-1),
			]),
		);
		const entries = distinct(
			Array.from({ length: 400 }, () => randomEntry(true)),
		);
		const a = build(entries);
		const b = DonutWordIndex.build(other, entries);
		for (let t = 0; t < 20; t++) {
			const query = randomEntry(true);
			expect(b.search(query, 25)).toEqual(a.search(query, 25));
		}
	});

	test("returns every word when the limit is larger than the index", () => {
		const matches = build(en("a", "b")).search(
			{ word: "a", language: "en" },
			MAX_RESULTS,
		);
		expect(matches.map((m) => m.word)).toEqual(["a", "b"]);
	});
});

describe("build", () => {
	test("keeps equal addresses once, and equal letters in two languages twice", () => {
		const index = build([
			{ word: "जय", language: "en" },
			{ word: "जय", language: "fr" },
			{ word: "chat", language: "en" },
			{ word: "chat", language: "fr" },
			{ word: "chat", language: "fr" },
		]);
		expect(index.size).toBe(3);
		expect(index.entry(0)).toEqual({ word: "जय", language: "en" });
		expect(index.entry(2)).toEqual({ word: "chat", language: "fr" });
	});

	test("accepts the longest word and no longer", () => {
		const longest = "🚀".repeat(24);
		expect(build(en(longest)).entry(0).word).toBe(longest);
		expect(() => build(en("a".repeat(25)))).toThrow(ValidationError);
	});

	test("refuses more distinct characters than a position can hold", () => {
		function* tooMany(): Generator<DonutEntry> {
			const han = Array.from({ length: 42_000 }, (_, i) =>
				String.fromCodePoint(0x20000 + i),
			);
			for (const word of han) yield { word, language: "en" };
			// The same characters again, on the Japanese plane.
			for (const c of han) yield { word: `${c}あ`, language: "en" };
		}
		expect(() => build(tooMany())).toThrow(`at most ${MAX_ALPHABET} distinct`);
	});

	test("refuses an empty index and malformed entries", () => {
		expect(() => build([])).toThrow(ValidationError);
		const bad: unknown[] = [
			null,
			"cat",
			{},
			{ word: "a" },
			{ word: 1, language: "en" },
			{ word: "a", language: "xx" },
		];
		for (const entry of bad) {
			expect(() => build([entry as DonutEntry])).toThrow(ValidationError);
		}
	});
});

describe("bounds", () => {
	const index = build(en("cat"));
	const cat = { word: "cat", language: "en" };

	test.each([0, -1, 1.5, Number.NaN, MAX_RESULTS + 1])(
		"refuses limit %p",
		(limit) => {
			expect(() => index.search(cat, limit)).toThrow(ValidationError);
		},
	);

	test.each([-1, 1, 0.5])("refuses entry %p", (i) => {
		expect(() => index.entry(i)).toThrow(ValidationError);
	});

	test("refuses a bad query", () => {
		expect(() => index.search({ word: "", language: "en" })).toThrow(
			ValidationError,
		);
		expect(() => index.search(null as unknown as DonutEntry)).toThrow(
			ValidationError,
		);
	});
});
