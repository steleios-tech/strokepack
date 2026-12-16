import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { PLANE_STRIDE } from "../src/services/donut/DonutCoordinates.ts";
import {
	type DonutEntry,
	DonutWordIndex,
	MAX_RESULTS,
} from "../src/services/donut/DonutWordIndex.ts";
import { IndexCipher } from "../src/services/donut/IndexCipher.ts";
import { SealedIndex } from "../src/services/donut/SealedIndex.ts";
import { coordinates, random } from "./helpers.ts";

const build = (entries: DonutEntry[]) =>
	DonutWordIndex.build(coordinates, entries);
const en = (...words: string[]): DonutEntry[] =>
	words.map((word) => ({ word, language: "en" }));
const ask = (
	index: DonutWordIndex,
	word: string,
	limit = 10,
	language = "en",
) => index.searchTyped({ word, language }, limit);

interface Slow {
	mistakes: number;
	wrong: number;
}

/** The textbook table, with nothing clever in it: fewest mistakes, then fewest wrong letters. */
function slowCount(a: readonly string[], b: readonly string[]): Slow {
	const less = (x: Slow, y: Slow) =>
		x.mistakes - y.mistakes || x.wrong - y.wrong;
	const t = Array.from({ length: a.length + 1 }, (_, i) =>
		Array.from(
			{ length: b.length + 1 },
			(_, j): Slow => ({ mistakes: i === 0 ? j : i, wrong: 0 }),
		),
	);
	const plus = (i: number, j: number, mistakes: number, wrong = 0): Slow => {
		const from = t[i]?.[j] as Slow;
		return { mistakes: from.mistakes + mistakes, wrong: from.wrong + wrong };
	};
	for (let i = 1; i <= a.length; i++) {
		for (let j = 1; j <= b.length; j++) {
			const same = a[i - 1] === b[j - 1];
			const ways = [
				plus(i - 1, j, 1),
				plus(i, j - 1, 1),
				plus(i - 1, j - 1, same ? 0 : 1, same ? 0 : 1),
			];
			if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
				ways.push(plus(i - 2, j - 2, 1));
			}
			(t[i] as Slow[])[j] = ways.sort(less)[0] as Slow;
		}
	}
	return t[a.length]?.[b.length] as Slow;
}

/** The whole ranking rule again, over every word, with a plain sort. */
function slowSearch(entries: DonutEntry[], query: DonutEntry) {
	const at = (e: DonutEntry) => coordinates.wordAddresses(e.word, e.language);
	const q = at(query);
	const letters = [...query.word];
	const text = (a: DonutEntry, b: DonutEntry) => {
		const [x, y] = [a, b].map((e) =>
			[...e.word].map((c) => c.codePointAt(0) as number),
		) as [number[], number[]];
		for (let k = 0; k < Math.min(x.length, y.length); k++) {
			const d = (x[k] as number) - (y[k] as number);
			if (d !== 0) return d;
		}
		return x.length - y.length;
	};
	return entries
		.map((e) => ({
			e,
			...slowCount(letters, [...e.word]),
			start: [...e.word][0] === letters[0] ? 0 : 1,
			off: at(e).filter(
				(a, k) =>
					k < q.length &&
					Math.floor(a / PLANE_STRIDE) !==
						Math.floor((q[k] as number) / PLANE_STRIDE),
			).length,
		}))
		.sort(
			(x, y) =>
				x.mistakes - y.mistakes ||
				x.start - y.start ||
				x.wrong - y.wrong ||
				x.off - y.off ||
				text(x.e, y.e) ||
				(x.e.language < y.e.language ? -1 : 1),
		)
		.map(({ e, mistakes }) => ({ ...e, mistakes }));
}

describe("one word against one query", () => {
	test.each([
		["cat", "cat", 0],
		["cat", "cats", 1], // extra letter
		["cat", "at", 1], // missing first letter
		["cat", "scat", 1], // every letter shifted
		["cat", "cut", 1], // wrong letter
		["cat", "act", 1], // swapped neighbours
		["cat", "dog", 3],
		["ca", "abc", 3], // a swapped pair is not changed again
		["a", "b", 1],
		["a", "bcd", 3],
		["begining", "beginning", 1],
		["recieve", "receive", 1],
		["cat", "Cat", 1], // capitals are different letters
		["cafe", "café", 1],
		["café", "cafe\u0301", 2], // é as one character, and as e + an accent
		["a", "а", 1], // Latin and Cyrillic
		["👍", "👍🏽", 1], // a skin tone is a character of its own
		["abcdefghijklmnopqrstuvwx", "bcdefghijklmnopqrstuvwxa", 2],
		["abcdefghijklmnopqrstuvwx", "z", 24],
	])("%s, %s: %i", (a, b, mistakes) => {
		const found = (index: string, query: string) =>
			ask(build(en(index)), query)[0]?.mistakes;
		expect(found(b, a)).toBe(mistakes);
		expect(found(a, b)).toBe(mistakes);
	});
});

describe("the order of the results", () => {
	test("a mistyped word is nearer than another word: the fault in 0.1.1", () => {
		const index = build(en("dog", "cats"));
		expect(index.search({ word: "cat", language: "en" })[0]?.word).toBe("dog");
		expect(ask(index, "cat").map((m) => m.word)).toEqual(["cats", "dog"]);
	});

	test("mistakes, first letter, wrong letters, then letter order", () => {
		const index = build(en("bat", "cut", "cats", "cat", "cot", "coats", "at"));
		expect(ask(index, "cat").map((m) => m.word)).toEqual([
			"cat",
			"cats",
			"cot",
			"cut",
			"at",
			"bat",
			"coats",
		]);
	});

	test("language never changes the mistakes; the query's own comes first", () => {
		const index = build([
			{ word: "chat", language: "en" },
			{ word: "chat", language: "fr" },
			{ word: "chats", language: "fr" },
		]);
		expect(ask(index, "chat", 10, "fr")).toEqual([
			{ word: "chat", language: "fr", mistakes: 0 },
			{ word: "chat", language: "en", mistakes: 0 },
			{ word: "chats", language: "fr", mistakes: 1 },
		]);
	});

	test.each([
		["few letters", [..."abc"], 8],
		["long words", [..."ab"], 24],
		["many scripts", [..."abéжіअ漢か🚀∑"], 6],
	])("%s: agrees with the slow search, in any order", (_, letters, longest) => {
		const next = random(21);
		const pick = <T>(xs: readonly T[]) =>
			xs[Math.floor(next() * xs.length)] as T;
		const entry = (): DonutEntry => ({
			word: Array.from({ length: 1 + Math.floor(next() * longest) }, () =>
				pick(letters),
			).join(""),
			language: pick(["en", "fr"]),
		});
		const all = build(Array.from({ length: 600 }, entry));
		const entries = Array.from({ length: all.size }, (_, i) => all.entry(i));
		const ordered = all.hilbertOrdered();
		for (let t = 0; t < 40; t++) {
			const query = entry();
			const limit = pick([1, 3, 10, 50, MAX_RESULTS]);
			const expected = slowSearch(entries, query).slice(0, limit);
			expect(all.searchTyped(query, limit)).toEqual(expected);
			expect(ordered.searchTyped(query, limit)).toEqual(expected);
		}
	});

	test("a saved file gives the same answers", () => {
		const entries = en("receive", "recipe", "deceive", "relieve", "recite");
		const index = build(entries);
		const sealed = new SealedIndex(
			new IndexCipher(new Uint8Array(32).fill(7)),
			coordinates,
		);
		expect(ask(sealed.open(sealed.seal(index)), "recieve")).toEqual(
			ask(index, "recieve"),
		);
	});
});

describe("limits", () => {
	const index = build(en("cat", "dog"));

	test("fewer words than asked for: all of them, best first", () => {
		expect(ask(index, "zzzzzzzz", MAX_RESULTS)).toHaveLength(2);
		expect(ask(build(en("a")), "b")).toEqual([
			{ word: "a", language: "en", mistakes: 1 },
		]);
	});

	test("letters that no word has", () => {
		expect(ask(index, "漢字")[0]?.mistakes).toBe(3);
	});

	test.each(["", "two words", "tab\t", "a".repeat(25), "\u0378"])(
		"refuses the query %p",
		(word) => {
			expect(() => ask(index, word)).toThrow(ValidationError);
		},
	);

	test.each([0, -1, 1.5, Number.NaN, MAX_RESULTS + 1])(
		"refuses a limit of %p",
		(limit) => {
			expect(() => ask(index, "cat", limit)).toThrow(ValidationError);
		},
	);

	test.each([
		null,
		undefined,
		"cat",
		{ word: "cat" },
		{ word: 1, language: "en" },
	])("refuses %p as a query", (query) => {
		expect(() => index.searchTyped(query as unknown as DonutEntry)).toThrow(
			ValidationError,
		);
	});

	test("refuses an unknown language", () => {
		expect(() => ask(index, "cat", 10, "xx")).toThrow("unknown language");
	});

	describe("null, missing and empty values are refused, never read as a word", () => {
		const key = new IndexCipher(new Uint8Array(32).fill(7));
		const sealed = new SealedIndex(key, coordinates);
		const none = null as never;
		const missing = undefined as never;
		const cases: [string, () => unknown][] = [
			["null query", () => index.searchTyped(none)],
			["missing query", () => index.searchTyped(missing)],
			["null word", () => ask(index, none)],
			["null language", () => ask(index, "cat", 10, none)],
			["null limit", () => ask(index, "cat", none)],
			["the NUL character", () => ask(index, "ca\u0000t")],
			["null entry", () => build([none])],
			["null word in an entry", () => build([{ word: none, language: "en" }])],
			[
				"null language in an entry",
				() => build([{ word: "a", language: none }]),
			],
			["no entries", () => build([])],
			["null code points", () => coordinates.addressesOf(none, "en")],
			["missing code points", () => coordinates.addressesOf(missing, "en")],
			["a null code point", () => coordinates.addressesOf([97, none], "en")],
			[
				"a missing code point",
				() => coordinates.addressesOf(new Array(2), "en"),
			],
			[
				"null language for code points",
				() => coordinates.addressesOf([97], none),
			],
			["an empty file", () => sealed.open(new Uint8Array(0))],
			["a file of zeros", () => sealed.open(new Uint8Array(200))],
		];
		test.each(cases)("%s", (_, run) => {
			expect(run).toThrow(ValidationError);
		});

		test("the words null and undefined are ordinary words", () => {
			const words = build(en("null", "undefined", "nil"));
			expect(ask(words, "nul", 1)[0]?.word).toBe("null");
			expect(ask(words, "undefned", 1)[0]?.word).toBe("undefined");
		});
	});
});
