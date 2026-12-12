import { describe, expect, test } from "bun:test";
import {
	atLeast,
	compareScores,
	cosine,
	nonnegSqrt2,
	type Score,
} from "../../src/services/flat/FlatScore.ts";
import {
	FlatWordIndex,
	MAX_RESULTS,
} from "../../src/services/flat/FlatWordIndex.ts";
import {
	MAX_ALPHABET,
	PlaneAlphabet,
	strokeDigits,
} from "../../src/services/flat/PlaneAlphabet.ts";
import { LanguageSphereService } from "../../src/services/LanguageSphereService.ts";
import { dot } from "../../src/services/SphereGeometry.ts";
import { WordEmbeddingService } from "../../src/services/WordEmbeddingService.ts";
import { WordGraph } from "../../src/services/WordGraph.ts";

const planes = new LanguageSphereService().build([
	{ code: "en", name: "English" },
]);
const embedder = new WordEmbeddingService(planes, "en");
const floatCos = (a: string, b: string) =>
	dot(embedder.embed(a).embedding, embedder.embed(b).embedding);

const WORDS = [
	"cat",
	"cot",
	"cut",
	"dog",
	"dot",
	"cats",
	"scat",
	"act",
	"a",
	"zz",
	"bread",
	"bead",
	"break",
	"price",
	"prize",
	"pride",
	"Rome",
	"rome",
	"café",
	"naïve",
	"Ωmega",
	"über",
	"x1",
	"x2",
	"123",
	"longerwordhere",
	"abcdefghijklmnopqrstuvwx",
];

describe("nonnegSqrt2 / atLeast", () => {
	test("nonnegSqrt2 matches floats on clear cases", () => {
		for (let x = -30; x <= 30; x++) {
			for (let y = -30; y <= 30; y++) {
				const v = x + y * Math.SQRT2;
				if (Math.abs(v) > 1e-9) expect(nonnegSqrt2(x, y)).toBe(v >= 0);
			}
		}
		expect(nonnegSqrt2(0, 0)).toBe(true);
	});

	test("atLeast agrees with the real values and is exact on ties", () => {
		const val = (s: Score) => (2 * s.m + s.a * Math.SQRT2) / Math.sqrt(s.len);
		const scores: Score[] = [];
		for (let m = 0; m <= 26; m += 3)
			for (let a = 0; a <= 26; a += 4)
				for (const len of [1, 2, 3, 7, 24]) scores.push({ m, a, len });
		for (const s of scores)
			for (const t of scores) {
				const d = val(s) - val(t);
				if (Math.abs(d) > 1e-9) expect(atLeast(s, t)).toBe(d > 0);
			}
		const s = { m: 4, a: 0, len: 4 };
		const t = { m: 2, a: 0, len: 1 }; // 8/2 = 4/1: an exact tie
		expect(compareScores(s, t)).toBe(0);
		expect(compareScores({ m: 5, a: 0, len: 1 }, t)).toBe(-1);
		expect(compareScores(t, { m: 5, a: 0, len: 1 })).toBe(1);
	});

	test("largest scores stay exact (below 2^53)", () => {
		const big = { m: 312, a: 0, len: 24 };
		const other = { m: 0, a: 312, len: 24 };
		expect(compareScores(big, other)).toBe(-1);
		expect(compareScores(big, big)).toBe(0);
	});
});

describe("PlaneAlphabet", () => {
	test("strokeDigits is the 13-stroke code", () => {
		expect([...strokeDigits(0x61)].join("")).toBe(
			(0x61).toString(3).padStart(13, "0"),
		);
		expect([...strokeDigits(0x10ffff)].join("")).toBe(
			(0x10ffff).toString(3).padStart(13, "0"),
		);
	});

	test("must be sorted, unique, 1-243 characters on the language plane", () => {
		expect(() => new PlaneAlphabet([])).toThrow("1-243");
		expect(() => new PlaneAlphabet([0x62, 0x61])).toThrow("sorted");
		expect(() => new PlaneAlphabet([0x61, 0x61])).toThrow("sorted");
		expect(() => new PlaneAlphabet([0x1f600])).toThrow(
			"not on the language plane",
		);
		expect(() => new PlaneAlphabet([0x2b])).toThrow(
			"not on the language plane",
		);
		const many = Array.from({ length: MAX_ALPHABET + 1 }, (_, i) => 0x4e00 + i);
		expect(() => new PlaneAlphabet(many)).toThrow("1-243");
		expect(new PlaneAlphabet(many.slice(0, MAX_ALPHABET)).size).toBe(243);
	});

	test("plane rules: strict for writing, the spec's L/M/N for reading", () => {
		// ℵ (Lo, math), U+20E3 (Me, emoji part), U+FE0F (Mn, emoji part),
		// U+1D400 (Lu, math): letters/marks by the spec, not on the sphere's
		// language plane.
		for (const cp of [0x2135, 0x20e3, 0xfe0f, 0x1d400]) {
			expect(() => new PlaneAlphabet([cp])).toThrow("language plane");
			expect(new PlaneAlphabet([cp], "spec").size).toBe(1);
		}
		// Both rules: letters, marks, digits of any script.
		for (const cp of [0x61, 0x301, 0x39, 0x5d0, 0x4e00, 0x661]) {
			expect(new PlaneAlphabet([cp]).size).toBe(1);
			expect(new PlaneAlphabet([cp], "spec").size).toBe(1);
		}
		// Neither rule: punctuation, symbols, emoji, space, controls,
		// unassigned, surrogates, beyond Unicode.
		for (const cp of [
			0x2b, 0x2d, 0x20, 0x0, 0x1f600, 0x24, 0x378, 0xd800, 0x110000, -1,
		]) {
			expect(() => new PlaneAlphabet([cp], "spec")).toThrow(
				/language plane|writable/,
			);
		}
		// Queries follow the alphabet's rule.
		expect(() => new PlaneAlphabet([0x61]).queryRows([0x2135])).toThrow(
			"language plane",
		);
		expect(new PlaneAlphabet([0x61], "spec").queryRows([0x2135])).toHaveLength(
			1,
		);
	});

	test("index / codePoint lookups and their errors", () => {
		const al = new PlaneAlphabet([0x61, 0x62]);
		expect(al.index(0x62)).toBe(1);
		expect(al.codePoint(0)).toBe(0x61);
		expect(() => al.index(0x63)).toThrow("not in this index");
		expect(() => al.codePoint(2)).toThrow("out of range");
	});

	test("query rows hold equal and 45° stroke counts", () => {
		const al = new PlaneAlphabet([0x61]);
		const v = al.queryRows([0x61])[0] as number;
		expect(v >> 4).toBe(13); // a character matches itself in all 13 strokes
		expect(v & 15).toBe(0);
	});
});

describe("FlatWordIndex", () => {
	const index = FlatWordIndex.build(WORDS);

	test("keeps each word once and rebuilds the text", () => {
		const dup = FlatWordIndex.build(["cat", "dog", "cat"]);
		expect(dup.size).toBe(2);
		expect([dup.word(0), dup.word(1)]).toEqual(["cat", "dog"]);
		expect(Array.from({ length: index.size }, (_, i) => index.word(i))).toEqual(
			WORDS,
		);
	});

	test("one byte per character", () => {
		const chars = WORDS.reduce((n, w) => n + [...w].length, 0);
		expect(index.charBytes).toBe(chars);
	});

	test.each([
		[[], "at least one word"],
		[[""], "1-24"],
		[["a b"], "unsupported character"],
		[["x".repeat(25)], "1-24"],
		[["smile😀"], "not on the language plane"],
		[["a+b"], "not on the language plane"],
	])("refuses %p", (words, msg) => {
		expect(() => FlatWordIndex.build(words as string[])).toThrow(msg);
	});

	test("fromPositions checks every word", () => {
		const al = new PlaneAlphabet([0x61, 0x62]);
		expect(() => FlatWordIndex.fromPositions(al, [])).toThrow("1-");
		expect(() => FlatWordIndex.fromPositions(al, [Uint8Array.of()])).toThrow(
			"1-24",
		);
		expect(() => FlatWordIndex.fromPositions(al, [Uint8Array.of(2)])).toThrow(
			"beyond",
		);
		expect(() =>
			FlatWordIndex.fromPositions(al, [Uint8Array.of(0), Uint8Array.of(0)]),
		).toThrow("repeat");
	});

	test("cosine equals the 936-number float vectors for every pair", () => {
		for (const q of WORDS) {
			const all = index.nearest(q, MAX_RESULTS);
			expect(all).toHaveLength(WORDS.length);
			for (const r of all) {
				expect(r.cosine).toBeCloseTo(floatCos(q, r.word), 12);
			}
		}
	});

	test("ranking equals the float ranking (exact ties broken by text)", () => {
		for (const q of WORDS) {
			const got = index.nearest(q, MAX_RESULTS).map((r) => r.word);
			const want = [...WORDS].sort((x, y) => {
				const d = floatCos(q, y) - floatCos(q, x);
				return Math.abs(d) > 1e-12 ? d : x < y ? -1 : x > y ? 1 : 0;
			});
			expect(got).toEqual(want);
		}
	});

	test("top-k equals the head of the full ranking", () => {
		for (const k of [1, 3, 10]) {
			expect(index.nearest("cat", k)).toEqual(
				index.nearest("cat", MAX_RESULTS).slice(0, k),
			);
		}
	});

	test("the query may use letters the index has never seen", () => {
		const r = index.nearest("qwj", 3);
		expect(r).toHaveLength(3);
		expect(r[0]?.cosine).toBeCloseTo(floatCos("qwj", r[0]?.word ?? ""), 12);
	});

	test("angle equals WordGraph's float angle", () => {
		const graph = new WordGraph(WORDS, embedder);
		for (const [a, b] of [
			["cat", "cot"],
			["bread", "break"],
			["a", "abcdefghijklmnopqrstuvwx"],
			["cat", "cat"],
		] as const) {
			expect(FlatWordIndex.angle(a, b)).toBeCloseTo(graph.angle(a, b), 10);
		}
	});

	test.each([0, -1, 1.5, MAX_RESULTS + 1])("limit %p is refused", (n) => {
		expect(() => index.nearest("cat", n)).toThrow("limit");
	});

	test("bad queries are refused", () => {
		expect(() => index.nearest("", 3)).toThrow("1-24");
		expect(() => index.nearest("😀", 3)).toThrow("not on the language plane");
		expect(() => index.positions(index.size)).toThrow("out of range");
	});

	test("cosine helper", () => {
		expect(cosine({ m: 13, a: 0, len: 1 }, 1)).toBeCloseTo(1, 12);
	});
});
