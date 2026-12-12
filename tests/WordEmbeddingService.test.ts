import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import {
	CHAR_DIMENSIONS,
	LanguageSphereService,
} from "../src/services/LanguageSphereService.ts";
import { dot, norm } from "../src/services/SphereGeometry.ts";
import {
	MAX_WORD_LENGTH,
	validateWord,
	WORD_DIMENSIONS,
	WordEmbeddingService,
} from "../src/services/WordEmbeddingService.ts";

const sphere = new LanguageSphereService();
const planes = sphere.build([
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
]);
const en = new WordEmbeddingService(planes, "en");
const es = new WordEmbeddingService(planes, "es");
const v = (w: string, s = en) => s.embed(w).embedding;
const plane = (code: string) => {
	const p = planes.find((x) => x.code === code);
	if (!p) throw new Error(code);
	return p;
};

describe("WordEmbeddingService", () => {
	test("936D unit vectors for every length 1-24", () => {
		expect(WORD_DIMENSIONS).toBe(936);
		for (let n = 1; n <= MAX_WORD_LENGTH; n++) {
			const e = v("a".repeat(n));
			expect(e).toHaveLength(WORD_DIMENSIONS);
			expect(norm(e)).toBeCloseTo(1, 10);
		}
	});

	test("slots after the last code point are zero", () => {
		const e = v("dog");
		expect(e.slice(3 * CHAR_DIMENSIONS).every((x) => x === 0)).toBe(true);
	});

	test("each slot holds its character on that character's own plane", () => {
		const e = v("x+😀");
		const slot = (i: number) =>
			e.slice(i * CHAR_DIMENSIONS, (i + 1) * CHAR_DIMENSIONS);
		const scale = 1 / Math.sqrt(3);
		const expected = [
			sphere.embedCharacter(plane("en"), 0x78).embedding,
			sphere.embedCharacter(plane("math"), 0x2b).embedding,
			sphere.embedCharacter(plane("emoji"), 0x1f600).embedding,
		];
		expected.forEach((charVec, i) => {
			slot(i).forEach((x, j) => {
				expect(x).toBeCloseTo((charVec[j] ?? Number.NaN) * scale, 12);
			});
		});
	});

	test("emoji and math slots are the same in every language", () => {
		const a = v("😀∑", en);
		const b = v("😀∑", es);
		a.forEach((x, i) => {
			expect(x).toBeCloseTo(b[i] ?? Number.NaN, 12);
		});
		expect(dot(v("dog", en), v("dog", es))).toBeLessThan(0.999);
	});

	test("order matters and one letter changed stays close", () => {
		expect(dot(v("dog"), v("god"))).toBeLessThan(0.999);
		expect(dot(v("dog"), v("dot"))).toBeGreaterThan(dot(v("dog"), v("cat")));
	});

	test.each([["日本語"], ["naïve"], ["👨‍👩‍👧"], ["🇮🇳"], ["x²+y²"], ["don't"]])(
		"embeds %p as a unit vector",
		(w) => {
			expect(norm(v(w))).toBeCloseTo(1, 10);
		},
	);

	test("length counts code points, not UTF-16 units", () => {
		expect(norm(v("😀".repeat(24)))).toBeCloseTo(1, 10);
		expect(() => v("😀".repeat(25))).toThrow(ValidationError);
	});

	test("rejects a language without a plane", () => {
		expect(() => new WordEmbeddingService(planes, "fr")).toThrow(
			ValidationError,
		);
		expect(() => new WordEmbeddingService(planes, "emoji")).toThrow(
			ValidationError,
		);
	});
});

describe("validateWord", () => {
	test.each([
		["a"],
		["x".repeat(24)],
		["Hello"],
		["it's"],
		["日本"],
		["👨‍👩‍👧"],
	])("accepts %p", (w) => {
		expect(validateWord(w)).toBe(w);
	});

	test.each([
		[""],
		["x".repeat(25)],
		["two words"],
		["nbsp\u00a0"],
		["ideographic\u3000space"],
		["tab\t"],
		["line\n"],
		["\u0378"],
		["\ud800"],
		[null],
		[42],
		[undefined],
	])("rejects %p", (w) => {
		expect(() => validateWord(w)).toThrow(ValidationError);
	});
});
