import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import {
	CHAR_DIMENSIONS,
	LanguageSphereService,
} from "../src/services/LanguageSphereService.ts";
import { SphereGeometry } from "../src/services/SphereGeometry.ts";
import { TernaryStrokeEncoder } from "../src/services/TernaryStrokeEncoder.ts";
import { VectorDecoder } from "../src/services/VectorDecoder.ts";
import {
	WORD_DIMENSIONS,
	WordEmbeddingService,
} from "../src/services/WordEmbeddingService.ts";

const planes = new LanguageSphereService().build([
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
	{ code: "fr", name: "French" },
	{ code: "de", name: "German" },
]);
const decoder = new VectorDecoder(planes);
const embed = (word: string, lang: string) =>
	new WordEmbeddingService(planes, lang).embed(word).embedding;
const angleOf = (code: string) =>
	planes.find((p) => p.code === code)?.planeAngle ?? Number.NaN;

describe("VectorDecoder: the plane slope is the language", () => {
	test.each([
		["dog", "en"],
		["dog", "es"],
		["dog", "fr"],
		["dog", "de"],
		["niño", "es"],
		["日本語", "de"],
		["x²+y²", "fr"],
		["don't", "en"],
		["a".repeat(24), "es"],
		["Z", "de"],
	])("reads %p back as language %s", (word, lang) => {
		const decoded = decoder.decode(embed(word, lang));
		expect(decoded.text).toBe(word);
		expect(decoded.language).toBe(lang);
	});

	test("each slot reports its own plane and slope", () => {
		const d = decoder.decode(embed("x+😀!", "fr"));
		expect(d.slots.map((s) => [s.plane, s.kind])).toEqual([
			["fr", "language"],
			["math", "math"],
			["emoji", "emoji"],
			["special", "special"],
		]);
		expect(d.slots[0]?.planeAngle).toBeCloseTo(angleOf("fr"), 12);
	});

	test("a word with no letters has no language", () => {
		const d = decoder.decode(embed("😀∑", "en"));
		expect(d.text).toBe("😀∑");
		expect(d.language).toBeNull();
		// emoji/math are on shared planes, so every language gives the same vector
		expect(embed("😀∑", "en")).toEqual(embed("😀∑", "de"));
	});

	test("the same spelling in two languages decodes to two languages", () => {
		expect(decoder.decode(embed("pan", "es")).language).toBe("es");
		expect(decoder.decode(embed("pan", "fr")).language).toBe("fr");
	});
});

describe("VectorDecoder rejects anything that is not an exact embedding", () => {
	test.each([
		["not an array", "dog"],
		["null", null],
		["too short", new Array(WORD_DIMENSIONS - 1).fill(0)],
		["too long", new Array(WORD_DIMENSIONS + 1).fill(0)],
		["all zeros", new Array(WORD_DIMENSIONS).fill(0)],
		["NaN", [Number.NaN, ...new Array(WORD_DIMENSIONS - 1).fill(0)]],
		["string entry", ["0", ...new Array(WORD_DIMENSIONS - 1).fill(0)]],
	])("rejects %s", (_label, input) => {
		expect(() => decoder.decode(input)).toThrow(ValidationError);
	});

	test("rejects a used slot after an empty one", () => {
		const v = embed("ab", "en");
		const gap = [
			...v.slice(0, CHAR_DIMENSIONS),
			...new Array(CHAR_DIMENSIONS).fill(0),
			...v.slice(CHAR_DIMENSIONS, 2 * CHAR_DIMENSIONS),
			...new Array(WORD_DIMENSIONS - 3 * CHAR_DIMENSIONS).fill(0),
		];
		expect(() => decoder.decode(gap)).toThrow(/after an empty slot/);
	});

	test("rejects letters on two different language planes", () => {
		const en = embed("ab", "en");
		const es = embed("ab", "es");
		const mixed = [
			...en.slice(0, CHAR_DIMENSIONS),
			...es.slice(CHAR_DIMENSIONS),
		];
		expect(() => decoder.decode(mixed)).toThrow(/more than one language/);
	});

	test("rejects a plane slope that is not configured", () => {
		const unknown = new LanguageSphereService().build([
			{ code: "en", name: "English" },
			{ code: "it", name: "Italian" },
		]);
		const v = new WordEmbeddingService(unknown, "it").embed("dog").embedding;
		expect(() => decoder.decode(v)).toThrow(/any configured plane/);
	});

	test("rejects a stroke whose slope is not 45, 90 or 135 degrees", () => {
		const v = [...embed("dog", "en")];
		v[2] = (v[2] ?? 0) * 0.9;
		expect(() => decoder.decode(v)).toThrow(ValidationError);
	});

	test("rejects a vector that is not unit length", () => {
		expect(() => decoder.decode(embed("dog", "en").map((x) => x * 2))).toThrow(
			ValidationError,
		);
	});

	test("rejects a letter drawn on the emoji plane", () => {
		const geometry = new SphereGeometry();
		const encoder = new TernaryStrokeEncoder();
		const scale = 1 / Math.sqrt(13);
		const slot = encoder
			.toStrokes(0x61)
			.flatMap((s) =>
				geometry
					.pointOnPlane(angleOf("emoji"), encoder.slopeOf(s))
					.map((x) => x * scale),
			);
		const v = [
			...slot,
			...new Array(WORD_DIMENSIONS - CHAR_DIMENSIONS).fill(0),
		];
		expect(() => decoder.decode(v)).toThrow(/lies on the emoji plane/);
	});

	test("rejects a control character (U+0000) drawn on a plane", () => {
		const geometry = new SphereGeometry();
		const scale = 1 / Math.sqrt(13);
		const slot = new Array(13)
			.fill(0)
			.flatMap(() =>
				geometry
					.pointOnPlane(angleOf("special"), (3 * Math.PI) / 4)
					.map((x) => x * scale),
			);
		const v = [
			...slot,
			...new Array(WORD_DIMENSIONS - CHAR_DIMENSIONS).fill(0),
		];
		expect(() => decoder.decode(v)).toThrow(/not a writable character/);
	});

	test("needs at least one plane", () => {
		expect(() => new VectorDecoder([])).toThrow(ValidationError);
	});
});
