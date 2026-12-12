import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import {
	CHAR_DIMENSIONS,
	LanguageSphereService,
	SHARED_PLANES,
} from "../src/services/LanguageSphereService.ts";
import { dot, norm } from "../src/services/SphereGeometry.ts";

const service = new LanguageSphereService();
const planes = service.build([
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
]);
const byCode = (code: string) => {
	const p = planes.find((x) => x.code === code);
	if (!p) throw new Error(`missing plane ${code}`);
	return p;
};
const cp = (s: string) => s.codePointAt(0) ?? -1;

describe("LanguageSphereService.build", () => {
	test("language planes first, then special, emoji, math", () => {
		expect(planes.map((p) => [p.code, p.kind])).toEqual([
			["en", "language"],
			["es", "language"],
			["special", "special"],
			["emoji", "emoji"],
			["math", "math"],
		]);
		expect(SHARED_PLANES).toHaveLength(3);
	});

	test("plane angles are distinct and spread over [0, pi)", () => {
		const angles = planes.map((p) => p.planeAngle);
		expect(new Set(angles).size).toBe(5);
		expect(angles[1]).toBeCloseTo(Math.PI / 5);
		expect(Math.max(...angles)).toBeLessThan(Math.PI);
	});

	test("validates the language config", () => {
		expect(() => service.build([])).toThrow(ValidationError);
		expect(() => service.build([{ code: "emoji", name: "x" }])).toThrow(
			ValidationError,
		);
	});
});

describe("LanguageSphereService.planeFor", () => {
	test.each([
		["A", "en", "en"],
		["ñ", "es", "es"],
		["中", "en", "en"],
		["!", "en", "special"],
		["😀", "es", "emoji"],
		["∑", "en", "math"],
		["+", "es", "math"],
	])("%p written in %s sits on %s", (ch, lang, expected) => {
		expect(service.planeFor(planes, lang, cp(ch)).code).toBe(expected);
	});

	test("rejects an unknown language and unwritable code points", () => {
		expect(() => service.planeFor(planes, "fr", cp("A"))).toThrow(
			ValidationError,
		);
		expect(() => service.planeFor(planes, "en", 0x0a)).toThrow(ValidationError);
	});
});

describe("LanguageSphereService.embedCharacter", () => {
	test.each([
		["A", "en"],
		["中", "es"],
		["😀", "emoji"],
		["∑", "math"],
		["€", "special"],
	])("%p is a 39D unit vector on the %s plane", (ch, code) => {
		const plane = byCode(code);
		const c = service.embedCharacter(plane, cp(ch));
		expect(c.embedding).toHaveLength(CHAR_DIMENSIONS);
		expect(c.ternary).toHaveLength(13);
		expect(c.strokes).toHaveLength(13);
		expect(norm(c.embedding)).toBeCloseTo(1, 10);
		for (let i = 0; i < CHAR_DIMENSIONS; i += 3) {
			expect(dot(c.embedding.slice(i, i + 3), plane.normal)).toBeCloseTo(0, 10);
		}
	});

	test("the same letter differs between language planes", () => {
		const en = service.embedCharacter(byCode("en"), cp("A")).embedding;
		const es = service.embedCharacter(byCode("es"), cp("A")).embedding;
		expect(dot(en, es)).toBeLessThan(0.999);
	});

	test("a character can only go on a plane of its kind", () => {
		expect(() => service.embedCharacter(byCode("en"), cp("😀"))).toThrow(
			/emoji character/,
		);
		expect(() => service.embedCharacter(byCode("emoji"), cp("A"))).toThrow(
			ValidationError,
		);
		expect(() => service.embedCharacter(byCode("math"), cp("!"))).toThrow(
			ValidationError,
		);
	});

	test("one-stroke change keeps characters close", () => {
		const en = byCode("en");
		const a = service.embedCharacter(en, cp("a")); // 97 = ...10121
		const b = service.embedCharacter(en, cp("b")); // 98 = ...10122
		expect(a.strokes.slice(0, 12)).toBe(b.strokes.slice(0, 12));
		expect([a.strokes.at(-1), b.strokes.at(-1)]).toEqual(["|", "/"]);
		expect(dot(a.embedding, b.embedding)).toBeCloseTo(
			(12 + Math.SQRT1_2) / 13,
			10,
		);
	});
});
