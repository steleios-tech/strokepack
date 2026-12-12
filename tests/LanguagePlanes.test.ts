import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import languages from "../config/languages.json";
import { isScalarValue } from "../src/domain/unicode.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { MAIN_RANGES, PlanePlacement } from "../src/services/PlanePlacement.ts";
import {
	SCRIPT_LANGUAGE_CODES,
	ScriptPlaneResolver,
	scriptContextFor,
} from "../src/services/ScriptPlaneResolver.ts";

/** The shipped configuration: every plane the app and the seed use. */
const planes = new LanguageSphereService().build(languages);
const place = new PlanePlacement(planes);
const resolver = (context = "") =>
	new ScriptPlaneResolver(planes, "en", scriptContextFor(context));
const planeOf = (r: ScriptPlaneResolver, cp: number) => r.planeFor(cp).code;

/** Languages with a script of their own, and one Unicode block of it. */
const OWN_SCRIPT: readonly [string, number, number][] = [
	["kn", 0x0c80, 0x0cff],
	["ml", 0x0d00, 0x0d7f],
	["or", 0x0b00, 0x0b7f],
	["si", 0x0d80, 0x0dff],
	["my", 0x1000, 0x109f],
	["km", 0x1780, 0x17ff],
	["lo", 0x0e80, 0x0eff],
	["ka", 0x10a0, 0x10ff],
	["hy", 0x0530, 0x058f],
	["bo", 0x0f00, 0x0fff],
	["dv", 0x0780, 0x07bf],
	["chr", 0x13a0, 0x13ff],
	["arc", 0x0700, 0x074f],
];

/** Every assigned letter, mark or digit of a block that its script owns. */
function* scriptLetters(lo: number, hi: number): Generator<number> {
	for (let cp = lo; cp <= hi; cp++) {
		const ch = String.fromCodePoint(cp);
		if (/^[\p{L}\p{M}\p{N}]$/u.test(ch) && !/^\p{Script=Common}$/u.test(ch)) {
			yield cp;
		}
	}
}

describe("the shipped language planes", () => {
	test("46 languages and 3 shared planes, all with distinct codes and angles", () => {
		expect(planes).toHaveLength(49);
		expect(planes.filter((p) => p.kind === "language")).toHaveLength(46);
		expect(new Set(planes.map((p) => p.code)).size).toBe(49);
		const angles = planes.map((p) => p.planeAngle);
		expect(new Set(angles).size).toBe(49);
		expect(Math.min(...angles)).toBeGreaterThanOrEqual(0);
		expect(Math.max(...angles)).toBeLessThan(Math.PI);
	});

	test("Other scripts stays the last language plane", () => {
		const language = planes.filter((p) => p.kind === "language");
		expect(language.at(-1)?.code).toBe("und");
	});

	test("every letter of each new script goes on its own plane", () => {
		const r = resolver();
		for (const [code, lo, hi] of OWN_SCRIPT) {
			let count = 0;
			for (const cp of scriptLetters(lo, hi)) {
				const got = planeOf(r, cp);
				if (got !== code) {
					throw new Error(`U+${cp.toString(16)} went to ${got}, not ${code}`);
				}
				count++;
			}
			expect(count).toBeGreaterThan(30);
		}
	});

	test("sample words resolve to their languages", () => {
		const cases: [string, string][] = [
			["ಕನ್ನಡ", "kn"],
			["മലയാളം", "ml"],
			["ଓଡ଼ିଆ", "or"],
			["සිංහල", "si"],
			["မြန်မာ", "my"],
			["ខ្មែរ", "km"],
			["ລາວ", "lo"],
			["ქართული", "ka"],
			["Հայերեն", "hy"],
			["བོད", "bo"],
			["ދިވެހި", "dv"],
			["ᏣᎳᎩ", "chr"],
			["ܐܪܡܝܐ", "arc"], // Syriac
			["𐡀𐡓𐡌𐡉𐡀", "arc"], // Imperial Aramaic
			["فارسی", "fa"],
			["українська", "uk"],
			["русский", "ru"],
			["العربية", "ar"],
		];
		for (const [word, code] of cases) {
			const r = resolver(word);
			for (const ch of word) {
				expect(planeOf(r, ch.codePointAt(0) as number)).toBe(code);
			}
		}
	});

	test("Latin-script languages are choosable and take Latin letters", () => {
		for (const code of ["pt", "tr", "vi", "id"]) {
			expect(SCRIPT_LANGUAGE_CODES.has(code)).toBe(false);
			const r = new ScriptPlaneResolver(planes, code);
			for (const ch of "ãçğıđư") {
				expect(planeOf(r, ch.codePointAt(0) as number)).toBe(code);
			}
		}
	});

	test("every script-chosen language is configured, and every range is used", () => {
		const configured = new Set(languages.map((l) => l.code));
		for (const code of SCRIPT_LANGUAGE_CODES) {
			expect(configured.has(code)).toBe(true);
		}
		for (const code of Object.keys(MAIN_RANGES)) {
			if (code !== "latin") expect(configured.has(code)).toBe(true);
		}
	});

	test("each language's main range holds its own script", () => {
		const r = resolver();
		for (const [code, lo, hi] of OWN_SCRIPT) {
			expect(MAIN_RANGES[code]).toEqual([lo, hi]);
			const first = scriptLetters(lo, hi).next().value as number;
			expect(planeOf(r, first)).toBe(code);
		}
	});

	test("placement is exact on all 49 planes at the edges of every range", () => {
		const edges = new Set<number>([0, 0x10ffff]);
		for (const [lo, hi] of Object.values(MAIN_RANGES)) {
			for (const c of [lo - 1, lo, lo + 1, hi - 1, hi, hi + 1]) edges.add(c);
		}
		for (const p of planes) {
			for (const c of edges) {
				if (!isScalarValue(c)) continue;
				expect(place.locate(place.pointFor(p, c))).toEqual({
					plane: p,
					codePoint: c,
				});
			}
		}
	});

	test("placement is exact for every code point of each new main range", () => {
		for (const [code] of OWN_SCRIPT) {
			const p = planes.find((x) => x.code === code);
			if (!p) throw new Error(code);
			const [lo, hi] = place.rangeFor(p);
			for (let c = lo; c <= hi; c++) {
				const got = place.locate(place.pointFor(p, c));
				if (got.plane !== p || got.codePoint !== c) {
					throw new Error(`${code}: ${c} came back as ${got.codePoint}`);
				}
			}
		}
	});
});

describe("the Aramaic plane", () => {
	test("every Imperial Aramaic letter and number goes on it too", () => {
		const r = resolver();
		let count = 0;
		for (const cp of scriptLetters(0x10840, 0x1085f)) {
			expect(planeOf(r, cp)).toBe("arc");
			count++;
		}
		expect(count).toBeGreaterThan(25);
	});

	test("Imperial Aramaic gets distinct points above the Syriac range", () => {
		const arc = planes.find((p) => p.code === "arc");
		if (!arc) throw new Error("arc");
		const syriacTop = place.latitude(arc, 0x074f);
		let prev = syriacTop;
		for (let c = 0x10840; c <= 0x1085f; c++) {
			const lat = place.latitude(arc, c);
			expect(lat).toBeGreaterThan(prev);
			expect(place.locate(place.pointFor(arc, c))).toEqual({
				plane: arc,
				codePoint: c,
			});
			prev = lat;
		}
		expect(prev).toBeLessThan(Math.PI / 2);
	});
});

/** formal/Formal/Planes.lean proves facts about copies of these lists. */
describe("the Lean model matches the configuration", () => {
	const lean = readFileSync(
		join(import.meta.dir, "../formal/Formal/Planes.lean"),
		"utf8",
	);
	const listAfter = (name: string): string => {
		const m = new RegExp(String.raw`def ${name}[^=]*:=\s*\[([^\]]*)\]`).exec(
			lean,
		);
		if (!m?.[1]) throw new Error(`no ${name} in Planes.lean`);
		return m[1];
	};

	test("language codes, in order", () => {
		const codes = [...listAfter("languages").matchAll(/"([a-z]+)"/g)].map(
			(m) => m[1],
		);
		expect(codes).toEqual(languages.map((l) => l.code));
	});

	test("script-chosen languages", () => {
		const own = new Set(
			[...listAfter("ownScripts").matchAll(/"[A-Za-z_]+", "([a-z]+)"/g)].map(
				(m) => m[1] as string,
			),
		);
		const shared = ["ru", "uk", "zh", "ar", "ur", "fa", "und"];
		expect([...own, ...shared].sort()).toEqual(
			[...SCRIPT_LANGUAGE_CODES].sort(),
		);
	});

	test("main ranges", () => {
		const ranges = Object.fromEntries(
			[
				...listAfter("mainRanges").matchAll(
					/\("([a-z]+)", (0x[0-9a-fA-F]+|0), (0x[0-9a-fA-F]+)\)/g,
				),
			]
				.filter((m) => m[1] !== "whole")
				.map((m) => [m[1], [Number(m[2]), Number(m[3])]]),
		);
		expect(ranges).toEqual(
			Object.fromEntries(
				Object.entries(MAIN_RANGES).map(([k, v]) => [k, [...v]]),
			),
		);
	});
});
