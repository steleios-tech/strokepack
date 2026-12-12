import { describe, expect, test } from "bun:test";
import { isScalarValue, MAX_CODE_POINT } from "../src/domain/unicode.ts";
import { ValidationError } from "../src/domain/validation.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { PlanePlacement } from "../src/services/PlanePlacement.ts";

const planes = new LanguageSphereService().build([
	{ code: "en", name: "English" },
	{ code: "hi", name: "Hindi" },
	{ code: "zh", name: "Chinese" },
	{ code: "und", name: "Other scripts" },
]);
const place = new PlanePlacement(planes);
const plane = (code: string) => {
	const p = planes.find((x) => x.code === code);
	if (!p) throw new Error(code);
	return p;
};
const cp = (ch: string) => ch.codePointAt(0) ?? -1;

describe("PlanePlacement.pointFor", () => {
	test("points are on the unit sphere and on their plane", () => {
		for (const [code, ch] of [
			["en", "a"],
			["hi", "भ"],
			["zh", "我"],
			["special", "!"],
		] as const) {
			const p = place.pointFor(plane(code), cp(ch));
			expect(Math.hypot(...p)).toBeCloseTo(1, 12);
			const [nx, ny, nz] = plane(code).normal;
			expect(p[0] * nx + p[1] * ny + p[2] * nz).toBeCloseTo(0, 12);
		}
	});

	test("letters of one alphabet spread out along the circle (a..z spans > 50°)", () => {
		const en = plane("en");
		const span = place.latitude(en, cp("z")) - place.latitude(en, cp("a"));
		expect(span).toBeGreaterThan((50 * Math.PI) / 180);
	});

	test("latitude rises strictly with the code point and never reaches a pole", () => {
		for (const code of ["en", "hi", "special"]) {
			const p = plane(code);
			let prev = Number.NEGATIVE_INFINITY;
			for (const c of [
				0,
				1,
				0x40,
				0x41,
				0x7a,
				0x7b,
				0x900,
				0x97f,
				0x980,
				MAX_CODE_POINT,
			]) {
				const lat = place.latitude(p, c);
				expect(lat).toBeGreaterThan(prev);
				expect(Math.abs(lat)).toBeLessThan(Math.PI / 2);
				prev = lat;
			}
		}
	});

	test("rejects non-scalar code points", () => {
		for (const bad of [-1, 0xd800, MAX_CODE_POINT + 1, 2.5]) {
			expect(() => place.pointFor(plane("en"), bad)).toThrow(ValidationError);
		}
	});
});

describe("PlanePlacement.locate inverts pointFor", () => {
	test("exact for every code point on the English plane", () => {
		const en = plane("en");
		for (let c = 0; c <= MAX_CODE_POINT; c++) {
			if (!isScalarValue(c)) continue;
			const got = place.locate(place.pointFor(en, c));
			if (got.codePoint !== c || got.plane !== en) {
				throw new Error(
					`failed at ${c}: ${got.codePoint} on ${got.plane.code}`,
				);
			}
		}
	});

	test("exact on every plane at range edges and samples", () => {
		for (const p of planes) {
			for (const c of [
				0,
				0x41,
				0x7a,
				0x900,
				0x97f,
				0x4e00,
				0x9fff,
				0x1f600,
				MAX_CODE_POINT,
			]) {
				expect(place.locate(place.pointFor(p, c))).toEqual({
					plane: p,
					codePoint: c,
				});
			}
		}
	});

	test("rejects poles, points off every plane, and non-finite points", () => {
		expect(() => place.locate([0, 0, 1])).toThrow(/poles/);
		expect(() => place.locate([0, 0, -1])).toThrow(/poles/);
		const between = (plane("en").planeAngle + plane("hi").planeAngle) / 2;
		expect(() =>
			place.locate([Math.cos(between), Math.sin(between), 0]),
		).toThrow(/not on any plane/);
		// The unused (back) half of a plane circle.
		expect(() => place.locate([-1, 0, 0])).toThrow(/not on any plane/);
		expect(() => place.locate([Number.NaN, 0, 0])).toThrow(/finite/);
	});
});
