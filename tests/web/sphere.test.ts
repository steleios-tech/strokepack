import { describe, expect, test } from "bun:test";
import { ValidationError } from "../../src/domain/validation.ts";
import {
	clampPitch,
	greatCircle,
	MAX_PITCH,
	MAX_TRACE,
	project,
	SphereModel,
} from "../../web/src/sphere.ts";

const model = new SphereModel();
const NL = String.fromCharCode(10);
const len = (v: readonly number[]) => Math.hypot(...v);
const names = (text: string, latin = "en") =>
	model.planesUsed(text, latin).map((p) => `${p.plane.name} ${p.characters}`);

describe("SphereModel.planesUsed", () => {
	test("lists every plane a mixed sentence uses, in order of first use", () => {
		expect(names("Я живу x² भारत")).toEqual([
			"Russian 5",
			"Special characters 3",
			"English 2", // x and ², a digit
			"Hindi 4",
		]);
	});

	test("maths symbols get their own plane", () => {
		expect(names("x+y=z")).toEqual(["English 3", "Mathematical symbols 2"]);
	});

	test("Hebrew, Korean, Tamil and Georgian get their own planes; unknown scripts go to Other", () => {
		expect(names("שלום 안녕 வணக்கம் გამარჯობა ᠮᠣᠩᠭᠣᠯ")).toEqual([
			"Hebrew 4",
			"Special characters 4",
			"Korean 2",
			"Tamil 7",
			"Georgian 9",
			"Other scripts 6",
		]);
	});

	test("Chinese vs Japanese and Arabic vs Urdu are decided by the whole text", () => {
		expect(names("我住在印度")).toEqual(["Chinese 5"]);
		expect(names("日本語のテキスト")).toEqual(["Japanese 8"]);
		expect(names("في الهند")[0]).toBe("Arabic 7");
		expect(names("میں بھارت")[0]).toBe("Urdu 8");
	});

	test("a word is judged by its sentence: 日本 is Japanese next to kana", () => {
		const used = model.planesUsed("日本", "en", "日本のテキスト");
		expect(used.map((p) => p.plane.name)).toEqual(["Japanese"]);
	});

	test("one plane for a single-script word", () => {
		expect(names("dog")).toEqual(["English 3"]);
	});

	test("Latin letters follow the chosen language", () => {
		expect(names("dog", "fr")).toEqual(["French 3"]);
	});

	test("line breaks are not counted; empty text uses no planes", () => {
		expect(names(`a${NL}b`)).toEqual(["English 2"]);
		expect(names("")).toEqual([]);
	});

	test("rejects bad input", () => {
		expect(() => model.planesUsed(3 as unknown as string, "en")).toThrow(
			ValidationError,
		);
		expect(() => model.planesUsed("a", "hi")).not.toThrow();
		expect(() => model.planesUsed("a", "zz")).toThrow(ValidationError);
		expect(() => model.planesUsed(`a${String.fromCharCode(7)}`, "en")).toThrow(
			ValidationError,
		);
	});
});

describe("SphereModel.trace", () => {
	test("13 unit stroke vectors per character, all on that character's plane", () => {
		const [t] = model.trace("भ", "en");
		expect(t?.plane.code).toBe("hi");
		expect(t?.strokes).toHaveLength(13);
		for (const s of t?.strokes ?? []) {
			expect(len(s.point)).toBeCloseTo(1, 12);
			const [nx, ny, nz] = t?.plane.normal ?? [0, 0, 0];
			expect(s.point[0] * nx + s.point[1] * ny + s.point[2] * nz).toBeCloseTo(
				0,
				12,
			);
		}
	});

	test("'|' strokes land on the shared top point of every plane", () => {
		for (const t of model.trace("aЯ", "en")) {
			for (const s of t.strokes.filter((x) => x.stroke === "|")) {
				expect(s.point[2]).toBeCloseTo(1, 12);
			}
		}
	});

	test("the character vector is the mean of its stroke vectors", () => {
		const [t] = model.trace("d", "en");
		const sumZ = (t?.strokes ?? []).reduce((a, s) => a + s.point[2], 0);
		expect(t?.mean[2]).toBeCloseTo(sumZ / 13, 12);
		expect(len(t?.mean ?? [])).toBeLessThanOrEqual(1);
	});

	test("each character carries its grid cell and its point on its plane", () => {
		const [t] = model.trace("d", "en");
		expect(t?.cell).toEqual({ x: 1, y: 2, z: 3 });
		expect(Math.hypot(...(t?.place ?? [0, 0, 0]))).toBeCloseTo(1, 12);
		const back = model.placement.locate(t?.place ?? [0, 0, 1]);
		expect(back.codePoint).toBe(100);
		expect(back.plane.code).toBe("en");
	});

	test("matches the plane index in model.planes", () => {
		for (const t of model.trace("a😀∑ ", "en")) {
			expect(model.planes[t.planeIndex]).toBe(t.plane);
		}
	});

	test("caps at MAX_TRACE characters and skips line breaks", () => {
		expect(model.trace("x".repeat(MAX_TRACE + 10), "en")).toHaveLength(
			MAX_TRACE,
		);
		expect(model.trace(`a${NL}b`, "en")).toHaveLength(2);
	});
});

describe("SphereModel planes", () => {
	test("46 language planes plus 3 shared, Latin choices exclude script languages", () => {
		expect(model.planes).toHaveLength(49);
		expect(model.latinLanguages().map((p) => p.code)).toEqual([
			"en",
			"es",
			"fr",
			"de",
			"it",
			"sw",
			"yo",
			"ha",
			"zu",
			"pt",
			"tr",
			"vi",
			"id",
		]);
	});
});

describe("project", () => {
	const cam = { yaw: 0, pitch: 0 };
	test("north pole projects straight up from the centre", () => {
		const p = project([0, 0, 1], cam, 100, 200, 150);
		expect(p.x).toBeCloseTo(200);
		expect(p.y).toBeCloseTo(50);
	});

	test("depth is +1 facing the viewer and -1 behind", () => {
		expect(project([0, -1, 0], cam, 1, 0, 0).depth).toBeCloseTo(1);
		expect(project([0, 1, 0], cam, 1, 0, 0).depth).toBeCloseTo(-1);
	});

	test("projection keeps points inside the sphere's disc", () => {
		const cam2 = { yaw: 1.1, pitch: -0.7 };
		for (const v of greatCircle(0.9, 50)) {
			const p = project(v, cam2, 100, 0, 0);
			expect(Math.hypot(p.x, p.y)).toBeLessThanOrEqual(100 + 1e-9);
		}
	});
});

describe("greatCircle and clampPitch", () => {
	test("great circle is closed, unit length and on the plane", () => {
		const pts = greatCircle(Math.PI / 3, 12);
		expect(pts).toHaveLength(13);
		expect(pts[0]?.[0]).toBeCloseTo(pts[12]?.[0] ?? Number.NaN);
		for (const p of pts) expect(len(p)).toBeCloseTo(1, 12);
	});

	test("segments are validated", () => {
		for (const bad of [2, 2_001, 3.5, Number.NaN]) {
			expect(() => greatCircle(0, bad)).toThrow(ValidationError);
		}
		expect(greatCircle(0, 3)).toHaveLength(4);
	});

	test("clampPitch bounds and sanitises", () => {
		expect(clampPitch(10)).toBe(MAX_PITCH);
		expect(clampPitch(-10)).toBe(-MAX_PITCH);
		expect(clampPitch(0.2)).toBe(0.2);
		expect(clampPitch(Number.NaN)).toBe(0);
	});
});
