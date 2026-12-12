import { describe, expect, test } from "bun:test";
import { ValidationError } from "../../src/domain/validation.ts";
import { MAX_TEXT_LENGTH } from "../../src/services/StrokeWriter.ts";
import {
	MAX_LINES,
	MAX_ROWS,
	StrokeConverter,
} from "../../web/src/converter.ts";

const BACK = String.fromCharCode(92);
/** Base-3 digits to strokes without writing backslashes in source. */
const strokesOf = (ternary: string) =>
	[...ternary].map((d) => (d === "0" ? BACK : d === "1" ? "|" : "/")).join("");

const converter = new StrokeConverter();

describe("StrokeConverter.writeText / readStrokes", () => {
	test("writes A as 13 strokes from its base-3 code point", () => {
		const expected = strokesOf((65).toString(3).padStart(13, "0"));
		expect(converter.writeText("A")).toBe(expected);
		expect(expected).toHaveLength(13);
	});

	test("round trips multi-line, multi-script text", () => {
		const text = "I have a pet dog.\nमैं भारत में रहता हूँ\n\nx² 🇮🇳 日本";
		expect(converter.readStrokes(converter.writeText(text))).toBe(text);
	});

	test("keeps empty lines and normalises CRLF", () => {
		expect(converter.writeText("a\r\n\r\nb").split("\n")).toHaveLength(3);
		expect(converter.readStrokes(converter.writeText("a\n\nb"))).toBe("a\n\nb");
	});

	test("empty input gives empty output both ways", () => {
		expect(converter.writeText("")).toBe("");
		expect(converter.readStrokes("")).toBe("");
		expect(converter.readStrokes("   \n  ")).toBe("\n");
	});

	test("reader accepts any whitespace between glyphs", () => {
		const one = converter.writeText("h");
		const two = converter.writeText("i");
		expect(converter.readStrokes(`  ${one}\t \t${two}  `)).toBe("hi");
	});

	test("rejects a short glyph with its line number", () => {
		const bad = `${converter.writeText("ok")}\n${"|".repeat(12)}`;
		expect(() => converter.readStrokes(bad)).toThrow(/^Line 2: glyph 0/);
	});

	test("rejects foreign symbols in strokes", () => {
		expect(() => converter.readStrokes("x".repeat(13))).toThrow(
			ValidationError,
		);
	});

	test("rejects strokes that decode to a control or unassigned code point", () => {
		const nul = strokesOf("0".repeat(13));
		expect(() => converter.readStrokes(nul)).toThrow(
			/Line 1: .*not a writable/,
		);
		expect(() => converter.readStrokes(strokesOf("1".repeat(13)))).toThrow(
			ValidationError,
		);
	});

	test("rejects control characters and lone surrogates in text", () => {
		expect(() => converter.writeText("a\u0007b")).toThrow(
			/Line 1: unsupported/,
		);
		expect(() => converter.writeText("x\n\uD800")).toThrow(/Line 2/);
	});

	test("rejects non-string input", () => {
		expect(() => converter.writeText(42 as unknown as string)).toThrow(
			ValidationError,
		);
		expect(() => converter.readStrokes(null as unknown as string)).toThrow(
			ValidationError,
		);
	});

	test("enforces the text length limit at and past the boundary", () => {
		expect(() =>
			converter.writeText("a".repeat(MAX_TEXT_LENGTH)),
		).not.toThrow();
		expect(() => converter.writeText("a".repeat(MAX_TEXT_LENGTH + 1))).toThrow(
			ValidationError,
		);
		expect(() =>
			converter.readStrokes("|".repeat(MAX_TEXT_LENGTH * 14 + 1)),
		).toThrow(ValidationError);
	});

	test("anything the writer accepts, the reader reads back (largest inputs)", () => {
		const NL = String.fromCharCode(10);
		const cases = [
			"a".repeat(MAX_TEXT_LENGTH),
			"😀".repeat(MAX_TEXT_LENGTH),
			`${"ab".repeat(4_999)}${NL}x`, // newlines count toward the limit too
			`${"line ".repeat(9)}${NL}`.repeat(Math.floor(MAX_TEXT_LENGTH / 46)),
		];
		for (const text of cases) {
			expect([...text].length).toBeLessThanOrEqual(MAX_TEXT_LENGTH);
			expect(converter.readStrokes(converter.writeText(text))).toBe(text);
		}
	});

	test("the limit is on the whole text, not each line", () => {
		const NL = String.fromCharCode(10);
		const twoLines = `${"a".repeat(6_000)}${NL}${"b".repeat(6_000)}`;
		expect(() => converter.writeText(twoLines)).toThrow(/longer than/);
	});

	test("enforces the line limit", () => {
		expect(() =>
			converter.writeText("a\n".repeat(MAX_LINES - 1)),
		).not.toThrow();
		expect(() => converter.writeText("\n".repeat(MAX_LINES))).toThrow(
			/more than/,
		);
	});
});

describe("StrokeConverter.words", () => {
	test("one row per word with counts and a read-back check", () => {
		const rows = converter.words("I live in भारत", 0.05);
		expect(rows.map((r) => r.word)).toEqual(["I", "live", "in", "भारत"]);
		expect(rows[3]).toMatchObject({
			characters: 4,
			strokes: 52,
			readsBack: true,
		});
		for (const r of rows) expect(r.writeMicros).toBeGreaterThan(0);
	});

	test("emoji sequences count every code point", () => {
		const [row] = converter.words("👨‍👩‍👧", 0.05);
		expect(row?.characters).toBe(5);
	});

	test("empty or blank text has no rows", () => {
		expect(converter.words("", 0.05)).toEqual([]);
		expect(converter.words(" \n\t ", 0.05)).toEqual([]);
	});

	test("caps rows at MAX_ROWS", () => {
		expect(converter.words("a ".repeat(MAX_ROWS + 5), 0.01)).toHaveLength(
			MAX_ROWS,
		);
	});
});

describe("StrokeConverter.characters", () => {
	test("reports code point, base 3, strokes and plane", () => {
		const rows = converter.characters("a²😀 ");
		expect(rows.map((r) => r.plane)).toEqual([
			"language",
			"language",
			"emoji",
			"special",
		]);
		expect(rows[0]).toMatchObject({
			char: "a",
			codePoint: "U+0061",
			ternary: (97).toString(3).padStart(13, "0"),
			strokes: strokesOf((97).toString(3).padStart(13, "0")),
		});
	});

	test("skips line breaks and caps at MAX_ROWS", () => {
		expect(converter.characters("a\nb").map((r) => r.char)).toEqual(["a", "b"]);
		expect(converter.characters("x".repeat(MAX_ROWS * 2))).toHaveLength(
			MAX_ROWS,
		);
	});
});

describe("StrokeConverter.benchmark", () => {
	test("divides elapsed time by runs, in microseconds", () => {
		let t = 0;
		const fake = new StrokeConverter(undefined, undefined, () => {
			t += 0.5; // each clock read advances 0.5 ms
			return t;
		});
		// start=0.5, then reads 1.0 (run 1), 1.5 (run 2): 1 ms after 2 runs.
		expect(fake.benchmark(() => {}, 1)).toBe(500);
	});

	test("rejects invalid budgets", () => {
		for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1_001]) {
			expect(() => converter.benchmark(() => {}, bad)).toThrow(ValidationError);
		}
	});
});
