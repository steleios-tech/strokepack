import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { MAX_TEXT_LENGTH, StrokeWriter } from "../src/services/StrokeWriter.ts";

/** Base-3 digits -> strokes, so expected values need no backslash escapes. */
const strokesOf = (ternary: string) =>
	ternary.replace(/0/g, "\\").replace(/1/g, "|").replace(/2/g, "/");

const writer = new StrokeWriter();

describe("StrokeWriter", () => {
	test("writes 'A' as one 13-stroke glyph", () => {
		expect(writer.write("A")).toBe(strokesOf("0000000002102"));
	});

	test.each([
		["English", "Hello, world! 123 ~"],
		["accents", "naïve café"],
		["CJK", "日本語のテキスト"],
		["math", "∑ x² ≤ √π ∞"],
		["emoji", "I ❤️ 🍕 😀"],
		["ZWJ family", "👨‍👩‍👧"],
		["flag", "🇮🇳"],
		["skin tone", "👍🏽"],
		["private use", "\ue000"],
	])("round-trips %s", (_label, text) => {
		expect(writer.read(writer.write(text))).toBe(text);
	});

	test("emoji sequences become one glyph per code point", () => {
		expect(writer.write("👨‍👩‍👧").split(" ")).toHaveLength(5);
	});

	test.each([
		["empty", ""],
		["newline", "a\nb"],
		["tab", "\t"],
		["DEL", "\x7f"],
		["C1 control", "\x85"],
		["unassigned", "\u0378"],
		["noncharacter", "\uffff"],
		["lone surrogate", "\ud800"],
		["too long", "a".repeat(MAX_TEXT_LENGTH + 1)],
		["too long emoji", "😀".repeat(MAX_TEXT_LENGTH + 1)],
		["huge input", "a".repeat(MAX_TEXT_LENGTH * 2 + 1)],
	])("write rejects %s", (_label, text) => {
		expect(() => writer.write(text)).toThrow(ValidationError);
	});

	test("write accepts exactly MAX_TEXT_LENGTH emoji", () => {
		expect(writer.write("😀".repeat(MAX_TEXT_LENGTH)).split(" ")).toHaveLength(
			MAX_TEXT_LENGTH,
		);
	});

	test.each([
		["empty", ""],
		["5-stroke glyph", "|/|/"],
		["14 strokes", "|".repeat(14)],
		["bad stroke", `${"|".repeat(12)}x`],
		[
			"double space",
			`${strokesOf("0000000002102")}  ${strokesOf("0000000002102")}`,
		],
		["control (U+0000)", "\\".repeat(13)],
		["beyond U+10FFFF", "/".repeat(13)],
		[
			"surrogate U+D800",
			"0002210212000".replace(/0/g, "\\").replace(/1/g, "|").replace(/2/g, "/"),
		],
	])("read rejects %s", (_label, script) => {
		expect(() => writer.read(script)).toThrow(ValidationError);
	});
});
