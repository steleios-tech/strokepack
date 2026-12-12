import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { TernaryStrokeEncoder } from "../src/services/TernaryStrokeEncoder.ts";

/** Base-3 digits -> strokes, so expected values need no backslash escapes. */
const strokesOf = (ternary: string) =>
	ternary.replace(/0/g, "\\").replace(/1/g, "|").replace(/2/g, "/");

const encoder = new TernaryStrokeEncoder();

describe("TernaryStrokeEncoder", () => {
	test("encodes 'A' (65) as 13 base-3 digits", () => {
		expect(encoder.toTernary(65)).toBe("0000000002102");
		expect(encoder.toStrokes(65).join("")).toBe(strokesOf("0000000002102"));
	});

	test("encodes U+1F600 (128512) and the last code point U+10FFFF", () => {
		expect(encoder.toTernary(0x1f600)).toBe("0020112021201");
		expect(encoder.toTernary(0x10ffff)).toBe("2002121021101");
	});

	test("encodes U+0000 as all back strokes", () => {
		expect(encoder.toStrokes(0).join("")).toBe("\\".repeat(13));
	});

	test("every code point in a sample range has a unique 13-stroke code", () => {
		const seen = new Set<string>();
		for (let cp = 0x1f000; cp < 0x1f800; cp++) {
			const s = encoder.toStrokes(cp).join("");
			expect(s).toHaveLength(13);
			seen.add(s);
		}
		expect(seen.size).toBe(0x800);
	});

	test.each([-1, 0xd800, 0xdfff, 0x110000, 32.5, Number.NaN])(
		"rejects %p",
		(cp) => {
			expect(() => encoder.toTernary(cp)).toThrow(ValidationError);
		},
	);

	test("slopes: / 45deg, | 90deg,  135deg", () => {
		expect(encoder.slopeOf("/")).toBeCloseTo(Math.PI / 4);
		expect(encoder.slopeOf("|")).toBeCloseTo(Math.PI / 2);
		expect(encoder.slopeOf("\\")).toBeCloseTo((3 * Math.PI) / 4);
	});
});
