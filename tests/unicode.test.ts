import { describe, expect, test } from "bun:test";
import {
	assignedCodePoints,
	classify,
	formatCodePoint,
	isAssigned,
	isScalarValue,
	isWordCodePoint,
	isWritable,
} from "../src/domain/unicode.ts";
import { ValidationError } from "../src/domain/validation.ts";

const cp = (s: string) => s.codePointAt(0) ?? -1;

describe("isScalarValue", () => {
	test.each([0, 0x41, 0xd7ff, 0xe000, 0x10ffff])("accepts %p", (n) => {
		expect(isScalarValue(n)).toBe(true);
	});
	test.each([-1, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0x110000, 1.5, Number.NaN])(
		"rejects %p",
		(n) => {
			expect(isScalarValue(n)).toBe(false);
		},
	);
});

describe("isWritable / isWordCodePoint / isAssigned", () => {
	test("letters, emoji, math, CJK and space are writable", () => {
		for (const s of ["A", "é", "中", "😀", "∑", " ", "\u200d", "\ufe0f"]) {
			expect(isWritable(cp(s))).toBe(true);
		}
	});
	test("controls, unassigned and noncharacters are not writable", () => {
		for (const n of [
			0x00, 0x0a, 0x7f, 0x9f, 0x0378, 0xfffe, 0xffff, 0x10fffe,
		]) {
			expect(isWritable(n)).toBe(false);
		}
	});
	test("private use is writable but not assigned", () => {
		expect(isWritable(0xe000)).toBe(true);
		expect(isAssigned(0xe000)).toBe(false);
	});
	test("whitespace is writable but not allowed in words", () => {
		for (const s of [" ", "\u00a0", "\u3000", "\u2003"]) {
			expect(isWritable(cp(s))).toBe(true);
			expect(isWordCodePoint(cp(s))).toBe(false);
		}
	});
});

describe("classify", () => {
	test.each([
		["A", "language"],
		["z", "language"],
		["é", "language"],
		["7", "language"],
		["中", "language"],
		["\u0301", "language"],
		["+", "math"],
		["=", "math"],
		["∑", "math"],
		["√", "math"],
		["∞", "math"],
		["𝑥", "math"],
		["😀", "emoji"],
		["🇺", "emoji"],
		["\u200d", "emoji"],
		["\ufe0f", "emoji"],
		["\u{1f3fd}", "emoji"],
		["!", "special"],
		["@", "special"],
		["$", "special"],
		["€", "special"],
		[" ", "special"],
		["\ue000", "special"],
		["#", "special"],
	])("%p is %s", (s, kind) => {
		expect(classify(cp(s))).toBe(kind as ReturnType<typeof classify>);
	});

	test.each([0x0a, 0xd800, 0x0378, 0x110000, -1])("rejects %p", (n) => {
		expect(() => classify(n)).toThrow(ValidationError);
	});
});

test("assignedCodePoints matches Unicode 17.0 (159,801 characters)", () => {
	let count = 0;
	for (const _ of assignedCodePoints()) count++;
	expect(count).toBe(159_801);
});

test("formatCodePoint pads to 4 hex digits", () => {
	expect(formatCodePoint(0x41)).toBe("U+0041");
	expect(formatCodePoint(0x1f600)).toBe("U+1F600");
});
