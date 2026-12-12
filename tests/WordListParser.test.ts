import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { parseWordList, verifySha256 } from "../src/services/WordListParser.ts";

describe("parseWordList", () => {
	test("parses CRLF and LF lines, with or without trailing newline", () => {
		expect(parseWordList("a\r\naa\r\naah\r\n").words).toEqual([
			"a",
			"aa",
			"aah",
		]);
		expect(parseWordList("cat\ndog").words).toEqual(["cat", "dog"]);
	});

	test("skips words longer than 24 and counts them", () => {
		const r = parseWordList(`ok\n${"x".repeat(24)}\n${"y".repeat(25)}\n`);
		expect(r.words).toEqual(["ok", "x".repeat(24)]);
		expect(r.skippedTooLong).toBe(1);
	});

	test("drops and counts duplicates", () => {
		const r = parseWordList("cat\ncat\ndog\n");
		expect(r.words).toEqual(["cat", "dog"]);
		expect(r.duplicates).toBe(1);
	});

	test.each([
		["empty file", ""],
		["only newline", "\n"],
		["blank line in middle", "cat\n\ndog\n"],
		["uppercase", "Cat\n"],
		["digits", "cat1\n"],
		["space", "big cat\n"],
		["punctuation", "don't\n"],
		["non-ascii", "café\n"],
		["only too-long words", `${"z".repeat(30)}\n`],
	])("rejects %s", (_label, text) => {
		expect(() => parseWordList(text)).toThrow(ValidationError);
	});

	test("reports the failing line number", () => {
		expect(() => parseWordList("cat\nDog\n")).toThrow(/line 2/);
	});
});

describe("verifySha256", () => {
	const bytes = new TextEncoder().encode("abc");
	const good =
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

	test("accepts the matching hash", () => {
		expect(() => verifySha256(bytes, good)).not.toThrow();
	});

	test.each([
		["wrong hash", "0".repeat(64)],
		["uppercase hash", good.toUpperCase()],
		["too short", good.slice(0, 63)],
		["empty", ""],
	])("rejects %s", (_label, hash) => {
		expect(() => verifySha256(bytes, hash)).toThrow(ValidationError);
	});
});
