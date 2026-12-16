import { describe, expect, test } from "bun:test";
import { isWordCodePoint, MAX_CODE_POINT } from "../src/domain/unicode.ts";
import { ValidationError } from "../src/domain/validation.ts";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import { TableCoordinates } from "../src/services/donut/TableCoordinates.ts";
import { coordinates, planes } from "./helpers.ts";

const table = new TableCoordinates();
const shared = ["special", "emoji", "math"];
const header = (await Bun.file("tools/sfi-v3/planes.txt").text())
	.split("\n")
	.find((line) => line.startsWith("languages "));
const codes = [...(header ?? "").split(" ").slice(1), ...shared];

const fromTable = (word: number[], language: string) =>
	table
		.addressesOf(word, language)
		.map((a) => codes[DonutCoordinates.locate(a).plane]);
const fromUnicode = (word: number[], language: string) =>
	coordinates
		.addressesOf(word, language)
		.map((a) => planes[DonutCoordinates.locate(a).plane]?.code);

describe("table coordinates", () => {
	// Kana, an Urdu letter, a Persian letter, a Ukrainian letter, and nothing.
	test.each(["の", "ٹ", "پ", "і", ""])(
		"every character is on the same plane as before, beside %j",
		(beside) => {
			const rest = [...beside].map((c) => c.codePointAt(0) as number);
			for (let cp = 0; cp <= MAX_CODE_POINT; cp++) {
				if (!isWordCodePoint(cp)) continue;
				const word = [cp, ...rest];
				const got = fromTable(word, "fr");
				const want = fromUnicode(word, "fr");
				if (got.join() !== want.join())
					expect({ cp, got }).toEqual({ cp, got: want });
			}
		},
		60_000,
	);

	test("refuses exactly the characters that were refused before", () => {
		const wrong: number[] = [];
		for (let cp = 0; cp <= MAX_CODE_POINT; cp++) {
			let allowed = true;
			try {
				table.addressesOf([cp], "en");
			} catch {
				allowed = false;
			}
			if (allowed !== isWordCodePoint(cp)) wrong.push(cp);
		}
		expect(wrong).toEqual([]);
	}, 60_000);

	test("Urdu letters win over Persian ones, in either order", () => {
		const word = (w: string) => [...w].map((c) => c.codePointAt(0) as number);
		expect(fromTable(word("سپٹ"), "en")).toEqual(["ur", "ur", "ur"]);
		expect(fromTable(word("ٹپس"), "en")).toEqual(["ur", "ur", "ur"]);
	});

	test.each([
		["", "en"],
		["a b", "en"],
		["a\n", "en"],
		["\ud800", "en"],
		["\u0378", "en"],
		["a".repeat(25), "en"],
		[null, "en"],
		[undefined, "en"],
		["a", "xx"],
		["a", "EN"],
		["a", "emoji"],
		["a", "*latin"],
		["a", ""],
		["a", null],
	])("refuses %j in %j", (word, language) => {
		expect(() =>
			table.wordAddresses(word as string, language as string),
		).toThrow(ValidationError);
	});

	test.each([
		[null],
		[[null]],
		[[1.5]],
		[[-1]],
		[[0x110000]],
		[new Array(2)],
		[[]],
	])("refuses the code points %j", (word) => {
		expect(() => table.addressesOf(word as number[], "en")).toThrow(
			ValidationError,
		);
	});

	test("accepts 24 characters and Windows line endings", () => {
		expect(table.wordAddresses("🚀".repeat(24), "en")).toHaveLength(24);
		const windows = new TableCoordinates(`${header}\r\n61 7a *latin -\r\n`);
		expect(windows.wordAddresses("abc", "en")).toHaveLength(3);
	});

	test.each([
		["nothing", ""],
		["no ranges", `${header}`],
		["no languages", "61 7a *latin -"],
		["a missing language", "languages en fr\n61 7a *latin -"],
		["a range backwards", `${header}\n7a 61 *latin -`],
		["ranges that overlap", `${header}\n61 7a *latin -\n7a 7b special -`],
		["an unknown rule", `${header}\n61 7a *greek -`],
		["an unknown plane", `${header}\n61 7a xx -`],
		["an unknown mark", `${header}\n61 7a *latin xx`],
		["a missing mark", `${header}\n61 7a *latin`],
		["an extra field", `${header}\n61 7a *latin - more`],
		["a bad number", `${header}\nzz 7a *latin -`],
		["a number too large", `${header}\n61 110000 *latin -`],
	])("refuses a table with %s", (_, text) => {
		expect(() => new TableCoordinates(text)).toThrow(ValidationError);
	});
});
