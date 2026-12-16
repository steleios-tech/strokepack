import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import { WordTable } from "../src/services/donut/WordTable.ts";
import {
	ScriptPlaneResolver,
	scriptContextFor,
} from "../src/services/ScriptPlaneResolver.ts";
import { coordinates, planes, random } from "./helpers.ts";

describe("the table of distinct words", () => {
	test("keeps the first of each word, in order, through many growths", () => {
		const next = random(5);
		const table = new WordTable();
		const kept = new Map<string, number[]>();
		for (let t = 0; t < 60_000; t++) {
			const word = Array.from({ length: 1 + Math.floor(next() * 6) }, () =>
				Math.floor(next() * 9),
			);
			const isNew = !kept.has(word.join());
			expect(table.add(word, "en")).toBe(isNew);
			if (isNew) kept.set(word.join(), word);
		}
		const { alphabet, chars, offsets, languages } = table.finish();
		expect([...alphabet]).toEqual([...alphabet].sort((a, b) => a - b));
		expect(languages).toHaveLength(kept.size);
		const words = Array.from({ length: kept.size }, (_, i) =>
			[...chars.subarray(offsets[i], offsets[i + 1])].map((n) => alphabet[n]),
		);
		expect(words as number[][]).toEqual([...kept.values()]);
	});

	test("the first language is kept for a repeated word", () => {
		const table = new WordTable();
		expect(table.add([7, 8], "fr")).toBe(true);
		expect(table.add([7, 8], "en")).toBe(false);
		expect(table.add([8, 7], "en")).toBe(true);
		expect(table.finish().languages).toEqual(["fr", "en"]);
	});

	test("an empty table is refused", () => {
		expect(() => new WordTable().finish()).toThrow(ValidationError);
	});
});

describe("addresses from code points", () => {
	// Letters from every script whose plane depends on the rest of the word.
	const LETTERS = [..."aZé7漢字かカبپٹکیжіїґवΩ🚀∑!"];

	test("match a resolver made for each word on its own", () => {
		const next = random(9);
		const at = new Map(planes.map((p, i) => [p.code, i]));
		for (let t = 0; t < 5_000; t++) {
			const word = Array.from(
				{ length: 1 + Math.floor(next() * 5) },
				() => LETTERS[Math.floor(next() * LETTERS.length)] as string,
			).join("");
			const language = ["en", "fr", "tr"][t % 3] as string;
			const resolver = new ScriptPlaneResolver(
				planes,
				language,
				scriptContextFor(word),
			);
			const expected = [...word].map((ch) => {
				const cp = ch.codePointAt(0) as number;
				const plane = at.get(resolver.planeFor(cp).code) as number;
				return DonutCoordinates.address(plane, cp);
			});
			expect(coordinates.wordAddresses(word, language)).toEqual(expected);
		}
	});

	test.each([
		["a space", [0x61, 0x20]],
		["a control", [0x0a]],
		["an unassigned code point", [0x0378]],
		["half a surrogate pair", [0xd800]],
		["a number above Unicode", [0x110000]],
		["a fraction", [97.5]],
		["not a number", [Number.NaN]],
		["no characters", []],
		["25 characters", new Array<number>(25).fill(97)],
	])("refuse %s, every time", (_, word) => {
		for (let t = 0; t < 2; t++) {
			expect(() => coordinates.addressesOf(word, "en")).toThrow(
				ValidationError,
			);
		}
	});

	test("24 characters are accepted", () => {
		const longest = new Array<number>(24).fill(97);
		expect(coordinates.addressesOf(longest, "en")).toHaveLength(24);
	});

	test("an unknown language is refused, every time", () => {
		for (let t = 0; t < 2; t++) {
			expect(() => coordinates.addressesOf([97], "xx")).toThrow(
				"unknown language",
			);
		}
	});
});
