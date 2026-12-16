import { describe, expect, test } from "bun:test";
import {
	info,
	MAX_WORD_LENGTH,
	openIndex,
	parseKeyFile,
	SfiError,
	type Suite,
	sealIndex,
	WordIndex,
} from "../src/sfi/index.ts";
import vectors from "./typed-vectors.json";

const key = parseKeyFile(new TextEncoder().encode("ab".repeat(32)));
const words: [string, string][] = [
	["chat", "fr"],
	["cat", "en"],
	["和平", "zh"],
];

describe("the npm package's API", () => {
	test.each(["sha384", "sha512"] as Suite[])(
		"seals and opens with %s",
		(suite) => {
			const file = sealIndex(WordIndex.build(words), key, suite);
			expect(info(file)).toMatchObject({
				suite: `aes-256-ctr-${suite}`,
				words: 3,
				bytes: file.length,
			});
			const index = openIndex(file, key);
			expect(index.size).toBe(3);
			expect(index.search("chat", "fr", 1)).toEqual([
				{ word: "chat", language: "fr", cosine: 1 },
			]);
			expect(index.searchTyped("chta", "fr", 1)).toEqual([
				{ word: "chat", language: "fr", mistakes: 1 },
			]);
		},
	);

	test("gives the shared results", () => {
		const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
		const index = openIndex(bytes(vectors.hex), bytes(vectors.key));
		for (const { word, language, ranking } of vectors.queries) {
			const got = index.searchTyped(word, language, 50);
			const want = ranking.slice(0, 50).map(([i, mistakes]) => {
				const [w, l] = vectors.entries[i as number] as string[];
				return { word: w, language: l, mistakes };
			});
			expect(got as typeof want).toEqual(want);
		}
	});

	test("the language is English and the limit 10 unless given", () => {
		const many = "abcdefghijkl".split("").map((c) => [c, "en"] as const);
		const index = WordIndex.build(many);
		expect(index.search("a")).toHaveLength(10);
		expect(index.searchTyped("a")).toEqual(index.searchTyped("a", "en", 10));
	});

	test("every file is different and a changed one is refused", () => {
		const index = WordIndex.build(words);
		const file = sealIndex(index, key);
		expect(sealIndex(index, key)).not.toEqual(file);
		const other = key.slice();
		other[0] = (other[0] as number) ^ 1;
		expect(() => openIndex(file, other)).toThrow(SfiError);
		for (let at = 0; at < file.length; at++) {
			const changed = file.slice();
			changed[at] = (changed[at] as number) ^ 1;
			expect(() => openIndex(changed, key)).toThrow(SfiError);
		}
	});

	const index = WordIndex.build(words);
	const file = sealIndex(index, key);
	// biome-ignore lint/suspicious/noExplicitAny: JavaScript callers have no types.
	const any = (value: unknown) => value as any;
	test.each([
		["no words", () => WordIndex.build([])],
		["null words", () => WordIndex.build(any(null))],
		["a null word", () => WordIndex.build(any([null]))],
		["a word without a language", () => WordIndex.build(any([["cat"]]))],
		["a null language", () => WordIndex.build(any([["cat", null]]))],
		["an unknown language", () => WordIndex.build([["cat", "xx"]])],
		[
			"a long word",
			() => WordIndex.build([["a".repeat(MAX_WORD_LENGTH + 1), "en"]]),
		],
		["a made-up index", () => sealIndex(any({}), key)],
		["new WordIndex", () => new WordIndex(any("x"), any(null))],
		["an unknown suite", () => sealIndex(index, key, any("md5"))],
		["a null suite", () => sealIndex(index, key, any(null))],
		["a short key", () => sealIndex(index, key.subarray(1))],
		["a null key", () => openIndex(file, any(null))],
		["a text key", () => openIndex(file, any("ab".repeat(32)))],
		["a null file", () => openIndex(any(null), key)],
		["an empty file", () => openIndex(new Uint8Array(), key)],
		["info of null", () => info(any(null))],
		["a null key file", () => parseKeyFile(any(null))],
		["an empty key file", () => parseKeyFile(new Uint8Array())],
		["limit 0", () => index.search("cat", "en", 0)],
		["limit 1001", () => index.searchTyped("cat", "en", 1001)],
		["limit 1.5", () => index.search("cat", "en", 1.5)],
		["an empty query", () => index.search("")],
		["a null query", () => index.searchTyped(any(null))],
	] as [string, () => unknown][])("refuses %s", (_, act) => {
		expect(act).toThrow(SfiError);
	});
});
