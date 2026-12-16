import { describe, expect, test } from "bun:test";
import { DonutWordIndex } from "../src/services/donut/DonutWordIndex.ts";
import {
	IndexCipher,
	SUITES,
	type Suite,
} from "../src/services/donut/IndexCipher.ts";
import { SealedIndex } from "../src/services/donut/SealedIndex.ts";
import vectors from "./build-vectors.json";
import { coordinates } from "./helpers.ts";

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const pinned = new SealedIndex(
	new IndexCipher(bytes(vectors.key)),
	coordinates,
	() => bytes(vectors.nonce),
);
const index = DonutWordIndex.build(
	coordinates,
	vectors.entries.map(([word, language]) => ({
		word: word as string,
		language: language as string,
	})),
).hilbertOrdered();

describe("files every builder must make (Python, from the spec)", () => {
	test.each(vectors.files)("suite $suite", ({ suite, hex }) => {
		const file = pinned.seal(
			index,
			SUITES.find((s) => s.id === suite) as Suite,
		);
		expect(index.size).toBe(vectors.words);
		expect(Buffer.from(file).toString("hex")).toBe(hex);
	});
});
