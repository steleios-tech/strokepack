import { SUITE_NAMES, suiteByName } from "./CipherSuites.ts";
import { FlatWordIndex } from "./FlatWordIndex.ts";
import { SealedIndexFile } from "./SealedIndexFile.ts";
import {
	encKeyOf,
	KDF_LABEL,
	macKeyOf,
	SurfaceCipher,
	subKey,
} from "./SurfaceCipher.ts";

/**
 * Conformance vectors for the sealed flat index (docs/sfi/README.md). Any
 * implementation, in any language, must reproduce these bytes exactly, for
 * every cipher suite. The key is a published test key: never use it for
 * real data.
 */
export const TEST_KEY_HEX = "07".repeat(32);
export const TEST_NONCE_HEX = "000102030405060708090a0b";
export const TEST_WORDS = ["cat", "cot", "dog", "bread", "café", "naïve", "x1"];
export const TEST_QUERIES = ["cat", "brad", "über"];

/**
 * One small index on each of several non-Latin language planes, so readers
 * prove they handle other scripts: combining marks (Burmese, Tibetan),
 * right-to-left text (Persian) and a bicameral-free alphabet (Georgian).
 */
export const PLANE_VECTORS: readonly {
	language: string;
	words: readonly string[];
	queries: readonly string[];
}[] = [
	{
		language: "ka",
		words: ["სახლი", "სახე", "წყალი", "მზე", "მთა"],
		queries: ["სახლი", "მზე"],
	},
	{
		language: "my",
		words: ["မြန်မာ", "မြို့", "ရေ", "လူ"],
		queries: ["မြို့"],
	},
	{
		language: "fa",
		words: ["کتاب", "کتابخانه", "خانه", "گل", "دل"],
		queries: ["خانه", "کتاب"],
	},
	{
		language: "bo",
		words: ["བོད", "ཡིག", "ཆུ"],
		queries: ["བོད"],
	},
];

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

const topOf = (index: FlatWordIndex, query: string, limit: number) =>
	index.nearest(query, limit).map((r) => ({
		word: r.word,
		m: r.score.m,
		a: r.score.a,
	}));

export function makeVectors() {
	const key = Uint8Array.from(Buffer.from(TEST_KEY_HEX, "hex"));
	const nonce = Uint8Array.from(Buffer.from(TEST_NONCE_HEX, "hex"));
	const index = FlatWordIndex.build(TEST_WORDS);
	return {
		description:
			"Sealed flat index (SFI v2) conformance vectors. TEST KEY ONLY: never use for real data.",
		kdfLabel: KDF_LABEL,
		key: TEST_KEY_HEX,
		nonce: TEST_NONCE_HEX,
		macKey: hex(subKey(key, "mac")),
		language: "en",
		words: TEST_WORDS,
		alphabet: index.alphabet.codePoints,
		suites: SUITE_NAMES.map((name) => {
			const suite = suiteByName(name);
			const encKey = encKeyOf(key, suite);
			const cipher = new SurfaceCipher(key, name);
			return {
				name,
				id: suite.id,
				hash: suite.hash,
				tagBytes: suite.tagBytes,
				encKey: hex(encKey),
				macKey: hex(macKeyOf(key, suite)),
				keystreamBytes: hex(suite.open(encKey, nonce).next(32)),
				keystream: [...cipher.keystream(nonce, 40)].join(""),
				file: hex(new SealedIndexFile(cipher).seal(index, "en", nonce)),
			};
		}),
		queries: TEST_QUERIES.map((q) => ({
			query: q,
			top: topOf(index, q, TEST_WORDS.length),
		})),
		planes: PLANE_VECTORS.map((p) => {
			const planeIndex = FlatWordIndex.build(p.words);
			return {
				language: p.language,
				words: p.words,
				alphabet: planeIndex.alphabet.codePoints,
				files: SUITE_NAMES.map((name) => ({
					suite: name,
					file: hex(
						new SealedIndexFile(new SurfaceCipher(key, name)).seal(
							planeIndex,
							p.language,
							nonce,
						),
					),
				})),
				queries: p.queries.map((q) => ({
					query: q,
					top: topOf(planeIndex, q, p.words.length),
				})),
			};
		}),
	};
}
