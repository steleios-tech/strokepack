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

/**
 * Key files every reader must accept (with the key they decode to) or
 * refuse (key null): ASCII hex in either case only, so no reader may
 * normalise or case-fold the text, or take Unicode digits or lookalike
 * letters. The "64 bytes" cases keep the right length, so only the
 * per-byte check can refuse them.
 */
const KEY_HEX =
	"00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";
export function keyFileCases(): {
	name: string;
	file: string;
	key: string | null;
}[] {
	const low = KEY_HEX;
	const up = low.toUpperCase();
	const mixed = [...low].map((c, i) => (i % 2 ? c.toUpperCase() : c)).join("");
	const t = (s: string) => new TextEncoder().encode(s);
	const cat = (...parts: (string | number[])[]) =>
		Uint8Array.from(
			parts.flatMap((p) => (typeof p === "string" ? [...t(p)] : p)),
		);
	const ok = (name: string, s: string) => ({ name, file: hex(t(s)), key: low });
	const no = (name: string, b: Uint8Array) => ({
		name,
		file: hex(b),
		key: null,
	});
	const cases = [
		ok("lowercase", low),
		ok("uppercase", up),
		ok("mixed case", mixed),
		ok("lowercase, LF", `${low}\n`),
		ok("uppercase, CRLF", `${up}\r\n`),
		no("empty", t("")),
		no("line ending only", t("\n")),
		no("63 hex characters", t(low.slice(0, 63))),
		no("65 hex characters", t(`${low}0`)),
		no("lone CR ending", t(`${low}\r`)),
		no("two line endings", t(`${low}\n\n`)),
		no("leading space", t(` ${low}`)),
		no("trailing space", t(`${low} `)),
		no("space inside, 64 bytes", t(`${low.slice(0, 10)} ${low.slice(11)}`)),
		no("tab ending", t(`${low}\t`)),
		no("UTF-8 byte order mark", cat([0xef, 0xbb, 0xbf], low)),
		no("0x prefix, 64 bytes", t(`0x${low.slice(2)}`)),
		no("g is not hex", t(`g${low.slice(1)}`)),
		no("G is not hex", t(`G${up.slice(1)}`)),
		no(
			"Cyrillic a lookalike, 64 bytes",
			t(`${low.slice(0, 20)}\u0430${low.slice(22)}`),
		),
		no(
			"Cyrillic capital A lookalike, 64 bytes",
			t(`${up.slice(0, 20)}\u0410${up.slice(22)}`),
		),
		no("Greek alpha, 64 bytes", t(`${low.slice(0, 20)}\u03b1${low.slice(22)}`)),
		no(
			"full-width a, 64 bytes",
			t(`${low.slice(0, 20)}\uff41${low.slice(23)}`),
		),
		no(
			"Arabic-Indic digit, 64 bytes",
			t(`${low.slice(0, 2)}\u0663${low.slice(4)}`),
		),
		no(
			"Devanagari digit, 64 bytes",
			t(`${low.slice(0, 2)}\u0967${low.slice(5)}`),
		),
		no("accented e, 64 bytes", t(`${low.slice(0, 28)}\u00e9${low.slice(30)}`)),
		no(
			"invalid UTF-8, 64 bytes",
			cat(low.slice(0, 2), [0xff, 0xfe], low.slice(4)),
		),
		no("NUL bytes, 64 bytes", cat(low.slice(0, 2), [0, 0], low.slice(4))),
		no("plus sign", t(`+${low.slice(1)}`)),
		no("oversized, 129 bytes", t(`${low}${"\n".repeat(65)}`)),
	];
	for (const c of cases) {
		if (c.name.endsWith("64 bytes") && c.file.length !== 128) {
			throw new Error(`key-file case ${c.name} is not 64 bytes`);
		}
	}
	return cases;
}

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
		keyFilesDescription:
			"Key files (spec \u00a75): exactly 64 ASCII hex digits, either case, then at most one LF or CRLF. Each file is given as the hex of its bytes; key is the decoded key, or null when every reader must refuse the file.",
		keyFiles: keyFileCases(),
	};
}
