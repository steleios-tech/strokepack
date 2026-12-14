import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { FlatWordIndex } from "../../src/services/flat/FlatWordIndex.ts";
import { SealedIndexFile } from "../../src/services/flat/SealedIndexFile.ts";
import { SurfaceCipher } from "../../src/services/flat/SurfaceCipher.ts";
import { makeVectors } from "../../src/services/flat/TestVectors.ts";

const path = join(import.meta.dir, "../../docs/sfi/vectors.json");

interface Vectors {
	key: string;
	language: string;
	words: string[];
	alphabet: number[];
	suites: { name: string; file: string }[];
	queries: Query[];
	planes: {
		language: string;
		words: string[];
		alphabet: number[];
		files: { suite: string; file: string }[];
		queries: Query[];
	}[];
}

interface Query {
	query: string;
	top: { word: string; m: number; a: number }[];
}

describe("SFI conformance vectors", () => {
	test("the published vectors are exactly what this code produces", async () => {
		expect(makeVectors()).toEqual(await Bun.file(path).json());
	});

	test("every published file opens to the published words and results", async () => {
		const v: Vectors = await Bun.file(path).json();
		expect(v.suites.map((s) => s.name)).toEqual([
			"aes-256-ctr",
			"chacha20",
			"aes-256-ctr-sha384",
			"aes-256-ctr-sha512",
		]);
		for (const s of v.suites) {
			// The default cipher object opens any suite: the file names its own.
			const cipher = new SurfaceCipher(Buffer.from(v.key, "hex"));
			const opened = new SealedIndexFile(cipher).open(
				Uint8Array.from(Buffer.from(s.file, "hex")),
			);
			expect(opened.cipher as string).toBe(s.name);
			expect(opened.language).toBe(v.language);
			const { index } = opened;
			expect(
				Array.from({ length: index.size }, (_, i) => index.word(i)),
			).toEqual(v.words);
			for (const q of v.queries) {
				expect(
					index
						.nearest(q.query, v.words.length)
						.map((r) => ({ word: r.word, m: r.score.m, a: r.score.a })),
				).toEqual(q.top);
			}
		}
		expect(FlatWordIndex.build(v.words).alphabet.codePoints).toEqual(
			v.alphabet,
		);
	});

	test("the other-script indexes open to their words and results", async () => {
		const v: Vectors = await Bun.file(path).json();
		expect(v.planes.map((p) => p.language)).toEqual(["ka", "my", "fa", "bo"]);
		for (const p of v.planes) {
			expect(p.files.map((f) => f.suite)).toEqual([
				"aes-256-ctr",
				"chacha20",
				"aes-256-ctr-sha384",
				"aes-256-ctr-sha512",
			]);
			for (const f of p.files) {
				const cipher = new SurfaceCipher(Buffer.from(v.key, "hex"));
				const opened = new SealedIndexFile(cipher).open(
					Uint8Array.from(Buffer.from(f.file, "hex")),
				);
				expect(opened.cipher as string).toBe(f.suite);
				expect(opened.language).toBe(p.language);
				const { index } = opened;
				expect(index.alphabet.codePoints).toEqual(p.alphabet);
				expect(
					Array.from({ length: index.size }, (_, i) => index.word(i)),
				).toEqual(p.words);
				for (const q of p.queries) {
					expect(
						index
							.nearest(q.query, p.words.length)
							.map((r) => ({ word: r.word, m: r.score.m, a: r.score.a })),
					).toEqual(q.top);
				}
			}
		}
	});
});

describe("key-file conformance (every reader runs these cases)", () => {
	test("ASCII hex in either case decodes; nothing else does", async () => {
		const { parseKeyFile } = await import(
			"../../src/services/flat/SurfaceCipher.ts"
		);
		const v: {
			keyFiles: { name: string; file: string; key: string | null }[];
		} = await Bun.file(path).json();
		expect(v.keyFiles.length).toBeGreaterThanOrEqual(30);
		for (const c of v.keyFiles) {
			const bytes = Uint8Array.from(Buffer.from(c.file, "hex"));
			if (c.key === null) {
				expect(() => parseKeyFile(bytes), c.name).toThrow(
					"key file must hold 64 hex characters",
				);
			} else {
				expect(Buffer.from(parseKeyFile(bytes)).toString("hex"), c.name).toBe(
					c.key,
				);
			}
		}
	});
});
