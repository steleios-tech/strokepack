import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ValidationError } from "../../src/domain/validation.ts";
import {
	SUITE_NAMES,
	suiteById,
	suiteByName,
} from "../../src/services/flat/CipherSuites.ts";
import {
	cipherFromEnv,
	readSealedBytes,
	writeSealed,
} from "../../src/services/flat/FlatIndexStore.ts";
import { FlatWordIndex } from "../../src/services/flat/FlatWordIndex.ts";
import { SealedIndexFile } from "../../src/services/flat/SealedIndexFile.ts";
import {
	MAX_TAG_BYTES,
	NONCE_BYTES,
	parseKeyFile,
	SurfaceCipher,
} from "../../src/services/flat/SurfaceCipher.ts";
import { packTrits } from "../../src/services/flat/Trits.ts";

const key = (fill: number) => new Uint8Array(32).fill(fill);
// Most tests here were written around ChaCha20 (suite 2, 32-byte tag), so
// the fixtures name it; the default suite has its own test below.
const cipher = new SurfaceCipher(key(7), "chacha20");
const other = new SurfaceCipher(key(8), "chacha20");
const nonce = (fill: number) => new Uint8Array(NONCE_BYTES).fill(fill);
const words = ["cat", "cot", "dog", "bread", "café", "naïve", "x1"];
const index = FlatWordIndex.build(words);
const sealed = new SealedIndexFile(cipher);
const file = sealed.seal(index, "en");
const allWords = (ix: FlatWordIndex) =>
	Array.from({ length: ix.size }, (_, i) => ix.word(i));

describe("parseKeyFile", () => {
	const hex = "ab".repeat(32);
	test.each([hex, `${hex}\n`, `${hex}\r\n`, hex.toUpperCase()])(
		"accepts %p",
		(text) => {
			expect(parseKeyFile(new TextEncoder().encode(text))).toEqual(
				new Uint8Array(32).fill(0xab),
			);
		},
	);
	test.each([
		"",
		hex.slice(2),
		`${hex}00`,
		`${hex.slice(2)}zz`,
		`${hex}\n\n`,
		` ${hex}`,
		"x".repeat(200),
	])("refuses %p", (text) => {
		expect(() => parseKeyFile(new TextEncoder().encode(text))).toThrow(
			"64 hex",
		);
	});
});

describe("SurfaceCipher", () => {
	test("key must be 32 bytes", () => {
		expect(() => new SurfaceCipher(new Uint8Array(31))).toThrow("32 bytes");
		expect(() => cipher.keystream(new Uint8Array(11), 1)).toThrow("12 bytes");
		expect(
			() => new SurfaceCipher(key(7), "rc4" as unknown as "chacha20"),
		).toThrow("cipher must be one of");
	});

	test("aes-256-ctr-sha384 is the default; the user can pick any suite", () => {
		const d = new SurfaceCipher(key(7));
		expect(d.suite.name).toBe("aes-256-ctr-sha384");
		expect(d.suite.id).toBe(3);
		expect(d.tag(Uint8Array.of(1))).toHaveLength(48);
		expect(d.keystream(nonce(1), 100)).toEqual(
			cipher.withSuite("aes-256-ctr-sha384").keystream(nonce(1), 100),
		);
		// A file sealed without naming a suite carries suite 3 and opens.
		const f = new SealedIndexFile(d).seal(index, "en");
		expect(f[4]).toBe(3);
		expect(SealedIndexFile.info(f).cipher).toBe("aes-256-ctr-sha384");
		expect(allWords(new SealedIndexFile(d).open(f).index)).toEqual(words);
		// Every other suite stays the user's choice, and reads back.
		for (const name of SUITE_NAMES) {
			const c = new SurfaceCipher(key(7), name);
			expect(c.suite.name).toBe(name);
			const g = new SealedIndexFile(c).seal(index, "en");
			expect(allWords(new SealedIndexFile(d).open(g).index)).toEqual(words);
		}
	});

	test("withSuite keeps the key", () => {
		expect(cipher.suite.name).toBe("chacha20");
		const aes = cipher.withSuite("aes-256-ctr");
		expect(aes.suite.name).toBe("aes-256-ctr");
		expect(cipher.withSuite("chacha20")).toBe(cipher);
		expect(aes.keystream(nonce(1), 100)).toEqual(
			new SurfaceCipher(key(7), "aes-256-ctr").keystream(nonce(1), 100),
		);
	});

	test("each suite has its own encryption key; suites 1-2 share a MAC key", () => {
		const aes = cipher.withSuite("aes-256-ctr");
		expect(aes.keystream(nonce(1), 100)).not.toEqual(
			cipher.keystream(nonce(1), 100),
		);
		const data = Uint8Array.of(9, 9, 9);
		expect(aes.tag(data)).toEqual(cipher.tag(data));
		// suites 3 and 4: the AES-256-CTR cipher, but their own keys
		const s384 = cipher.withSuite("aes-256-ctr-sha384");
		const s512 = cipher.withSuite("aes-256-ctr-sha512");
		for (const c of [s384, s512]) {
			expect(c.keystream(nonce(1), 100)).not.toEqual(
				aes.keystream(nonce(1), 100),
			);
		}
		expect(s384.keystream(nonce(1), 100)).not.toEqual(
			s512.keystream(nonce(1), 100),
		);
	});

	test("suites: ids, hashes and tag lengths", () => {
		expect(SUITE_NAMES).toEqual([
			"aes-256-ctr",
			"chacha20",
			"aes-256-ctr-sha384",
			"aes-256-ctr-sha512",
		]);
		const want = [
			[1, "sha256", 32],
			[2, "sha256", 32],
			[3, "sha384", 48],
			[4, "sha512", 64],
		];
		SUITE_NAMES.forEach((name, i) => {
			const s = suiteByName(name);
			expect([s.id, s.hash, s.tagBytes]).toEqual(want[i] as never);
			expect(suiteById(s.id)).toBe(s);
			expect(cipher.withSuite(name).tag(Uint8Array.of(1))).toHaveLength(
				s.tagBytes,
			);
		});
		expect(Math.max(...SUITE_NAMES.map((n) => suiteByName(n).tagBytes))).toBe(
			MAX_TAG_BYTES,
		);
		for (const id of [0, 5, 255]) expect(() => suiteById(id)).toThrow();
		for (const name of ["aes-256-ctr-sha256", "sha384", "AES-256-CTR", ""]) {
			expect(() => suiteByName(name)).toThrow();
		}
	});

	test("keystream: deterministic per nonce, different per nonce and key", () => {
		const a = cipher.keystream(nonce(1), 1000);
		expect(cipher.keystream(nonce(1), 1000)).toEqual(a);
		expect(cipher.keystream(nonce(2), 1000)).not.toEqual(a);
		expect(other.keystream(nonce(1), 1000)).not.toEqual(a);
		// A prefix of a longer stream is the shorter stream.
		expect(cipher.keystream(nonce(1), 7)).toEqual(a.subarray(0, 7));
		expect(cipher.keystream(nonce(1), 0)).toHaveLength(0);
	});

	test.each(SUITE_NAMES)("%s keystream strokes are uniform", (suite) => {
		const n = 300_000;
		const k = cipher.withSuite(suite).keystream(nonce(3), n);
		const counts = [0, 0, 0];
		for (const t of k) counts[t] = (counts[t] as number) + 1;
		expect(counts.reduce((x, y) => x + y)).toBe(n);
		// chi-square with 2 degrees of freedom; 13.8 is p = 0.001.
		const chi = counts.reduce((s, c) => s + (c - n / 3) ** 2 / (n / 3), 0);
		expect(chi).toBeLessThan(13.8);
	});

	test("ciphertext is strokes again; decrypt reverses it", () => {
		const plain = Uint8Array.from({ length: 5000 }, (_, i) => i % 3);
		const ct = cipher.encrypt(plain, nonce(4));
		expect(ct.every((t) => t <= 2)).toBe(true);
		expect(ct).not.toEqual(plain);
		expect(cipher.decrypt(ct, nonce(4))).toEqual(plain);
		expect(cipher.decrypt(ct, nonce(5))).not.toEqual(plain);
	});

	test("tag: verifies, refuses changes and wrong lengths", () => {
		const data = Uint8Array.of(1, 2, 3);
		const tag = cipher.tag(data);
		expect(tag).toHaveLength(32);
		expect(cipher.verify(data, tag)).toBe(true);
		expect(cipher.verify(Uint8Array.of(1, 2, 4), tag)).toBe(false);
		expect(other.verify(data, tag)).toBe(false);
		expect(cipher.verify(data, tag.subarray(1))).toBe(false);
	});
});

describe("SealedIndexFile", () => {
	test("round-trips every word, decrypted in memory", () => {
		const { index: back, language } = sealed.open(file);
		expect(language).toBe("en");
		expect(allWords(back)).toEqual(words);
		expect(back.nearest("cat", 3)).toEqual(index.nearest("cat", 3));
	});

	test.each(SUITE_NAMES)(
		"%s: seals and opens with either cipher object",
		(suite) => {
			const f = new SealedIndexFile(cipher.withSuite(suite)).seal(index, "en");
			expect(SealedIndexFile.info(f).cipher).toBe(suite);
			for (const reader of SUITE_NAMES) {
				const opened = new SealedIndexFile(cipher.withSuite(reader)).open(f);
				expect(opened.cipher).toBe(suite);
				expect(allWords(opened.index)).toEqual(words);
			}
			expect(() => new SealedIndexFile(other.withSuite(suite)).open(f)).toThrow(
				"wrong key or damaged index file",
			);
		},
	);

	test("same nonce, different suite: unrelated ciphertext", () => {
		const a = new SealedIndexFile(cipher.withSuite("aes-256-ctr"));
		const c = new SealedIndexFile(cipher);
		const fa = a.seal(index, "en", nonce(9));
		const fc = c.seal(index, "en", nonce(9));
		expect(fa.length).toBe(fc.length);
		expect(Buffer.from(fa.subarray(30, -32)).equals(fc.subarray(30, -32))).toBe(
			false,
		);
	});

	test("a fresh nonce every time: same index, different file", () => {
		expect(sealed.seal(index, "en")).not.toEqual(file);
		expect(sealed.seal(index, "en", nonce(9))).toEqual(
			sealed.seal(index, "en", nonce(9)),
		);
	});

	test("no plain words or alphabet in the file", () => {
		const text = new TextDecoder("latin1").decode(file);
		for (const w of ["cat", "dog", "bread"]) expect(text).not.toContain(w);
	});

	test("info reads only the header, without the key", () => {
		expect(SealedIndexFile.info(file)).toEqual({
			cipher: "chacha20",
			language: "en",
			words: words.length,
			trits: expect.any(Number),
			bytes: file.length,
		});
	});

	test("the stored surface is strokes", () => {
		const s = SealedIndexFile.surface(file, 60);
		expect(s).toHaveLength(60);
		expect(s.every((t) => t <= 2)).toBe(true);
	});

	test("wrong key: one message, nothing decrypted", () => {
		expect(() => new SealedIndexFile(other).open(file)).toThrow(
			"wrong key or damaged index file",
		);
	});

	test("every single-byte change is refused", () => {
		for (const suite of SUITE_NAMES) {
			const f = new SealedIndexFile(cipher.withSuite(suite)).seal(index, "en");
			for (let i = 0; i < f.length; i++) {
				const bad = f.slice();
				bad[i] = (bad[i] as number) ^ 1;
				expect(() => sealed.open(bad)).toThrow(ValidationError);
			}
		}
	});

	test("a file relabelled to another suite is refused", () => {
		for (const from of SUITE_NAMES) {
			const f = new SealedIndexFile(cipher.withSuite(from)).seal(index, "en");
			for (const to of SUITE_NAMES.filter((n) => n !== from)) {
				const bad = f.slice();
				bad[4] = suiteByName(to).id;
				// another tag length (a length error) or another key (a tag error)
				expect(() => sealed.open(bad)).toThrow(ValidationError);
			}
		}
	});

	test("the file length follows the suite's tag", () => {
		const f1 = new SealedIndexFile(cipher.withSuite("aes-256-ctr")).seal(
			index,
			"en",
			nonce(2),
		);
		for (const [name, extra] of [
			["aes-256-ctr-sha384", 16],
			["aes-256-ctr-sha512", 32],
		] as const) {
			const f = new SealedIndexFile(cipher.withSuite(name)).seal(
				index,
				"en",
				nonce(2),
			);
			expect(f.length).toBe(f1.length + extra);
			// cut back to a 32-byte tag: refused as a wrong length
			expect(() => sealed.open(f.subarray(0, f1.length))).toThrow(
				"not a sealed index",
			);
		}
	});

	test("truncated or extended files are refused", () => {
		for (const bad of [
			file.subarray(0, 4),
			file.subarray(0, 5),
			file.subarray(0, file.length - 1),
			file.subarray(0, 20),
			Uint8Array.from([...file, 0]),
		]) {
			expect(() => sealed.open(bad)).toThrow(ValidationError);
		}
	});

	test("header rules", () => {
		const withHeader = (edit: (f: Uint8Array, v: DataView) => void) => {
			const f = file.slice();
			edit(f, new DataView(f.buffer));
			return f;
		};
		expect(() =>
			sealed.open(
				withHeader((f) => {
					f[0] = 0x58;
				}),
			),
		).toThrow("magic");
		expect(() =>
			sealed.open(
				withHeader((f) => {
					f[3] = 1; // SFI v1 (no suite byte) is not read
				}),
			),
		).toThrow("unknown version 1");
		for (const id of [0, 5, 255]) {
			expect(() =>
				sealed.open(
					withHeader((f) => {
						f[4] = id;
					}),
				),
			).toThrow(`unknown cipher suite ${id}`);
		}
		// Relabelling to a suite with a longer tag changes the expected length.
		for (const id of [3, 4]) {
			expect(() =>
				sealed.open(
					withHeader((f) => {
						f[4] = id;
					}),
				),
			).toThrow("length does not match the header");
		}
		// Relabelling the suite is caught by the tag (the header is covered).
		expect(() =>
			sealed.open(
				withHeader((f) => {
					f[4] = 1;
				}),
			),
		).toThrow("wrong key or damaged index file");
		expect(() =>
			sealed.open(
				withHeader((f) => {
					f[6] = 0x45;
				}),
			),
		).toThrow("language");
		expect(() => sealed.open(withHeader((_, v) => v.setUint32(8, 0)))).toThrow(
			"word count",
		);
		expect(() =>
			sealed.open(withHeader((_, v) => v.setUint32(12, 0xffffffff))),
		).toThrow("too long");
		expect(() => sealed.seal(index, "EN")).toThrow("language");
		expect(() => sealed.seal(index, "en", new Uint8Array(3))).toThrow(
			"12 bytes",
		);
	});

	test("authentic but malformed contents are still checked", () => {
		// A file sealed by a key holder around a broken stroke stream.
		const forge = (trits: number[], wordCount: number) => {
			const t = Uint8Array.from(trits);
			const n = nonce(6);
			const ct = packTrits(cipher.encrypt(t, n));
			const h = new Uint8Array(6 + 2 + 8 + NONCE_BYTES);
			h.set([0x53, 0x46, 0x49, 2, cipher.suite.id, 2, 0x65, 0x6e]);
			const v = new DataView(h.buffer);
			v.setUint32(8, wordCount);
			v.setUint32(12, t.length);
			h.set(n, 16);
			const body = Uint8Array.from([...h, ...ct]);
			return Uint8Array.from([...body, ...cipher.tag(body)]);
		};
		const digits = (v: number, w: number) =>
			v.toString(3).padStart(w, "0").split("").map(Number);
		const alphabetA = [...digits(0, 5), ...digits(0x61, 13)];
		// good: one word "a"
		expect(
			allWords(
				sealed.open(forge([...alphabetA, ...digits(0, 3), ...digits(0, 5)], 1))
					.index,
			),
		).toEqual(["a"]);
		// position beyond the alphabet
		expect(() =>
			sealed.open(forge([...alphabetA, ...digits(0, 3), ...digits(1, 5)], 1)),
		).toThrow("beyond");
		// word longer than 24
		expect(() =>
			sealed.open(forge([...alphabetA, ...digits(24, 3)], 1)),
		).toThrow("longer");
		// stream ends early
		expect(() =>
			sealed.open(forge([...alphabetA, ...digits(0, 3)], 1)),
		).toThrow("ends early");
		// trailing strokes
		expect(() =>
			sealed.open(
				forge([...alphabetA, ...digits(0, 3), ...digits(0, 5), 0], 1),
			),
		).toThrow("trailing");
		// alphabet character not on the language plane (U+002B '+')
		expect(() =>
			sealed.open(
				forge(
					[
						...digits(0, 5),
						...digits(0x2b, 13),
						...digits(0, 3),
						...digits(0, 5),
					],
					1,
				),
			),
		).toThrow("language plane");
		// The reader follows the spec (L, M or N), not the writer's stricter
		// sphere rule: U+2135 ℵ is a letter that the sphere puts on the math
		// plane. A file using it (written by another implementation) opens,
		// and it can be searched for.
		const aleph = sealed.open(
			forge(
				[
					...digits(1, 5),
					...digits(0x61, 13),
					...digits(0x2135, 13),
					...digits(1, 3),
					...digits(0, 5),
					...digits(1, 5),
				],
				1,
			),
		).index;
		expect(allWords(aleph)).toEqual(["aℵ"]);
		expect(aleph.nearest("ℵ", 1)[0]?.word).toBe("aℵ");
		expect(() => aleph.nearest("😀", 1)).toThrow("language plane");
		expect(() => FlatWordIndex.build(["aℵ"])).toThrow("language plane");
	});
});

describe("FlatIndexStore", () => {
	const dir = mkdtempSync(join(tmpdir(), "flat-index-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const keyPath = join(dir, "k.key");
	writeFileSync(keyPath, `${"07".repeat(32)}\n`);

	test("key from a file named in the environment", async () => {
		const c = await cipherFromEnv("K", { K: keyPath });
		expect(c.keystream(nonce(1), 50)).toEqual(
			cipher.withSuite("aes-256-ctr-sha384").keystream(nonce(1), 50),
		);
		await expect(cipherFromEnv("K", {})).rejects.toThrow("set K");
		await expect(cipherFromEnv("K", { K: join(dir, "none") })).rejects.toThrow(
			"not found",
		);
		const big = join(dir, "big.key");
		writeFileSync(big, "a".repeat(500));
		await expect(cipherFromEnv("K", { K: big })).rejects.toThrow("64 hex");
		const aes = await cipherFromEnv("K", { K: keyPath }, "aes-256-ctr");
		expect(aes.suite.name).toBe("aes-256-ctr");
		expect(c.suite.name).toBe("aes-256-ctr-sha384");
	});

	test("writes atomically and reads back; .sfi paths only", async () => {
		const path = join(dir, "words.sfi");
		const n = await writeSealed(path, index, "en", cipher);
		const bytes = await readSealedBytes(path);
		expect(bytes.length).toBe(n);
		expect(allWords(sealed.open(bytes).index)).toEqual(words);
		await expect(
			writeSealed(join(dir, "x.txt"), index, "en", cipher),
		).rejects.toThrow(".sfi");
		await expect(readSealedBytes(join(dir, "missing.sfi"))).rejects.toThrow(
			"not found",
		);
	});
});
