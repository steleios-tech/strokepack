import { describe, expect, test } from "bun:test";
import {
	BlockBounds,
	MAX_BLOCK_SIZE,
} from "../../src/services/flat/BlockBounds.ts";
import { compareScores } from "../../src/services/flat/FlatScore.ts";
import {
	DEFAULT_BLOCK_SIZE,
	FlatWordIndex,
	MAX_RESULTS,
	type WordOrder,
} from "../../src/services/flat/FlatWordIndex.ts";
import {
	HilbertOrder,
	KEY_POSITIONS,
} from "../../src/services/flat/HilbertOrder.ts";
import {
	MAX_ALPHABET,
	PlaneAlphabet,
} from "../../src/services/flat/PlaneAlphabet.ts";
import { SealedIndexFile } from "../../src/services/flat/SealedIndexFile.ts";
import {
	NONCE_BYTES,
	SurfaceCipher,
} from "../../src/services/flat/SurfaceCipher.ts";

/** Seeded generator: the same words and queries on every run. */
function rng(seed: number): () => number {
	let s = seed >>> 0;
	return () => {
		s = (s + 0x6d2b79f5) >>> 0;
		let t = s;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

const LATIN = [..."abcdefghijklmnopqrstuvwxyzé"];
// Over 32 characters: bitsets span several 32-bit words.
const MIXED = [...LATIN, ..."ΑΒΓΔαβγδабвгд一二三四五0123456789"];

function randomWords(
	n: number,
	letters: readonly string[],
	seed: number,
	len: (r: () => number) => number = (r) => 1 + Math.floor(r() * 12),
): string[] {
	const r = rng(seed);
	const out = new Set<string>();
	while (out.size < n) {
		let w = "";
		const l = len(r);
		for (let i = 0; i < l; i++) w += letters[Math.floor(r() * letters.length)];
		out.add(w);
	}
	return [...out];
}

const allWords = (ix: FlatWordIndex) =>
	Array.from({ length: ix.size }, (_, i) => ix.word(i));

/** Every way to build the same index; all must answer identically. */
function variants(words: string[]): [string, FlatWordIndex][] {
	return [
		["hilbert default", FlatWordIndex.build(words, { order: "hilbert" })],
		[
			"hilbert bs 1",
			FlatWordIndex.build(words, { order: "hilbert", blockSize: 1 }),
		],
		[
			"hilbert bs 7",
			FlatWordIndex.build(words, { order: "hilbert", blockSize: 7 }),
		],
		[
			"hilbert linear",
			FlatWordIndex.build(words, { order: "hilbert", blockSize: 0 }),
		],
		["insertion bs 16", FlatWordIndex.build(words, { blockSize: 16 })],
		[
			"huge block",
			FlatWordIndex.build(words, {
				order: "hilbert",
				blockSize: MAX_BLOCK_SIZE,
			}),
		],
	];
}

function expectSameAsLinear(
	words: string[],
	queries: string[],
	limits: number[],
): void {
	const base = FlatWordIndex.build(words);
	const others = variants(words);
	for (const q of queries) {
		for (const k of limits) {
			const want = base.nearest(q, k);
			for (const [name, ix] of others) {
				const got = ix.search(q, k);
				expect({ name, q, k, m: got.matches }).toEqual({ name, q, k, m: want });
				expect(got.scored + got.skipped).toBe(ix.size);
			}
		}
	}
}

describe("HilbertOrder", () => {
	test("points: leading positions + 1, then the length", () => {
		const h = new HilbertOrder(10);
		expect(h.pointOf(Uint8Array.of(3, 0, 9))).toEqual([4, 1, 10, 0, 0, 30]);
		const long = Uint8Array.from({ length: 24 }, (_, i) => i % 10);
		expect(h.pointOf(long)).toHaveLength(KEY_POSITIONS + 1);
		expect(h.pointOf(long)[KEY_POSITIONS]).toBe(240);
	});

	test("keys are distinct for words differing in a key coordinate", () => {
		const h = new HilbertOrder(MAX_ALPHABET);
		expect(h.keyOf(Uint8Array.of(0))).not.toBe(h.keyOf(Uint8Array.of(1)));
		expect(h.keyOf(Uint8Array.of(242, 242))).not.toBe(
			h.keyOf(Uint8Array.of(242, 241)),
		);
		expect(Number.isSafeInteger(h.keyOf(Uint8Array.of(242, 242, 242)))).toBe(
			true,
		);
	});

	test("permutation is a stable permutation sorted by key", () => {
		const h = new HilbertOrder(4);
		const words = [
			Uint8Array.of(3, 3),
			Uint8Array.of(0),
			Uint8Array.of(1, 2, 3, 0, 1, 2, 3), // same key as the next (past position 5)
			Uint8Array.of(1, 2, 3, 0, 1, 3, 3),
			Uint8Array.of(2),
		];
		const perm = h.permutation(words);
		expect([...perm].sort()).toEqual([0, 1, 2, 3, 4]);
		const keys = [...perm].map((i) => h.keyOf(words[i] as Uint8Array));
		expect(keys).toEqual([...keys].sort((a, b) => a - b));
		expect(perm.indexOf(2)).toBeLessThan(perm.indexOf(3));
		expect(h.permutation([])).toHaveLength(0);
	});

	test.each([0, MAX_ALPHABET + 1, 1.5, Number.NaN])(
		"refuses alphabet size %p",
		(n) => {
			expect(() => new HilbertOrder(n)).toThrow("alphabet size");
		},
	);

	test("refuses bad words", () => {
		const h = new HilbertOrder(3);
		expect(() => h.keyOf(Uint8Array.of())).toThrow("1-24");
		expect(() => h.keyOf(new Uint8Array(25))).toThrow("1-24");
		expect(() => h.keyOf(Uint8Array.of(3))).toThrow("beyond 2");
		expect(() => h.keyOf([0] as unknown as Uint8Array)).toThrow("Uint8Array");
	});
});

describe("FlatWordIndex ordering options", () => {
	test("default is unchanged: insertion order, plain scan", () => {
		const words = ["dog", "cat", "bread"];
		for (const ix of [
			FlatWordIndex.build(words),
			FlatWordIndex.build(words, {}),
			FlatWordIndex.build(words, { order: "insertion" }),
		]) {
			expect(allWords(ix)).toEqual(words);
			expect(ix.blockSize).toBe(0);
			expect(ix.blockBytes).toBe(0);
			expect(ix.search("cat", 2).skipped).toBe(0);
		}
	});

	test("hilbert keeps the same words, in key order, with blocks", () => {
		const words = randomWords(500, LATIN, 1);
		const ix = FlatWordIndex.build(words, { order: "hilbert" });
		expect(ix.blockSize).toBe(DEFAULT_BLOCK_SIZE);
		expect(ix.blockBytes).toBeGreaterThan(0);
		expect(new Set(allWords(ix))).toEqual(new Set(words));
		const h = new HilbertOrder(ix.alphabet.size);
		const keys = allWords(ix).map((_, i) => h.keyOf(ix.positions(i)));
		expect(keys).toEqual([...keys].sort((a, b) => a - b));
		expect(allWords(ix)).not.toEqual(words);
		// Reordering is deterministic and idempotent.
		expect(allWords(ix.reordered("hilbert"))).toEqual(allWords(ix));
		expect(ix.reordered("insertion")).toBe(ix);
		expect(ix.reordered("hilbert").blockSize).toBe(DEFAULT_BLOCK_SIZE);
	});

	test("duplicates are still kept once", () => {
		const ix = FlatWordIndex.build(["b", "a", "b", "a"], { order: "hilbert" });
		expect(ix.size).toBe(2);
	});

	test.each([
		[null, "must be an object"],
		[[], "must be an object"],
		["hilbert", "must be an object"],
		[{ order: "zorder" }, "order must be one of"],
		[{ order: 1 }, "order must be one of"],
		[{ blockSize: -1 }, "block size"],
		[{ blockSize: 1.5 }, "block size"],
		[{ blockSize: "8" }, "block size"],
		[{ blockSize: Number.NaN }, "block size"],
		[{ blockSize: MAX_BLOCK_SIZE + 1 }, "block size"],
		[{ order: "hilbert", blockSize: MAX_BLOCK_SIZE + 1 }, "block size"],
	])("build refuses options %p", (options, msg) => {
		expect(() =>
			FlatWordIndex.build(["a"], options as unknown as { order: WordOrder }),
		).toThrow(msg);
	});

	test("reordered / withBlocks refuse bad input", () => {
		const ix = FlatWordIndex.build(["a", "b"]);
		expect(() => ix.reordered("zorder" as WordOrder)).toThrow("order");
		for (const n of [-1, 1.5, MAX_BLOCK_SIZE + 1, Number.NaN]) {
			expect(() => ix.withBlocks(n)).toThrow("block size");
		}
		expect(ix.withBlocks(4).withBlocks(0).blockSize).toBe(0);
	});

	test("search still validates limit and query", () => {
		const ix = FlatWordIndex.build(["cat", "dog"], { order: "hilbert" });
		for (const n of [0, -1, 1.5, MAX_RESULTS + 1]) {
			expect(() => ix.nearest("cat", n)).toThrow("limit");
		}
		expect(() => ix.nearest("", 1)).toThrow("1-24");
		expect(() => ix.nearest("😀", 1)).toThrow("not on the language plane");
	});
});

describe("hilbert + blocks give exactly the linear scan's results", () => {
	test("random Latin words, random queries, limits 1 / 10 / 1000", () => {
		const words = randomWords(3000, LATIN, 2);
		const queries = [
			...randomWords(40, LATIN, 3),
			...randomWords(10, [..."abcxyzqw"], 4),
			"x".repeat(24),
			"a",
		];
		expectSameAsLinear(words, queries, [1, 10, 1000]);
	});

	test("mixed scripts (alphabet over 32), queries with unseen letters", () => {
		const words = randomWords(1500, MIXED, 5);
		const queries = [
			...randomWords(25, MIXED, 6),
			"ωψ",
			"кот",
			"漢字",
			"ñandú",
		];
		expectSameAsLinear(words, queries, [1, 10, 1000]);
	});

	test("many exact ties: a 3-letter alphabet", () => {
		const words = randomWords(600, [..."abc"], 7);
		expectSameAsLinear(words, randomWords(20, [..."abcd"], 8), [1, 10, 1000]);
	});

	test("all words the same length", () => {
		const words = randomWords(800, LATIN, 9, () => 5);
		expectSameAsLinear(words, randomWords(15, LATIN, 10), [1, 10, 1000]);
	});

	test("max-length words", () => {
		const words = randomWords(300, LATIN, 11, () => 24);
		expectSameAsLinear(
			words,
			[...randomWords(10, LATIN, 12, () => 24), "a", "abc"],
			[1, 10, 1000],
		);
	});

	test("a single word", () => {
		expectSameAsLinear(["solo"], ["solo", "x", "sol"], [1, 10, 1000]);
	});

	test("limit larger than the index returns every word, in full order", () => {
		const words = randomWords(50, LATIN, 13);
		const ix = FlatWordIndex.build(words, { order: "hilbert", blockSize: 4 });
		const got = ix.search("cat", MAX_RESULTS);
		expect(got.matches).toHaveLength(50);
		expect(got.skipped).toBe(0);
		expect(got.matches).toEqual(
			FlatWordIndex.build(words).nearest("cat", 1000),
		);
	});

	test("blocks actually skip work on clustered words", () => {
		const words = randomWords(5000, LATIN, 14);
		const ix = FlatWordIndex.build(words, { order: "hilbert", blockSize: 32 });
		let skipped = 0;
		for (const q of randomWords(20, LATIN, 15)) {
			skipped += ix.search(q, 1).skipped;
		}
		expect(skipped).toBeGreaterThan(0);
	});

	test("a sealed hilbert index keeps its order; blocks rebuild on open", () => {
		const words = randomWords(400, LATIN, 16);
		const ix = FlatWordIndex.build(words, { order: "hilbert", blockSize: 16 });
		const sealer = new SealedIndexFile(
			new SurfaceCipher(new Uint8Array(32).fill(3)),
		);
		const file = sealer.seal(ix, "en", new Uint8Array(NONCE_BYTES).fill(1));
		const plainFile = sealer.seal(
			FlatWordIndex.build(words),
			"en",
			new Uint8Array(NONCE_BYTES).fill(1),
		);
		expect(file.length).toBe(plainFile.length); // order never changes the size
		const opened = sealer.open(file).index;
		expect(allWords(opened)).toEqual(allWords(ix));
		expect(opened.blockSize).toBe(0);
		const reblocked = opened.withBlocks(16);
		for (const q of ["cat", "zebra", "q"]) {
			expect(reblocked.nearest(q, 10)).toEqual(ix.nearest(q, 10));
		}
	});
});

describe("BlockBounds", () => {
	/** Raw chars/offsets of words over a given alphabet. */
	function layout(alphabet: PlaneAlphabet, words: string[]) {
		const pos = words.map((w) =>
			Uint8Array.from([...w], (ch) =>
				alphabet.index(ch.codePointAt(0) as number),
			),
		);
		const offsets = new Uint32Array(pos.length + 1);
		const chars = new Uint8Array(pos.reduce((n, p) => n + p.length, 0));
		pos.forEach((p, i) => {
			chars.set(p, offsets[i] as number);
			offsets[i + 1] = (offsets[i] as number) + p.length;
		});
		return { pos, chars, offsets };
	}

	test.each([
		["Latin, block 8", LATIN, 8],
		["Latin, block 1", LATIN, 1],
		["mixed, block 33", MIXED, 33],
	] as const)("bound >= best score in every block (%s)", (_, letters, bs) => {
		const words = randomWords(700, letters, 17);
		const cps = words.map((w) => [...w].map((c) => c.codePointAt(0) as number));
		const alphabet = PlaneAlphabet.of(cps);
		const { pos, chars, offsets } = layout(alphabet, words);
		const bb = BlockBounds.build(chars, offsets, alphabet.size, bs);
		expect(bb.count).toBe(Math.ceil(words.length / bs));
		for (const q of randomWords(25, [...letters, "ж", "ω"], 18)) {
			const qcp = [...q].map((c) => c.codePointAt(0) as number);
			const bounds = bb.bounds(alphabet.queryRows(qcp), qcp.length);
			expect(bounds).toHaveLength(bb.count);
			for (let b = 0; b < bb.count; b++) {
				const block = FlatWordIndex.fromPositions(
					alphabet,
					pos.slice(b * bs, (b + 1) * bs),
				);
				const best = block.nearest(q, 1)[0]?.score;
				if (best === undefined) throw new Error("empty block");
				// <= 0: the bound is at least as good as the true best.
				expect(compareScores(bounds[b] as never, best)).toBeLessThanOrEqual(0);
			}
		}
	});

	test("a block of one word: the bound is that word's exact score", () => {
		const words = ["cat", "dog", "abcdefghijklmnopqrstuvwx"];
		const alphabet = PlaneAlphabet.of(
			words.map((w) => [...w].map((c) => c.codePointAt(0) as number)),
		);
		const { pos, chars, offsets } = layout(alphabet, words);
		const bb = BlockBounds.build(chars, offsets, alphabet.size, 1);
		const q = [..."cot"].map((c) => c.codePointAt(0) as number);
		const bounds = bb.bounds(alphabet.queryRows(q), q.length);
		words.forEach((w, i) => {
			const exact = FlatWordIndex.fromPositions(alphabet, [
				pos[i] as Uint8Array,
			]).nearest("cot", 1)[0]?.score;
			expect(bounds[i]).toEqual(exact as never);
			expect(w.length).toBe(exact?.len as number);
		});
	});

	test.each([0, -1, 1.5, MAX_BLOCK_SIZE + 1])("refuses block size %p", (n) => {
		expect(() =>
			BlockBounds.build(Uint8Array.of(0), Uint32Array.of(0, 1), 1, n),
		).toThrow("block size");
	});
});
