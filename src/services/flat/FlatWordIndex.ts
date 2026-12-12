import { ValidationError } from "../../domain/validation.ts";
import { MAX_WORD_LENGTH, validateWord } from "../WordEmbeddingService.ts";
import { BlockBounds } from "./BlockBounds.ts";
import { angleOf, compareScores, cosine, type Score } from "./FlatScore.ts";
import { HilbertOrder } from "./HilbertOrder.ts";
import { PlaneAlphabet } from "./PlaneAlphabet.ts";

export const MAX_INDEX_WORDS = 5_000_000;
export const MAX_RESULTS = 1_000;
/** Block size used with `order: "hilbert"` unless another is given. */
export const DEFAULT_BLOCK_SIZE = 256;

/**
 * "insertion": words stay in the order given (the default).
 * "hilbert": words are sorted along a Hilbert curve (HilbertOrder), so
 * words that score alike are stored side by side.
 */
export type WordOrder = "insertion" | "hilbert";
export const WORD_ORDERS: readonly WordOrder[] = ["insertion", "hilbert"];

export interface BuildOptions {
	readonly order?: WordOrder;
	/**
	 * Words per block for block skipping in `nearest` (0 = none, a plain
	 * linear scan). Default: 0 for "insertion", DEFAULT_BLOCK_SIZE for
	 * "hilbert". Results are identical either way; only speed changes.
	 */
	readonly blockSize?: number;
}

/** A search's results plus how much work it took. */
export interface SearchResult {
	readonly matches: Match[];
	/** Words whose exact score was computed. */
	readonly scored: number;
	/** Words skipped because their block's bound could not make the top k. */
	readonly skipped: number;
}

function checkOptions(options: unknown): {
	order: WordOrder;
	blockSize: number;
} {
	if (options === undefined) return { order: "insertion", blockSize: 0 };
	if (
		typeof options !== "object" ||
		options === null ||
		Array.isArray(options)
	) {
		throw new ValidationError("build options must be an object");
	}
	const { order = "insertion", blockSize } = options as Record<string, unknown>;
	if (!WORD_ORDERS.includes(order as WordOrder)) {
		throw new ValidationError(`order must be one of ${WORD_ORDERS.join(", ")}`);
	}
	const size =
		blockSize === undefined
			? order === "hilbert"
				? DEFAULT_BLOCK_SIZE
				: 0
			: blockSize;
	checkBlockSize(size);
	return { order: order as WordOrder, blockSize: size as number };
}

function checkBlockSize(size: unknown): void {
	if (size === 0) return;
	// BlockBounds checks the upper limit and the type in detail.
	if (typeof size !== "number" || !Number.isInteger(size) || size < 0) {
		throw new ValidationError("block size must be a non-negative integer");
	}
}

export interface Match {
	readonly word: string;
	readonly score: Score;
	/** For display only; the order comes from exact integer comparison. */
	readonly cosine: number;
	readonly angle: number;
}

const codePointsOf = (word: string): number[] =>
	[...validateWord(word)].map((ch) => ch.codePointAt(0) as number);

/**
 * Words flattened onto one language plane: each word is its characters'
 * alphabet positions, one byte each, in one contiguous buffer. Nothing else
 * is stored: the text, the strokes and the 936-number vector can all be
 * rebuilt from these bytes. Similarity is exact (see FlatScore).
 */
export class FlatWordIndex {
	private constructor(
		readonly alphabet: PlaneAlphabet,
		/** Alphabet positions of every word, back to back. */
		private readonly chars: Uint8Array,
		/** Word i is chars[offsets[i]] .. chars[offsets[i + 1]]. */
		private readonly offsets: Uint32Array,
		/** Per-block bounds for skipping, or null for a plain linear scan. */
		private readonly blocks: BlockBounds | null = null,
	) {}

	/**
	 * Builds an index; duplicate words are kept once, first position wins.
	 * Options pick the storage order and block skipping (see BuildOptions);
	 * neither changes what `nearest` returns.
	 */
	static build(words: Iterable<string>, options?: BuildOptions): FlatWordIndex {
		const { order, blockSize } = checkOptions(options);
		const unique: number[][] = [];
		const seen = new Set<string>();
		for (const w of words) {
			const cps = codePointsOf(w);
			if (seen.has(w)) continue;
			seen.add(w);
			unique.push(cps);
			if (unique.length > MAX_INDEX_WORDS) {
				throw new ValidationError(
					`an index holds at most ${MAX_INDEX_WORDS} words`,
				);
			}
		}
		if (unique.length === 0) {
			throw new ValidationError("an index needs at least one word");
		}
		const index = FlatWordIndex.fromCodePoints(
			PlaneAlphabet.of(unique),
			unique,
		);
		const ordered = order === "hilbert" ? index.reordered("hilbert") : index;
		return blockSize > 0 ? ordered.withBlocks(blockSize) : ordered;
	}

	/**
	 * The same words stored in another order (blocks, if any, are rebuilt at
	 * the same size). "insertion" keeps the current order.
	 */
	reordered(order: WordOrder): FlatWordIndex {
		if (!WORD_ORDERS.includes(order)) {
			throw new ValidationError(
				`order must be one of ${WORD_ORDERS.join(", ")}`,
			);
		}
		if (order === "insertion") return this;
		const words = Array.from({ length: this.size }, (_, i) =>
			this.positions(i),
		);
		const perm = new HilbertOrder(this.alphabet.size).permutation(words);
		const chars = new Uint8Array(this.chars.length);
		const offsets = new Uint32Array(this.offsets.length);
		let at = 0;
		perm.forEach((from, j) => {
			const w = words[from] as Uint8Array;
			chars.set(w, at);
			at += w.length;
			offsets[j + 1] = at;
		});
		const index = new FlatWordIndex(this.alphabet, chars, offsets);
		return this.blocks ? index.withBlocks(this.blocks.blockSize) : index;
	}

	/**
	 * The same index with per-block bounds (0 = none). Use after opening a
	 * sealed file written in Hilbert order: the file keeps the word order,
	 * the bounds are rebuilt from it.
	 */
	withBlocks(blockSize: number): FlatWordIndex {
		checkBlockSize(blockSize);
		return new FlatWordIndex(
			this.alphabet,
			this.chars,
			this.offsets,
			blockSize === 0
				? null
				: BlockBounds.build(
						this.chars,
						this.offsets,
						this.alphabet.size,
						blockSize,
					),
		);
	}

	/** Words per block, or 0 when `nearest` is a plain linear scan. */
	get blockSize(): number {
		return this.blocks?.blockSize ?? 0;
	}

	/** Bytes held by the block bounds (0 without blocks). */
	get blockBytes(): number {
		return this.blocks?.byteSize ?? 0;
	}

	/** Builds from words already checked against `alphabet` (positions or code points). */
	static fromPositions(
		alphabet: PlaneAlphabet,
		words: readonly Uint8Array[],
	): FlatWordIndex {
		if (words.length === 0 || words.length > MAX_INDEX_WORDS) {
			throw new ValidationError(`an index holds 1-${MAX_INDEX_WORDS} words`);
		}
		const total = words.reduce((n, w) => n + w.length, 0);
		const chars = new Uint8Array(total);
		const offsets = new Uint32Array(words.length + 1);
		let at = 0;
		words.forEach((w, i) => {
			if (w.length < 1 || w.length > MAX_WORD_LENGTH) {
				throw new ValidationError(
					`word ${i} must be 1-${MAX_WORD_LENGTH} characters long`,
				);
			}
			for (const p of w) {
				if (p >= alphabet.size) {
					throw new ValidationError(
						`word ${i} uses alphabet position ${p}, beyond ${alphabet.size - 1}`,
					);
				}
			}
			chars.set(w, at);
			at += w.length;
			offsets[i + 1] = at;
		});
		const index = new FlatWordIndex(alphabet, chars, offsets);
		const seen = new Set<string>();
		for (let i = 0; i < index.size; i++) {
			const w = index.word(i);
			if (seen.has(w)) throw new ValidationError(`word ${i} is a repeat`);
			seen.add(w);
		}
		return index;
	}

	private static fromCodePoints(
		alphabet: PlaneAlphabet,
		words: readonly number[][],
	): FlatWordIndex {
		return FlatWordIndex.fromPositions(
			alphabet,
			words.map((cps) => Uint8Array.from(cps, (cp) => alphabet.index(cp))),
		);
	}

	get size(): number {
		return this.offsets.length - 1;
	}

	/** Bytes held for the words themselves (positions + offsets). */
	get byteSize(): number {
		return this.chars.byteLength + this.offsets.byteLength;
	}

	/** Bytes of the word positions alone (what a sealed file stores). */
	get charBytes(): number {
		return this.chars.byteLength;
	}

	/** Alphabet positions of word i (a view, not a copy). */
	positions(i: number): Uint8Array {
		if (!Number.isInteger(i) || i < 0 || i >= this.size) {
			throw new ValidationError(`word ${i} is out of range`);
		}
		return this.chars.subarray(
			this.offsets[i] as number,
			this.offsets[i + 1] as number,
		);
	}

	word(i: number): string {
		let s = "";
		for (const p of this.positions(i)) {
			s += String.fromCodePoint(this.alphabet.codePoint(p));
		}
		return s;
	}

	/** Exact score of word i against a query (from `queryRows`). */
	private score(rows: Uint8Array, queryLen: number, i: number): Score {
		const start = this.offsets[i] as number;
		const len = (this.offsets[i + 1] as number) - start;
		const n = Math.min(len, queryLen);
		const size = this.alphabet.size;
		let m = 0;
		let a = 0;
		for (let k = 0; k < n; k++) {
			const v = rows[k * size + (this.chars[start + k] as number)] as number;
			m += v >> 4;
			a += v & 15;
		}
		return { m, a, len };
	}

	/**
	 * The `limit` words most similar to `query`, most similar first; exact
	 * ties are broken by code point order, so the result is fully determined.
	 */
	nearest(query: string, limit = 10): Match[] {
		return this.search(query, limit).matches;
	}

	/**
	 * `nearest` plus work counters. With blocks, blocks are visited best
	 * bound first and a block is skipped when its bound is strictly worse
	 * than the current k-th best (BlockBounds explains why that is sound).
	 * The visiting order only affects speed: the k best under a total order
	 * (score, then code point order) are the same whatever order the words
	 * are offered in, and every skipped word would have been rejected.
	 */
	search(query: string, limit = 10): SearchResult {
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_RESULTS) {
			throw new ValidationError(`limit must be an integer in 1-${MAX_RESULTS}`);
		}
		const q = codePointsOf(query);
		const rows = this.alphabet.queryRows(q);
		const top = new TopK<{ i: number; s: Score }>(limit, (x, y) => {
			const c = compareScores(x.s, y.s);
			return c !== 0 ? c : this.compareWords(x.i, y.i);
		});
		let scored = this.size;
		if (this.blocks === null) {
			// The plain scan, written out: the hot loop of the default index.
			for (let i = 0; i < this.size; i++) {
				const s = this.score(rows, q.length, i);
				if (top.full && compareScores(s, top.worst.s) > 0) continue;
				top.offer({ i, s });
			}
		} else {
			const { blockSize, count } = this.blocks;
			const bounds = this.blocks.bounds(rows, q.length);
			// Visit order by a float estimate: speed only. Soundness rests on
			// the exact check below, made for every block.
			const est = bounds.map(
				(b) => (2 * b.m + b.a * Math.SQRT2) / Math.sqrt(b.len),
			);
			const visit = Uint32Array.from({ length: count }, (_, b) => b).sort(
				(x, y) => (est[y] as number) - (est[x] as number) || x - y,
			);
			for (const b of visit) {
				const end = Math.min(this.size, (b + 1) * blockSize);
				if (top.full && compareScores(bounds[b] as Score, top.worst.s) > 0) {
					scored -= end - b * blockSize;
					continue;
				}
				for (let i = b * blockSize; i < end; i++) {
					const s = this.score(rows, q.length, i);
					if (top.full && compareScores(s, top.worst.s) > 0) continue;
					top.offer({ i, s });
				}
			}
		}
		const matches = top.sorted().map(({ i, s }) => ({
			word: this.word(i),
			score: s,
			cosine: cosine(s, q.length),
			angle: angleOf(s, q.length),
		}));
		return { matches, scored, skipped: this.size - scored };
	}

	/**
	 * Code point order of two words. The alphabet is sorted by code point,
	 * so comparing alphabet positions is the same and needs no text.
	 */
	private compareWords(i: number, j: number): number {
		const a = this.positions(i);
		const b = this.positions(j);
		const n = Math.min(a.length, b.length);
		for (let k = 0; k < n; k++) {
			const d = (a[k] as number) - (b[k] as number);
			if (d !== 0) return d < 0 ? -1 : 1;
		}
		return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
	}

	/** Great-circle angle between a word and any other word on the plane. */
	static angle(a: string, b: string): number {
		const qa = codePointsOf(a);
		const qb = codePointsOf(b);
		const alphabet = new PlaneAlphabet([...new Set(qb)].sort((x, y) => x - y));
		const one = FlatWordIndex.fromCodePoints(alphabet, [qb]);
		return angleOf(one.score(alphabet.queryRows(qa), qa.length, 0), qa.length);
	}
}

/** Keeps the best k items under `cmp` (negative = better) with a heap. */
class TopK<T> {
	/** Max-heap on "worse": the root is the worst kept item. */
	private readonly heap: T[] = [];

	constructor(
		private readonly k: number,
		private readonly cmp: (a: T, b: T) => number,
	) {}

	get full(): boolean {
		return this.heap.length === this.k;
	}

	get worst(): T {
		return this.heap[0] as T;
	}

	offer(item: T): void {
		if (!this.full) {
			this.heap.push(item);
			this.up(this.heap.length - 1);
		} else if (this.cmp(item, this.worst) < 0) {
			this.heap[0] = item;
			this.down(0);
		}
	}

	sorted(): T[] {
		return [...this.heap].sort(this.cmp);
	}

	private worse(i: number, j: number): boolean {
		return this.cmp(this.heap[i] as T, this.heap[j] as T) > 0;
	}

	private swap(i: number, j: number): void {
		const t = this.heap[i] as T;
		this.heap[i] = this.heap[j] as T;
		this.heap[j] = t;
	}

	private up(i: number): void {
		while (i > 0) {
			const p = (i - 1) >> 1;
			if (!this.worse(i, p)) return;
			this.swap(i, p);
			i = p;
		}
	}

	private down(i: number): void {
		for (;;) {
			const l = 2 * i + 1;
			const r = l + 1;
			let w = i;
			if (l < this.heap.length && this.worse(l, w)) w = l;
			if (r < this.heap.length && this.worse(r, w)) w = r;
			if (w === i) return;
			this.swap(i, w);
			i = w;
		}
	}
}
