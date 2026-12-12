import { ValidationError } from "../../domain/validation.ts";
import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import { compareScores, nonnegSqrt2, type Score } from "./FlatScore.ts";

export const MAX_BLOCK_SIZE = 65_536;

/**
 * Exact rank of every per-character kernel byte v = m·16 + a by its real
 * value 2m + a·√2 (the character's share of the cosine numerator). √2 is
 * irrational, so different (m, a) pairs never tie: the order is strict.
 * PAIR_OF_RANK is the inverse.
 */
const PAIR_RANK = new Uint8Array(256);
const PAIR_OF_RANK = new Uint8Array(256);
{
	const pairs = Array.from({ length: 256 }, (_, v) => v);
	// x before y when 2m_x + a_x·√2 < 2m_y + a_y·√2, decided exactly.
	pairs.sort((x, y) => {
		if (x === y) return 0;
		const ge = nonnegSqrt2(2 * ((x >> 4) - (y >> 4)), (x & 15) - (y & 15));
		return ge ? 1 : -1;
	});
	pairs.forEach((v, r) => {
		PAIR_RANK[v] = r;
		PAIR_OF_RANK[r] = v;
	});
}

/**
 * Per-block summaries of a flat index, for skipping blocks during search.
 *
 * The words are cut into blocks of `blockSize` consecutive words. For each
 * block we keep, for every character position k (0-23), the set of alphabet
 * characters that appear at k in some word of the block (a bitset), and the
 * set of word lengths in the block.
 *
 * Why the bound is sound. A word w of length L scores, against a query of
 * length q, M = Σ m_k and A = Σ a_k over k < n = min(L, q), where (m_k, a_k)
 * is the kernel of the query's k-th character against w's k-th character
 * c_k. Its value is (2M + A·√2) / √L (times a constant that is the same for
 * every word). Since c_k is in the block's set S_k:
 *     2m_k + a_k·√2 <= max over c in S_k of (2m(c) + a(c)·√2) =: 2m*_k + a*_k·√2
 * (the max is picked exactly with PAIR_RANK, no floats). Summing over
 * k < n:  2M + A·√2 <= 2M*_n + A*_n·√2  with M*_n = Σ m*_k, A*_n = Σ a*_k.
 * Both sides are >= 0 and share the length L, so the score
 * B_L = {m: M*_n, a: A*_n, len: L} is at least as good as w's score under
 * compareScores. The block's bound is the best B_L over the lengths L that
 * occur in it, so no word of the block can beat it. If that bound is
 * strictly worse than the k-th best score found so far, every word of the
 * block is strictly worse too, so the linear scan would reject each one:
 * skipping the block cannot change the result.
 */
export class BlockBounds {
	private constructor(
		readonly blockSize: number,
		readonly count: number,
		private readonly alphabetSize: number,
		/** 32-bit words per position bitset. */
		private readonly stride: number,
		/** Block b, position k: sets[(b·24 + k)·stride ...]. */
		private readonly sets: Uint32Array,
		/** Bit L-1 set when the block holds a word of length L. */
		private readonly lengths: Uint32Array,
	) {}

	static build(
		chars: Uint8Array,
		offsets: Uint32Array,
		alphabetSize: number,
		blockSize: number,
	): BlockBounds {
		if (
			!Number.isInteger(blockSize) ||
			blockSize < 1 ||
			blockSize > MAX_BLOCK_SIZE
		) {
			throw new ValidationError(
				`block size must be an integer in 1-${MAX_BLOCK_SIZE}`,
			);
		}
		const words = offsets.length - 1;
		const count = Math.ceil(words / blockSize);
		const stride = Math.ceil(alphabetSize / 32);
		const sets = new Uint32Array(count * MAX_WORD_LENGTH * stride);
		const lengths = new Uint32Array(count);
		for (let i = 0; i < words; i++) {
			const b = Math.floor(i / blockSize);
			const start = offsets[i] as number;
			const len = (offsets[i + 1] as number) - start;
			lengths[b] = (lengths[b] as number) | (1 << (len - 1));
			for (let k = 0; k < len; k++) {
				const c = chars[start + k] as number;
				const at = (b * MAX_WORD_LENGTH + k) * stride + (c >>> 5);
				sets[at] = (sets[at] as number) | (1 << (c & 31));
			}
		}
		return new BlockBounds(
			blockSize,
			count,
			alphabetSize,
			stride,
			sets,
			lengths,
		);
	}

	/** Bytes held by the summaries. */
	get byteSize(): number {
		return this.sets.byteLength + this.lengths.byteLength;
	}

	/**
	 * For every block, a score no word in it can beat (see the class note).
	 * `rows` are the query's kernel rows (PlaneAlphabet.queryRows).
	 */
	bounds(rows: Uint8Array, queryLen: number): Score[] {
		const size = this.alphabetSize;
		const ranks = new Uint8Array(rows.length);
		for (let i = 0; i < rows.length; i++) {
			ranks[i] = PAIR_RANK[rows[i] as number] as number;
		}
		const out = new Array<Score>(this.count);
		const prefM = new Uint16Array(MAX_WORD_LENGTH + 1);
		const prefA = new Uint16Array(MAX_WORD_LENGTH + 1);
		for (let b = 0; b < this.count; b++) {
			const lengths = this.lengths[b] as number;
			const maxLen = 32 - Math.clz32(lengths);
			const n = Math.min(maxLen, queryLen);
			for (let k = 0; k < n; k++) {
				let best = 0;
				const row = k * size;
				const base = (b * MAX_WORD_LENGTH + k) * this.stride;
				for (let w = 0; w < this.stride; w++) {
					let bits = this.sets[base + w] as number;
					while (bits !== 0) {
						const low = bits & -bits;
						const c = (w << 5) + 31 - Math.clz32(low);
						const r = ranks[row + c] as number;
						if (r > best) best = r;
						bits ^= low;
					}
				}
				const v = PAIR_OF_RANK[best] as number;
				prefM[k + 1] = (prefM[k] as number) + (v >> 4);
				prefA[k + 1] = (prefA[k] as number) + (v & 15);
			}
			let top: Score | null = null;
			for (let l = lengths; l !== 0; l &= l - 1) {
				const len = 32 - Math.clz32(l & -l);
				const m = Math.min(len, queryLen);
				const s = { m: prefM[m] as number, a: prefA[m] as number, len };
				if (top === null || compareScores(s, top) < 0) top = s;
			}
			out[b] = top as Score;
		}
		return out;
	}
}
