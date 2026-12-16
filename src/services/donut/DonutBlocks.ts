import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import {
	compareTotals,
	PAIR_RANKS,
	pairRank,
	realValue,
	totalOfRank,
} from "./DonutKernel.ts";

/** Words per block. */
export const BLOCK_SIZE = 256;

/**
 * The words in runs of BLOCK_SIZE, and for each run the characters that occur
 * at each position and the lengths that occur. That gives a score no word of
 * the block can beat, so a search can skip a block that cannot reach the
 * results. Skipping never changes them (formal/Formal/DonutBlocks.lean:
 * skip_exact).
 */
export class DonutBlocks {
	private constructor(
		readonly count: number,
		/** Distinct characters of block b at position k, from starts[b * 24 + k]. */
		private readonly members: Uint16Array,
		private readonly starts: Uint32Array,
		/** Bit L - 1 is set when the block has a word of length L. */
		private readonly lengths: Uint32Array,
	) {}

	/** `members` never holds more than one entry per character of the words. */
	static build(
		chars: Uint16Array,
		offsets: Uint32Array,
		alphabetSize: number,
	): DonutBlocks {
		const words = offsets.length - 1;
		const count = Math.ceil(words / BLOCK_SIZE);
		const members = new Uint16Array(chars.length);
		const starts = new Uint32Array(count * MAX_WORD_LENGTH + 1);
		const lengths = new Uint32Array(count);
		/** The last list each character was added to, counted from 1. */
		const addedTo = new Uint32Array(alphabetSize);
		let size = 0;
		for (let b = 0; b < count; b++) {
			const first = b * BLOCK_SIZE;
			const end = Math.min(first + BLOCK_SIZE, words);
			for (let i = first; i < end; i++) {
				const len = (offsets[i + 1] as number) - (offsets[i] as number);
				lengths[b] = (lengths[b] as number) | (1 << (len - 1));
			}
			for (let k = 0; k < MAX_WORD_LENGTH; k++) {
				const list = b * MAX_WORD_LENGTH + k + 1;
				for (let i = first; i < end; i++) {
					const at = (offsets[i] as number) + k;
					if (at >= (offsets[i + 1] as number)) continue;
					const c = chars[at] as number;
					if (addedTo[c] === list) continue;
					addedTo[c] = list;
					members[size++] = c;
				}
				starts[list] = size;
			}
		}
		return new DonutBlocks(count, members.slice(0, size), starts, lengths);
	}

	get byteSize(): number {
		return (
			this.members.byteLength + this.starts.byteLength + this.lengths.byteLength
		);
	}

	/**
	 * For each block, a total and length at least as good as any of its words.
	 * `rows` holds the query's pair totals, one row of `width` per character.
	 */
	bounds(
		rows: Float64Array,
		width: number,
		queryLength: number,
	): { totals: Uint32Array; lens: Uint8Array; visit: Uint32Array } {
		const ranks = new Uint8Array(rows.length);
		for (let i = 0; i < rows.length; i++) {
			ranks[i] = pairRank(rows[i] as number);
		}
		const totals = new Uint32Array(this.count);
		const lens = new Uint8Array(this.count);
		const estimates = new Float64Array(this.count);
		const prefix = new Uint32Array(MAX_WORD_LENGTH + 1);
		for (let b = 0; b < this.count; b++) {
			const lengths = this.lengths[b] as number;
			const n = Math.min(32 - Math.clz32(lengths), queryLength);
			for (let k = 0; k < n; k++) {
				// The best pair at each position, as if one word had them all.
				const list = b * MAX_WORD_LENGTH + k;
				const end = this.starts[list + 1] as number;
				let best = 0;
				for (let j = this.starts[list] as number; j < end; j++) {
					const r = ranks[k * width + (this.members[j] as number)] as number;
					if (r > best) best = r;
					if (r === PAIR_RANKS - 1) break;
				}
				prefix[k + 1] = (prefix[k] as number) + totalOfRank(best);
			}
			for (let rest = lengths; rest !== 0; rest &= rest - 1) {
				const len = 32 - Math.clz32(rest & -rest);
				const total = prefix[Math.min(len, queryLength)] as number;
				const old = lens[b] as number;
				if (
					old === 0 ||
					compareTotals(total, len, totals[b] as number, old) < 0
				) {
					totals[b] = total;
					lens[b] = len;
				}
			}
			estimates[b] =
				realValue(totals[b] as number) / Math.sqrt(lens[b] as number);
		}
		// Best first, by a float estimate: that only affects speed, because
		// every block is still compared exactly before it is skipped.
		const visit = Uint32Array.from({ length: this.count }, (_, b) => b).sort(
			(x, y) => (estimates[y] as number) - (estimates[x] as number) || x - y,
		);
		return { totals, lens, visit };
	}
}
