import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";

/** Set bits of a 32-bit number. */
function bitCount(x: number): number {
	let n = x - ((x >>> 1) & 0x55555555);
	n = (n & 0x33333333) + ((n >>> 2) & 0x33333333);
	return Math.imul((n + (n >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24;
}

/**
 * The words in letter order, with the number of letters each one shares with
 * the word before it. That is a letter tree without any nodes: words that
 * start alike are next to each other, so the mistakes in a shared start are
 * counted once, and a start that already has too many rules out all its words.
 */
export class LetterTree {
	private constructor(
		private readonly chars: Uint16Array,
		private readonly offsets: Uint32Array,
		private readonly order: Uint32Array,
		private readonly shared: Uint8Array,
	) {}

	static build(
		chars: Uint16Array,
		offsets: Uint32Array,
		alphabetSize: number,
	): LetterTree {
		const order = letterOrder(chars, offsets, alphabetSize);
		const shared = new Uint8Array(order.length);
		for (let i = 1; i < order.length; i++) {
			const [p, q] = [order[i - 1] as number, order[i] as number];
			const a = offsets[p] as number;
			const b = offsets[q] as number;
			const n = Math.min(
				(offsets[p + 1] as number) - a,
				(offsets[q + 1] as number) - b,
			);
			let k = 0;
			while (k < n && chars[a + k] === chars[b + k]) k++;
			shared[i] = k;
		}
		return new LetterTree(chars, offsets, order, shared);
	}

	get byteSize(): number {
		return this.order.byteLength + this.shared.byteLength;
	}

	/**
	 * Calls `found` for every word with at most `limit` mistakes against the
	 * query: letters missing, extra or wrong, or two neighbours swapped and not
	 * changed again ("optimal string alignment").
	 *
	 * Bit i of each number stands for the query's letter i, so one step handles
	 * the whole query (Hyyrö, "A bit-vector algorithm for computing Levenshtein
	 * and Damerau edit distances", 2003). `masks[c]` has bit i set when letter c
	 * is the query's letter i. Returns how many letters it looked at.
	 */
	within(
		masks: Uint32Array,
		queryLength: number,
		limit: number,
		found: (word: number, mistakes: number) => void,
	): number {
		const { chars, offsets, order, shared } = this;
		const last = 1 << (queryLength - 1);
		// The state after each letter of the current word, from 0 letters.
		const ups = new Int32Array(MAX_WORD_LENGTH + 1);
		const downs = new Int32Array(MAX_WORD_LENGTH + 1);
		const sames = new Int32Array(MAX_WORD_LENGTH + 1);
		const equals = new Int32Array(MAX_WORD_LENGTH + 1);
		const counts = new Int32Array(MAX_WORD_LENGTH + 1);
		ups[0] = -1;
		counts[0] = queryLength;
		let steps = 0;
		let i = 0;
		while (i < order.length) {
			const word = order[i] as number;
			const start = offsets[word] as number;
			const length = (offsets[word + 1] as number) - start;
			let k = shared[i] as number;
			let up = ups[k] as number; // the count rises from query letter i - 1 to i
			let down = downs[k] as number; // it falls
			let same = sames[k] as number; // it is as it was one letter back in both
			let previous = equals[k] as number;
			let mistakes = counts[k] as number;
			let alive = true;
			while (k < length) {
				const equal = masks[chars[start + k] as number] as number;
				const swapped = ((~same & equal) << 1) & previous;
				same = (((equal & up) + up) ^ up) | equal | down | swapped;
				let rise = down | ~(same | up);
				let fall = same & up;
				if ((rise & last) !== 0) mistakes++;
				else if ((fall & last) !== 0) mistakes--;
				rise = (rise << 1) | 1;
				fall <<= 1;
				up = fall | ~(same | rise);
				down = rise & same;
				previous = equal;
				k++;
				steps++;
				ups[k] = up;
				downs[k] = down;
				sames[k] = same;
				equals[k] = previous;
				counts[k] = mistakes;
				if (!canStay(up, down, k, queryLength, limit)) {
					alive = false;
					break;
				}
			}
			i++;
			if (alive) {
				if (mistakes <= limit) found(word, mistakes);
			} else {
				// Every word that shares these k letters has too many mistakes.
				while (i < order.length && (shared[i] as number) >= k) i++;
			}
		}
		return steps;
	}
}

/**
 * Whether some start of the query is within `limit` mistakes of the k letters
 * read so far. If none is, no longer word can be either: the least count never
 * falls as letters are added. Only starts of about k letters can qualify.
 */
function canStay(
	up: number,
	down: number,
	k: number,
	queryLength: number,
	limit: number,
): boolean {
	if (k <= limit) return true; // against no letters at all
	let at = k - limit;
	if (at > queryLength) return false;
	const below = -1 >>> (32 - at);
	let count = k + bitCount(up & below) - bitCount(down & below);
	const end = Math.min(queryLength, k + limit);
	while (count > limit) {
		if (at === end) return false;
		count += ((up >>> at) & 1) - ((down >>> at) & 1);
		at++;
	}
	return true;
}

/**
 * Word numbers in letter order, a shorter word before its longer ones. Sorts
 * by each position from the last to the first, so the work is one move per
 * letter; words that end before a position join when it is their last letter.
 */
function letterOrder(
	chars: Uint16Array,
	offsets: Uint32Array,
	alphabetSize: number,
): Uint32Array {
	const words = offsets.length - 1;
	const byLength: number[][] = Array.from(
		{ length: MAX_WORD_LENGTH + 1 },
		() => [],
	);
	for (let i = 0; i < words; i++) {
		const length = (offsets[i + 1] as number) - (offsets[i] as number);
		(byLength[length] as number[]).push(i);
	}
	let order = new Uint32Array(words);
	let next = new Uint32Array(words);
	let size = 0;
	const at = new Uint32Array(alphabetSize + 1);
	for (let k = MAX_WORD_LENGTH - 1; k >= 0; k--) {
		// Words ending here come before the longer ones that share their letters.
		const ending = byLength[k + 1] as number[];
		next.set(ending);
		next.set(order.subarray(0, size), ending.length);
		[order, next] = [next, order];
		size += ending.length;
		at.fill(0);
		for (let j = 0; j < size; j++) {
			const c = chars[(offsets[order[j] as number] as number) + k] as number;
			at[c + 1] = (at[c + 1] as number) + 1;
		}
		for (let c = 0; c < alphabetSize; c++) {
			at[c + 1] = (at[c + 1] as number) + (at[c] as number);
		}
		for (let j = 0; j < size; j++) {
			const word = order[j] as number;
			const c = chars[(offsets[word] as number) + k] as number;
			next[at[c] as number] = word;
			at[c] = (at[c] as number) + 1;
		}
		[order, next] = [next, order];
	}
	return order;
}
