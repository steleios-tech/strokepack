/** For each letter of an index, a number whose bit i says it is the query's letter i. */
export function queryMasks(
	query: readonly number[],
	letters: ArrayLike<number>,
): Uint32Array {
	const positions = new Map<number, number>();
	query.forEach((c, i) => {
		positions.set(c, (positions.get(c) ?? 0) | (1 << i));
	});
	return Uint32Array.from(letters, (c) => positions.get(c) ?? 0);
}

/** A mistake, in units that leave room for 24 wrong letters below it. */
const MISTAKE = 32;

/**
 * The fewest wrong letters among all the ways to explain a word with the
 * fewest mistakes. "begining" for "beginning" has one mistake and no wrong
 * letter: people drop, double and swap letters more than they replace them.
 */
export function wrongLetters(
	masks: Uint32Array,
	queryLength: number,
	letters: Uint16Array,
): number {
	const size = queryLength + 1;
	let before = new Uint16Array(size);
	let previous = Uint16Array.from({ length: size }, (_, i) => i * MISTAKE);
	let row = new Uint16Array(size);
	let last = 0;
	for (let k = 0; k < letters.length; k++) {
		const equal = masks[letters[k] as number] as number;
		row[0] = (k + 1) * MISTAKE;
		for (let i = 1; i < size; i++) {
			const bit = 1 << (i - 1);
			let best = Math.min(
				(previous[i - 1] as number) + ((equal & bit) !== 0 ? 0 : MISTAKE + 1),
				(previous[i] as number) + MISTAKE,
				(row[i - 1] as number) + MISTAKE,
			);
			if (i > 1 && k > 0 && (equal & (bit >> 1)) !== 0 && (last & bit) !== 0) {
				best = Math.min(best, (before[i - 2] as number) + MISTAKE);
			}
			row[i] = best;
		}
		[before, previous, row] = [previous, row, before];
		last = equal;
	}
	return (previous[queryLength] as number) % MISTAKE;
}
