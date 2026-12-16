import { HilbertCurve } from "../flat/HilbertCurve.ts";

/** Leading characters that place a word on the curve; its length is one more. */
const KEY_CHARACTERS = 5;
const KEY_BITS = 8;
/** Steps the characters are spread over. Measured: more steps skip fewer blocks. */
const CHARACTER_STEPS = 16;
const curve = new HilbertCurve(KEY_CHARACTERS + 1, KEY_BITS);

/**
 * The order that puts words with similar strokes side by side, along a Hilbert
 * curve: result[j] is the word to store at j. It only makes blocks easier to
 * skip, and never changes what a search returns.
 *
 * `codePoints` gives each alphabet position's character. Its plane is left
 * out, because planes do not affect scores.
 */
export function hilbertOrder(
	chars: Uint16Array,
	offsets: Uint32Array,
	codePoints: Uint32Array,
): Uint32Array {
	const coordinate = coordinatesOf(chars, codePoints);
	const words = offsets.length - 1;
	const keys = new Float64Array(words);
	const point = new Array<number>(KEY_CHARACTERS + 1);
	for (let i = 0; i < words; i++) {
		const start = offsets[i] as number;
		const length = (offsets[i + 1] as number) - start;
		for (let k = 0; k < KEY_CHARACTERS; k++) {
			point[k] =
				k < length ? (coordinate[chars[start + k] as number] as number) : 0;
		}
		point[KEY_CHARACTERS] = length * 10; // at most 240, so it fits KEY_BITS
		keys[i] = curve.index(point);
	}
	return Uint32Array.from({ length: words }, (_, i) => i).sort(
		(x, y) => (keys[x] as number) - (keys[y] as number) || x - y,
	);
}

/**
 * A coordinate from 1 to CHARACTER_STEPS for each alphabet position, in code point order,
 * which is stroke order. Characters get room by how often they are used, so a
 * few rare scripts cannot squeeze the common letters together.
 */
function coordinatesOf(
	chars: Uint16Array,
	codePoints: Uint32Array,
): Uint8Array {
	const uses = new Map<number, number>();
	for (const c of chars) {
		const cp = codePoints[c] as number;
		uses.set(cp, (uses.get(cp) ?? 0) + 1);
	}
	const of = new Map<number, number>();
	let before = 0;
	for (const cp of [...uses.keys()].sort((a, b) => a - b)) {
		const n = uses.get(cp) as number;
		of.set(
			cp,
			1 + Math.floor((CHARACTER_STEPS * (2 * before + n)) / (2 * chars.length)),
		);
		before += n;
	}
	return Uint8Array.from(codePoints, (cp) => of.get(cp) ?? 0);
}
