import { ValidationError } from "../../domain/validation.ts";
import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import { HilbertCurve } from "./HilbertCurve.ts";
import { MAX_ALPHABET } from "./PlaneAlphabet.ts";

/** Leading characters that become coordinates of a word's point. */
export const KEY_POSITIONS = 5;
/** Bits per coordinate: alphabet positions are < 243 < 2^8. */
const KEY_BITS = 8;

/**
 * Puts words on a Hilbert curve so words that score alike sit side by side.
 *
 * A word's point has KEY_POSITIONS + 1 coordinates:
 *   - one per leading character: its alphabet position + 1 (0 = no character
 *     there, the word is shorter). The alphabet is sorted by code point, and
 *     a code point's 13 strokes are its base-3 digits, most significant
 *     first, so alphabet order is stroke order: characters with close
 *     coordinates share their leading strokes;
 *   - the word length, spread over the same 0-255 range.
 * The exact score adds up stroke matches position by position (aligned), so
 * words close in every coordinate agree position by position, which is what
 * the per-block bounds in BlockBounds need to be tight. Unlike a plain sort,
 * the Hilbert curve does not let the first character dominate: it keeps
 * neighbours close in all coordinates at once.
 */
export class HilbertOrder {
	private readonly curve = new HilbertCurve(KEY_POSITIONS + 1, KEY_BITS);

	constructor(readonly alphabetSize: number) {
		if (
			!Number.isInteger(alphabetSize) ||
			alphabetSize < 1 ||
			alphabetSize > MAX_ALPHABET
		) {
			throw new ValidationError(
				`alphabet size must be an integer in 1-${MAX_ALPHABET}`,
			);
		}
	}

	/** The word's point on the (KEY_POSITIONS + 1)-dimensional grid. */
	pointOf(positions: Uint8Array): number[] {
		this.check(positions);
		const point = new Array<number>(KEY_POSITIONS + 1).fill(0);
		for (let k = 0; k < KEY_POSITIONS && k < positions.length; k++) {
			point[k] = (positions[k] as number) + 1;
		}
		// Lengths 1-24 -> 10-240: as wide a spread as a character coordinate.
		point[KEY_POSITIONS] = positions.length * 10;
		return point;
	}

	/** Position of the word along the Hilbert curve. */
	keyOf(positions: Uint8Array): number {
		return this.curve.index(this.pointOf(positions));
	}

	/**
	 * The order to store `words` in: result[j] is the original index of the
	 * word placed at j. Equal keys keep their original order (stable), so the
	 * order is fully determined by the input.
	 */
	permutation(words: readonly Uint8Array[]): Uint32Array {
		const keys = new Float64Array(words.length);
		words.forEach((w, i) => {
			keys[i] = this.keyOf(w);
		});
		const order = Uint32Array.from({ length: words.length }, (_, i) => i);
		return order.sort((x, y) => {
			const d = (keys[x] as number) - (keys[y] as number);
			return d !== 0 ? d : x - y;
		});
	}

	private check(positions: Uint8Array): void {
		if (!(positions instanceof Uint8Array)) {
			throw new ValidationError("a word must be a Uint8Array of positions");
		}
		if (positions.length < 1 || positions.length > MAX_WORD_LENGTH) {
			throw new ValidationError(
				`a word must be 1-${MAX_WORD_LENGTH} characters long`,
			);
		}
		for (const p of positions) {
			if (p >= this.alphabetSize) {
				throw new ValidationError(
					`alphabet position ${p} is beyond ${this.alphabetSize - 1}`,
				);
			}
		}
	}
}
