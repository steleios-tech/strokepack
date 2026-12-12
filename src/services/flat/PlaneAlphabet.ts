import {
	classify,
	formatCodePoint,
	isScalarValue,
} from "../../domain/unicode.ts";
import { ValidationError } from "../../domain/validation.ts";
import { STROKE_COUNT } from "../TernaryStrokeEncoder.ts";
import { BYTE_STATES } from "./Trits.ts";

/** One plane index per character must fit in 5 trits (one packed byte). */
export const MAX_ALPHABET = BYTE_STATES;

/**
 * Which characters count as the language plane:
 *  - "strict" (writing an index): the sphere's own language plane, i.e.
 *    letters, marks and numbers that are not emoji parts or math symbols;
 *  - "spec" (reading a file): Unicode general category L, M or N, exactly as
 *    docs/sfi/README.md section 1 says, so this reader accepts the same
 *    files as the Python, Go, Rust, Java and PHP readers.
 * Every strict character is also a spec character.
 */
export type PlaneRule = "strict" | "spec";
const SPEC_PLANE = /^[\p{L}\p{M}\p{N}]$/u;

/** A code point's 13 strokes as digits 0-2 (0 = '\', 1 = '|', 2 = '/'). */
export function strokeDigits(codePoint: number): Uint8Array {
	const d = new Uint8Array(STROKE_COUNT);
	let v = codePoint;
	for (let i = STROKE_COUNT - 1; i >= 0; i--) {
		d[i] = v % 3;
		v = Math.floor(v / 3);
	}
	return d;
}

/** Equal and 45°-apart counts between two characters' 13 strokes, packed as m·16 + a. */
function pairKernel(x: Uint8Array, y: Uint8Array): number {
	let m = 0;
	let a = 0;
	for (let i = 0; i < STROKE_COUNT; i++) {
		const p = x[i] as number;
		const q = y[i] as number;
		if (p === q) m++;
		else if (p === 1 || q === 1) a++; // '|' next to '/' or '\': 45°
	}
	return m * 16 + a; // m, a <= 13 < 16
}

/**
 * The characters a flattened index uses on one language plane. The plane is
 * stored once; each character is then just its position in this alphabet
 * (5 trits, one byte) instead of a 3D vector per stroke: the "flatten" step.
 * Only characters on the language plane are allowed, because the exact
 * kernel (and its Lean proof) holds within one plane.
 */
export class PlaneAlphabet {
	private readonly indexOf = new Map<number, number>();
	private readonly digits: Uint8Array[];

	constructor(
		readonly codePoints: readonly number[],
		readonly rule: PlaneRule = "strict",
	) {
		if (codePoints.length === 0 || codePoints.length > MAX_ALPHABET) {
			throw new ValidationError(
				`alphabet must hold 1-${MAX_ALPHABET} characters, got ${codePoints.length}`,
			);
		}
		codePoints.forEach((cp, i) => {
			assertOnPlane(cp, rule);
			if (i > 0 && cp <= (codePoints[i - 1] as number)) {
				throw new ValidationError("alphabet must be sorted with no repeats");
			}
			this.indexOf.set(cp, i);
		});
		this.digits = codePoints.map(strokeDigits);
	}

	/** Builds the alphabet of every character used by the words. */
	static of(words: Iterable<readonly number[]>): PlaneAlphabet {
		const seen = new Set<number>();
		for (const w of words) for (const cp of w) seen.add(cp);
		return new PlaneAlphabet([...seen].sort((a, b) => a - b));
	}

	get size(): number {
		return this.codePoints.length;
	}

	index(codePoint: number): number {
		const i = this.indexOf.get(codePoint);
		if (i === undefined) {
			throw new ValidationError(
				`${formatCodePoint(codePoint)} is not in this index's alphabet`,
			);
		}
		return i;
	}

	codePoint(index: number): number {
		const cp = this.codePoints[index];
		if (cp === undefined) {
			throw new ValidationError(`alphabet index ${index} is out of range`);
		}
		return cp;
	}

	/**
	 * For each query position, the kernel against every alphabet character:
	 * scoring a word is then one table lookup per character. The query may
	 * use characters outside the alphabet, as long as they are on the plane
	 * (under this alphabet's rule).
	 */
	queryRows(query: readonly number[]): Uint8Array {
		const rows = new Uint8Array(query.length * this.size);
		query.forEach((cp, i) => {
			assertOnPlane(cp, this.rule);
			const q = strokeDigits(cp);
			for (let j = 0; j < this.size; j++) {
				rows[i * this.size + j] = pairKernel(q, this.digits[j] as Uint8Array);
			}
		});
		return rows;
	}
}

export function assertOnPlane(cp: number, rule: PlaneRule): void {
	if (rule === "spec") {
		if (!isScalarValue(cp) || !SPEC_PLANE.test(String.fromCodePoint(cp))) {
			throw new ValidationError(
				`${isScalarValue(cp) ? formatCodePoint(cp) : String(cp)} is not on the language plane: not a Unicode letter, mark or number`,
			);
		}
		return;
	}
	assertOnLanguagePlane(cp);
}

export function assertOnLanguagePlane(cp: number): void {
	if (classify(cp) !== "language") {
		throw new ValidationError(
			`${formatCodePoint(cp)} is not on the language plane: the flat index takes letters and digits only`,
		);
	}
}
