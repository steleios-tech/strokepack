import { ValidationError } from "../../domain/validation.ts";

/** Keys are plain numbers: dims × bits must stay below 2^53 to be exact. */
export const MAX_KEY_BITS = 52;
export const MAX_DIMENSIONS = 16;
export const MAX_BITS = 26;

/**
 * An n-dimensional Hilbert curve over the grid [0, 2^bits)^dims: a walk
 * that visits every cell once, always stepping to a cell next door (one
 * coordinate changes by exactly 1). Cells close on the curve are close in
 * space, so sorting points by their curve index keeps neighbours together.
 *
 * Implementation: John Skilling, "Programming the Hilbert curve" (AIP Conf.
 * Proc. 707, 2004): the point is turned into its "transposed" index in place
 * (inverse undo + Gray code), whose bits are then interleaved, most
 * significant first, into one integer.
 */
export class HilbertCurve {
	/** Number of cells, 2^(dims·bits): every index is in [0, cells). */
	readonly cells: number;
	/** Largest coordinate value, 2^bits - 1. */
	readonly max: number;

	constructor(
		readonly dims: number,
		readonly bits: number,
	) {
		if (!Number.isInteger(dims) || dims < 1 || dims > MAX_DIMENSIONS) {
			throw new ValidationError(
				`dims must be an integer in 1-${MAX_DIMENSIONS}`,
			);
		}
		if (!Number.isInteger(bits) || bits < 1 || bits > MAX_BITS) {
			throw new ValidationError(`bits must be an integer in 1-${MAX_BITS}`);
		}
		if (dims * bits > MAX_KEY_BITS) {
			throw new ValidationError(
				`dims × bits must be at most ${MAX_KEY_BITS} (got ${dims * bits})`,
			);
		}
		this.cells = 2 ** (dims * bits);
		this.max = 2 ** bits - 1;
	}

	/** Point -> position along the curve. */
	index(point: readonly number[]): number {
		const x = this.checkPoint(point);
		const n = this.dims;
		// Inverse undo.
		for (let q = 1 << (this.bits - 1); q > 1; q >>>= 1) {
			const p = q - 1;
			for (let i = 0; i < n; i++) {
				if ((x[i] as number) & q) {
					x[0] = (x[0] as number) ^ p;
				} else {
					const t: number = ((x[0] as number) ^ (x[i] as number)) & p;
					x[0] = (x[0] as number) ^ t;
					x[i] = (x[i] as number) ^ t;
				}
			}
		}
		// Gray encode.
		for (let i = 1; i < n; i++) x[i] = (x[i] as number) ^ (x[i - 1] as number);
		let t = 0;
		for (let q = 1 << (this.bits - 1); q > 1; q >>>= 1) {
			if ((x[n - 1] as number) & q) t ^= q - 1;
		}
		for (let i = 0; i < n; i++) x[i] = (x[i] as number) ^ t;
		// Interleave: bit b of every coordinate, highest b first.
		let h = 0;
		for (let b = this.bits - 1; b >= 0; b--) {
			for (let i = 0; i < n; i++) h = h * 2 + (((x[i] as number) >>> b) & 1);
		}
		return h;
	}

	/** Position along the curve -> point (the inverse of `index`). */
	point(index: number): number[] {
		if (!Number.isInteger(index) || index < 0 || index >= this.cells) {
			throw new ValidationError(
				`index must be an integer in [0, ${this.cells})`,
			);
		}
		const n = this.dims;
		const x = new Array<number>(n).fill(0);
		// De-interleave, lowest bit first.
		let h = index;
		for (let b = 0; b < this.bits; b++) {
			for (let i = n - 1; i >= 0; i--) {
				const bit = h % 2;
				h = (h - bit) / 2;
				x[i] = (x[i] as number) | (bit << b);
			}
		}
		// Gray decode.
		const t0 = (x[n - 1] as number) >>> 1;
		for (let i = n - 1; i > 0; i--)
			x[i] = (x[i] as number) ^ (x[i - 1] as number);
		x[0] = (x[0] as number) ^ t0;
		// Undo excess work.
		const top = 2 ** this.bits;
		for (let q = 2; q !== top; q *= 2) {
			const p = q - 1;
			for (let i = n - 1; i >= 0; i--) {
				if ((x[i] as number) & q) {
					x[0] = (x[0] as number) ^ p;
				} else {
					const t: number = ((x[0] as number) ^ (x[i] as number)) & p;
					x[0] = (x[0] as number) ^ t;
					x[i] = (x[i] as number) ^ t;
				}
			}
		}
		return x;
	}

	private checkPoint(point: readonly number[]): number[] {
		if (!Array.isArray(point) || point.length !== this.dims) {
			throw new ValidationError(`point must have ${this.dims} coordinates`);
		}
		return point.map((v, i) => {
			if (!Number.isInteger(v) || v < 0 || v > this.max) {
				throw new ValidationError(
					`coordinate ${i} must be an integer in 0-${this.max}`,
				);
			}
			return v;
		});
	}
}
