import { isScalarValue } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import { STROKE_COUNT } from "./TernaryStrokeEncoder.ts";

/** Grid size: 3^5 x 3^4 x 3^4 = 3^13 cells, one per 13-stroke code. */
export const GRID = { x: 243, y: 81, z: 81 } as const;
export const GRID_CELLS = GRID.x * GRID.y * GRID.z; // 1,594,323

export interface Cell {
	x: number;
	y: number;
	z: number;
}

/**
 * One number <-> one 3D cell. The 13 base-3 digits of a code point (most
 * significant first) are dealt out like cards: digits 0,3,6,9,12 -> x,
 * 1,4,7,10 -> y, 2,5,8,11 -> z. Exact both ways; proven one-to-one in
 * formal/Formal/Lattice.lean (cellOf_injective).
 */
export class TritLattice {
	toCell(codePoint: number): Cell {
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(`${codePoint} is not a Unicode scalar value`);
		}
		const digits = codePoint.toString(3).padStart(STROKE_COUNT, "0");
		let x = "";
		let y = "";
		let z = "";
		for (let i = 0; i < STROKE_COUNT; i++) {
			const d = digits[i] ?? "0";
			if (i % 3 === 0) x += d;
			else if (i % 3 === 1) y += d;
			else z += d;
		}
		return {
			x: Number.parseInt(x, 3),
			y: Number.parseInt(y, 3),
			z: Number.parseInt(z, 3),
		};
	}

	fromCell(cell: Cell): number {
		const { x, y, z } = cell ?? ({} as Cell);
		for (const [name, value, size] of [
			["x", x, GRID.x],
			["y", y, GRID.y],
			["z", z, GRID.z],
		] as const) {
			if (!Number.isInteger(value) || value < 0 || value >= size) {
				throw new ValidationError(`${name} must be an integer in [0, ${size})`);
			}
		}
		const parts = [
			x.toString(3).padStart(5, "0"),
			y.toString(3).padStart(4, "0"),
			z.toString(3).padStart(4, "0"),
		];
		const used = [0, 0, 0];
		let digits = "";
		for (let i = 0; i < STROKE_COUNT; i++) {
			const k = i % 3;
			digits += parts[k]?.[used[k] ?? 0] ?? "0";
			used[k] = (used[k] ?? 0) + 1;
		}
		const codePoint = Number.parseInt(digits, 3);
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`cell (${x}, ${y}, ${z}) is not a Unicode code point`,
			);
		}
		return codePoint;
	}
}
