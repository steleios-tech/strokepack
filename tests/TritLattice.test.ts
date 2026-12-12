import { describe, expect, test } from "bun:test";
import { isScalarValue, MAX_CODE_POINT } from "../src/domain/unicode.ts";
import { ValidationError } from "../src/domain/validation.ts";
import { GRID, GRID_CELLS, TritLattice } from "../src/services/TritLattice.ts";

const lattice = new TritLattice();

describe("TritLattice.toCell", () => {
	test("matches the worked examples (same as Lean cellOf)", () => {
		expect(lattice.toCell(100)).toEqual({ x: 1, y: 2, z: 3 }); // d
		expect(lattice.toCell(65)).toEqual({ x: 8, y: 1, z: 0 }); // A
		expect(lattice.toCell(0x092d)).toEqual({ x: 0, y: 0, z: 15 }); // भ
		expect(lattice.toCell(0x1f600)).toEqual({ x: 22, y: 11, z: 69 }); // 😀
	});

	test("boundaries: 0 is the corner, the max code point is inside the grid", () => {
		expect(lattice.toCell(0)).toEqual({ x: 0, y: 0, z: 0 });
		const top = lattice.toCell(MAX_CODE_POINT);
		expect(top.x).toBeLessThan(GRID.x);
		expect(top.y).toBeLessThan(GRID.y);
		expect(top.z).toBeLessThan(GRID.z);
	});

	test("rejects non-scalar values", () => {
		for (const bad of [
			-1,
			0xd800,
			0xdfff,
			MAX_CODE_POINT + 1,
			1.5,
			Number.NaN,
		]) {
			expect(() => lattice.toCell(bad)).toThrow(ValidationError);
		}
	});
});

describe("TritLattice round trip", () => {
	test("every Unicode scalar value gets its own cell and comes back", () => {
		const seen = new Set<number>();
		for (let cp = 0; cp <= MAX_CODE_POINT; cp++) {
			if (!isScalarValue(cp)) continue;
			const c = lattice.toCell(cp);
			const key = (c.x * GRID.y + c.y) * GRID.z + c.z;
			if (seen.has(key))
				throw new Error(`two code points share a cell at ${cp}`);
			seen.add(key);
			if (lattice.fromCell(c) !== cp)
				throw new Error(`round trip failed at ${cp}`);
		}
		expect(seen.size).toBe(MAX_CODE_POINT + 1 - 2048);
		expect(GRID_CELLS).toBe(3 ** 13);
	});
});

describe("TritLattice.fromCell validation", () => {
	test("rejects coordinates outside the grid or not integers", () => {
		for (const bad of [
			{ x: -1, y: 0, z: 0 },
			{ x: 243, y: 0, z: 0 },
			{ x: 0, y: 81, z: 0 },
			{ x: 0, y: 0, z: 81 },
			{ x: 0.5, y: 0, z: 0 },
			{ x: Number.NaN, y: 0, z: 0 },
		]) {
			expect(() => lattice.fromCell(bad)).toThrow(ValidationError);
		}
		expect(() =>
			lattice.fromCell(null as unknown as { x: 0; y: 0; z: 0 }),
		).toThrow(ValidationError);
	});

	test("cells beyond Unicode or on surrogates are rejected", () => {
		// The last cell is 3^13 - 1, past U+10FFFF.
		expect(() => lattice.fromCell({ x: 242, y: 80, z: 80 })).toThrow(
			/not a Unicode/,
		);
		expect(() => lattice.fromCell(lattice.toCell(0xd7ff))).not.toThrow();
		const surrogate = 0xd800;
		const digits = surrogate.toString(3).padStart(13, "0");
		const pick = (k: number) =>
			Number.parseInt([...digits].filter((_, i) => i % 3 === k).join(""), 3);
		expect(() =>
			lattice.fromCell({ x: pick(0), y: pick(1), z: pick(2) }),
		).toThrow(/not a Unicode/);
	});
});
