import { describe, expect, test } from "bun:test";
import {
	HilbertCurve,
	MAX_BITS,
	MAX_DIMENSIONS,
	MAX_KEY_BITS,
} from "../../src/services/flat/HilbertCurve.ts";

const manhattan = (a: number[], b: number[]) =>
	a.reduce((d, v, i) => d + Math.abs(v - (b[i] as number)), 0);

describe("HilbertCurve", () => {
	const grids: [number, number][] = [
		[1, 1],
		[1, 4],
		[2, 1],
		[2, 2],
		[2, 4],
		[3, 1],
		[3, 3],
		[4, 2],
		[5, 2],
		[6, 2],
	];

	test.each(grids)("dims %p bits %p: a bijection", (dims, bits) => {
		const h = new HilbertCurve(dims, bits);
		const seen = new Set<string>();
		for (let i = 0; i < h.cells; i++) {
			const p = h.point(i);
			expect(p).toHaveLength(dims);
			for (const v of p) {
				expect(Number.isInteger(v) && v >= 0 && v <= h.max).toBe(true);
			}
			seen.add(p.join());
			expect(h.index(p)).toBe(i);
		}
		expect(seen.size).toBe(h.cells);
	});

	test.each(grids)(
		"dims %p bits %p: consecutive keys are neighbouring cells",
		(dims, bits) => {
			const h = new HilbertCurve(dims, bits);
			let prev = h.point(0);
			for (let i = 1; i < h.cells; i++) {
				const p = h.point(i);
				expect(manhattan(p, prev)).toBe(1);
				prev = p;
			}
		},
	);

	test("every cell of a grid maps to a distinct key in range", () => {
		const h = new HilbertCurve(3, 2);
		const keys = new Set<number>();
		for (let x = 0; x < 4; x++)
			for (let y = 0; y < 4; y++)
				for (let z = 0; z < 4; z++) keys.add(h.index([x, y, z]));
		expect(keys.size).toBe(64);
		expect(Math.min(...keys)).toBe(0);
		expect(Math.max(...keys)).toBe(63);
	});

	test("boundaries: starts at the origin, ends on a corner next to it", () => {
		const h = new HilbertCurve(2, 3);
		expect(h.point(0)).toEqual([0, 0]);
		expect(h.index([0, 0])).toBe(0);
		const last = h.point(h.cells - 1);
		expect(last.every((v) => v === 0 || v === h.max)).toBe(true);
		expect(manhattan(last, [0, 0])).toBe(h.max);
	});

	test("the widest key allowed stays exact and round-trips", () => {
		const h = new HilbertCurve(2, 26);
		expect(h.cells).toBe(2 ** MAX_KEY_BITS);
		for (const p of [
			[0, 0],
			[h.max, 0],
			[0, h.max],
			[h.max, h.max],
			[12345678, 4242],
		]) {
			const k = h.index(p);
			expect(Number.isSafeInteger(k)).toBe(true);
			expect(h.point(k)).toEqual(p);
		}
		const h6 = new HilbertCurve(6, 8);
		for (const p of [
			[255, 255, 255, 255, 255, 255],
			[1, 2, 3, 4, 5, 6],
		]) {
			expect(h6.point(h6.index(p))).toEqual(p);
		}
		expect(h.point(h.cells - 1)).toHaveLength(2);
	});

	test.each([
		[0, 2, "dims"],
		[MAX_DIMENSIONS + 1, 1, "dims"],
		[1.5, 2, "dims"],
		[Number.NaN, 2, "dims"],
		[2, 0, "bits"],
		[2, MAX_BITS + 1, "bits"],
		[2, 2.5, "bits"],
		[3, 18, "dims × bits"],
	])("refuses dims %p bits %p", (dims, bits, msg) => {
		expect(() => new HilbertCurve(dims, bits)).toThrow(msg);
	});

	test("refuses bad points", () => {
		const h = new HilbertCurve(2, 3);
		expect(() => h.index([1])).toThrow("2 coordinates");
		expect(() => h.index([1, 2, 3])).toThrow("2 coordinates");
		expect(() => h.index([1, 8])).toThrow("coordinate 1");
		expect(() => h.index([-1, 0])).toThrow("coordinate 0");
		expect(() => h.index([0.5, 0])).toThrow("coordinate 0");
		expect(() => h.index([Number.NaN, 0])).toThrow("coordinate 0");
		expect(() => h.index("ab" as unknown as number[])).toThrow("coordinates");
	});

	test("refuses bad indexes", () => {
		const h = new HilbertCurve(2, 3);
		expect(h.point(63)).toHaveLength(2);
		for (const i of [-1, 64, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
			expect(() => h.point(i)).toThrow("index must be");
		}
	});

	test("does not change the caller's point", () => {
		const h = new HilbertCurve(3, 3);
		const p = [5, 2, 7];
		h.index(p);
		expect(p).toEqual([5, 2, 7]);
	});
});
