import { describe, expect, test } from "bun:test";
import {
	dot,
	norm,
	SphereGeometry,
	toPgVector,
} from "../src/services/SphereGeometry.ts";

const g = new SphereGeometry();

describe("SphereGeometry", () => {
	test("plane angles are spread evenly in [0, pi)", () => {
		expect(g.planeAngle(0, 4)).toBe(0);
		expect(g.planeAngle(2, 4)).toBeCloseTo(Math.PI / 2);
		expect(g.planeAngle(3, 4)).toBeLessThan(Math.PI);
	});

	test.each([
		[-1, 4],
		[4, 4],
		[0, 0],
		[1.5, 4],
		[0, 2.5],
	])("rejects planeAngle(%p, %p)", (i, n) => {
		expect(() => g.planeAngle(i, n)).toThrow(RangeError);
	});

	test("points lie on the unit sphere and on their plane", () => {
		for (const angle of [0, 0.3, Math.PI / 2, 2.9]) {
			const n = g.normal(angle);
			expect(norm(n)).toBeCloseTo(1);
			for (const slope of [
				0,
				Math.PI / 4,
				Math.PI / 2,
				(3 * Math.PI) / 4,
				Math.PI,
			]) {
				const p = g.pointOnPlane(angle, slope);
				expect(norm(p)).toBeCloseTo(1);
				expect(dot(p, n)).toBeCloseTo(0);
			}
		}
	});

	test("dot rejects mismatched lengths", () => {
		expect(() => dot([1, 2], [1])).toThrow(RangeError);
	});

	test("toPgVector formats and rejects bad input", () => {
		expect(toPgVector([1, 0, -0.5])).toBe("[1,0,-0.5]");
		expect(() => toPgVector([])).toThrow(RangeError);
		expect(() => toPgVector([1, Number.NaN])).toThrow(RangeError);
		expect(() => toPgVector([Number.POSITIVE_INFINITY])).toThrow(RangeError);
	});
});
