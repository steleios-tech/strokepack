import { describe, expect, test } from "bun:test";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import {
	compareTotals,
	cosineOf,
	nonnegSqrt2,
	PAIR_RANKS,
	pairRank,
	pairTotal,
	realValue,
	totalOfRank,
} from "../src/services/donut/DonutKernel.ts";
import { alignedCosine, random } from "./helpers.ts";

const total = (m: number, a: number) => m * 1024 + a;
const next = random(7);
const upTo = (n: number) => Math.floor(next() * n);

test("a pair's total counts equal strokes and strokes 45° apart", () => {
	// 0 is all '\'; 1 ends in '|'; 2 ends in '/'.
	expect(pairTotal(0, 0)).toBe(total(13, 0));
	expect(pairTotal(0, 1)).toBe(total(12, 1));
	expect(pairTotal(0, 2)).toBe(total(12, 0));
	expect(pairTotal(0x10ffff, 0x10ffff)).toBe(total(13, 0));
});

test("a pair scores the dot product of its sphere points on one plane", () => {
	for (let i = 0; i < 20_000; i++) {
		const p = upTo(0xd800);
		const q = upTo(0xd800);
		const want = alignedCosine(
			[DonutCoordinates.address(upTo(49), p)],
			[DonutCoordinates.address(upTo(49), q)],
		);
		expect(Math.abs(cosineOf(pairTotal(p, q), 1, 1) - want)).toBeLessThan(
			1e-12,
		);
		expect(pairTotal(q, p)).toBe(pairTotal(p, q));
	}
});

describe("compareTotals", () => {
	test("finds ties that mix √2 and length", () => {
		// 1/√1 = (2 · √½)/√2, and 1/√1 = 2/√4.
		expect(compareTotals(total(1, 0), 1, total(0, 2), 2)).toBe(0);
		expect(compareTotals(total(1, 0), 1, total(2, 0), 4)).toBe(0);
		expect(compareTotals(0, 3, 0, 5)).toBe(0);
		expect(compareTotals(total(1, 0), 1, total(0, 1), 1)).toBe(-1);
		expect(compareTotals(total(0, 1), 1, total(1, 0), 1)).toBe(1);
	});

	test("agrees with floating point wherever that is clear", () => {
		let clear = 0;
		for (let i = 0; i < 50_000; i++) {
			const [la, lb] = [1 + upTo(24), 1 + upTo(24)];
			const [ma, mb] = [upTo(13 * la + 1), upTo(13 * lb + 1)];
			const a = total(ma, upTo(13 * la - ma + 1));
			const b = total(mb, upTo(13 * lb - mb + 1));
			const d = cosineOf(b, lb, 1) - cosineOf(a, la, 1);
			const got = compareTotals(a, la, b, lb);
			expect(compareTotals(b, lb, a, la)).toBe(got === 0 ? 0 : -got);
			if (Math.abs(d) < 1e-9) continue;
			clear++;
			expect(got).toBe(Math.sign(d));
		}
		expect(clear).toBeGreaterThan(40_000);
	});
});

test("nonnegSqrt2 settles near misses", () => {
	// 1393/985 is just above √2 and 577/408 too; 1970/1393 is just below.
	expect(nonnegSqrt2(1393, -985)).toBe(false);
	expect(nonnegSqrt2(-1393, 985)).toBe(true);
	expect(nonnegSqrt2(577, -408)).toBe(true);
	expect(nonnegSqrt2(-577, 408)).toBe(false);
	expect(nonnegSqrt2(0, 0)).toBe(true);
	expect(nonnegSqrt2(0, -1)).toBe(false);
});

test("pair ranks put every possible pair total in order", () => {
	expect(PAIR_RANKS).toBe(105); // M + A <= 13
	for (let r = 0; r < PAIR_RANKS; r++) {
		const t = totalOfRank(r);
		expect(pairRank(t)).toBe(r);
		if (r === 0) continue;
		expect(compareTotals(t, 1, totalOfRank(r - 1), 1)).toBe(-1);
		expect(realValue(t)).toBeGreaterThan(realValue(totalOfRank(r - 1)));
	}
	expect(totalOfRank(0)).toBe(0);
	expect(totalOfRank(PAIR_RANKS - 1)).toBe(total(13, 0));
});
