import { describe, expect, test } from "bun:test";
import { MinHeap } from "../src/services/MinHeap.ts";

describe("MinHeap", () => {
	test("pops in key order", () => {
		const heap = new MinHeap<string>();
		const keys = [5, 1, 4, 1.5, 9, 0, 3, 3];
		keys.forEach((k, i) => {
			heap.push(`v${i}`, k);
		});
		const out: number[] = [];
		for (let v = heap.pop(); v !== undefined; v = heap.pop()) {
			out.push(keys[Number(v.slice(1))] ?? Number.NaN);
		}
		expect(out).toEqual([...keys].sort((a, b) => a - b));
	});

	test("random keys come out sorted", () => {
		const heap = new MinHeap<number>();
		const keys = Array.from(
			{ length: 500 },
			(_, i) => Math.sin(i * 12.9898) * 1000,
		);
		for (const k of keys) heap.push(k, k);
		const out: number[] = [];
		for (let v = heap.pop(); v !== undefined; v = heap.pop()) out.push(v);
		expect(out).toEqual([...keys].sort((a, b) => a - b));
	});

	test("empty heap pops undefined and tracks size", () => {
		const heap = new MinHeap<string>();
		expect(heap.pop()).toBeUndefined();
		heap.push("a", 1);
		expect(heap.size).toBe(1);
		heap.pop();
		expect(heap.size).toBe(0);
	});

	test.each([Number.NaN, Number.POSITIVE_INFINITY])("rejects key %p", (k) => {
		expect(() => new MinHeap<string>().push("a", k)).toThrow(RangeError);
	});
});
