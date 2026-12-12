import { describe, expect, test } from "bun:test";
import {
	packedBytes,
	packTrits,
	TritReader,
	TritWriter,
	tritsToStrokes,
	unpackTrits,
} from "../../src/services/flat/Trits.ts";

const rand = (n: number, seed = 1) => {
	let s = seed;
	return Uint8Array.from({ length: n }, () => {
		s = (s * 1103515245 + 12345) % 2147483648;
		return s % 3;
	});
};

describe("trit packing", () => {
	test.each([0, 1, 4, 5, 6, 10, 999])("round-trips %p trits", (n) => {
		const t = rand(n, n + 7);
		const p = packTrits(t);
		expect(p.length).toBe(packedBytes(n));
		expect(p.every((b) => b < 243)).toBe(true);
		expect(unpackTrits(p, n)).toEqual(t);
	});

	test("five trits per byte, most significant first", () => {
		expect([...packTrits(Uint8Array.of(2, 2, 2, 2, 2))]).toEqual([242]);
		expect([...packTrits(Uint8Array.of(1, 0, 0, 0, 0))]).toEqual([81]);
		expect([...packTrits(Uint8Array.of(0, 0, 0, 0, 1, 2))]).toEqual([1, 162]);
	});

	test("rejects a trit above 2", () => {
		expect(() => packTrits(Uint8Array.of(0, 3))).toThrow("not 0-2");
	});

	test("rejects bytes 243-255, wrong lengths and hidden padding", () => {
		expect(() => unpackTrits(Uint8Array.of(243), 5)).toThrow("not a packed");
		expect(() => unpackTrits(Uint8Array.of(255), 5)).toThrow("not a packed");
		expect(() => unpackTrits(Uint8Array.of(1, 2), 5)).toThrow("need 1 bytes");
		expect(() => unpackTrits(Uint8Array.of(), 1)).toThrow("need 1 bytes");
		// 6 trits: the last byte may only use its first trit.
		expect(() => unpackTrits(Uint8Array.of(0, 1), 6)).toThrow("padding");
		expect(unpackTrits(Uint8Array.of(0, 162), 6)).toEqual(
			Uint8Array.of(0, 0, 0, 0, 0, 2),
		);
		expect(() => unpackTrits(Uint8Array.of(), -1)).toThrow("whole number");
	});

	test("strokes", () => {
		expect(tritsToStrokes(Uint8Array.of(0, 1, 2))).toBe("\\|/");
	});
});

describe("TritWriter / TritReader", () => {
	test("fixed-width values round-trip and grow the buffer", () => {
		const w = new TritWriter();
		for (let i = 0; i < 3000; i++) w.write(i % 243, 5);
		w.write(26, 3);
		w.write(0x10ffff, 13);
		const r = new TritReader(w.toTrits());
		for (let i = 0; i < 3000; i++) expect(r.read(5)).toBe(i % 243);
		expect(r.read(3)).toBe(26);
		expect(r.read(13)).toBe(0x10ffff);
		expect(r.remaining).toBe(0);
	});

	test.each([
		[27, 3],
		[-1, 3],
		[1.5, 3],
		[243, 5],
	])("refuses %p in %p trits", (v, width) => {
		expect(() => new TritWriter().write(v, width)).toThrow("does not fit");
	});

	test("never reads past the end", () => {
		const r = new TritReader(Uint8Array.of(1, 2));
		expect(() => r.read(3)).toThrow("ends early");
		expect(r.read(2)).toBe(5);
	});
});
