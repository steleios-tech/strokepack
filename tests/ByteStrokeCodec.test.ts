import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import {
	BYTE_STROKES,
	ByteStrokeCodec,
	MAX_CODEC_BYTES,
} from "../src/services/ByteStrokeCodec.ts";

const BACK = String.fromCharCode(92);
const strokesOf = (ternary: string) =>
	[...ternary].map((d) => (d === "0" ? BACK : d === "1" ? "|" : "/")).join("");
const codec = new ByteStrokeCodec();

describe("ByteStrokeCodec.encode", () => {
	test("writes each byte as 6 base-3 strokes", () => {
		expect(codec.encode(new Uint8Array([0]))).toBe(strokesOf("000000"));
		expect(codec.encode(new Uint8Array([255]))).toBe(strokesOf("100110"));
		expect(codec.encode(new Uint8Array([1, 2]))).toBe(
			`${strokesOf("000001")} ${strokesOf("000002")}`,
		);
	});

	test("empty bytes give an empty string", () => {
		expect(codec.encode(new Uint8Array())).toBe("");
	});

	test("rejects non-bytes and oversize input", () => {
		expect(() => codec.encode([1, 2] as unknown as Uint8Array)).toThrow(
			ValidationError,
		);
		expect(() => codec.encode(new Uint8Array(MAX_CODEC_BYTES + 1))).toThrow(
			ValidationError,
		);
	});
});

describe("ByteStrokeCodec.decode", () => {
	test("round trips every byte value", () => {
		const all = new Uint8Array(256).map((_, i) => i);
		expect(codec.decode(codec.encode(all))).toEqual(all);
	});

	test("ignores any whitespace, including line wraps", () => {
		const s = codec.encode(new Uint8Array([7, 200, 13]));
		const wrapped = s.replaceAll(" ", "").replace(/(.{5})/g, "$1\n  ");
		expect(codec.decode(wrapped)).toEqual(new Uint8Array([7, 200, 13]));
	});

	test("rejects empty and whitespace-only input", () => {
		expect(() => codec.decode("")).toThrow(/empty/);
		expect(() => codec.decode(" \n\t")).toThrow(/empty/);
	});

	test("rejects a stroke count that is not a multiple of 6", () => {
		expect(() => codec.decode("|".repeat(BYTE_STROKES + 1))).toThrow(
			/multiple of 6/,
		);
	});

	test("rejects other symbols", () => {
		expect(() => codec.decode("||x|||")).toThrow(/stroke 2/);
	});

	test("rejects values above 255 (6 strokes reach 728)", () => {
		expect(() => codec.decode(strokesOf("100111"))).toThrow(/out of range/);
		expect(() => codec.decode(strokesOf("222222"))).toThrow(ValidationError);
	});

	test("rejects non-strings and oversize input", () => {
		expect(() => codec.decode(5 as unknown as string)).toThrow(ValidationError);
		expect(() =>
			codec.decode("|".repeat(BYTE_STROKES * (MAX_CODEC_BYTES + 1))),
		).toThrow(ValidationError);
	});
});
