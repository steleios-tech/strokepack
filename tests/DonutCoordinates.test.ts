import { describe, expect, test } from "bun:test";
import type { Plane } from "../src/domain/types.ts";
import { ValidationError } from "../src/domain/validation.ts";
import {
	DonutCoordinates,
	PLANE_COUNT,
	PLANE_STRIDE,
} from "../src/services/donut/DonutCoordinates.ts";
import { coordinates, planes } from "./helpers.ts";

const codes = (word: string, language: string) =>
	coordinates
		.wordAddresses(word, language)
		.map((a) => planes[DonutCoordinates.locate(a).plane]?.code);

describe("address", () => {
	test("converts back exactly at every edge and across a sweep", () => {
		const points = [0, 0xd7ff, 0xe000, 0x10ffff];
		for (let cp = 1; cp < 0xd800; cp += 997) points.push(cp);
		for (let plane = 0; plane < PLANE_COUNT; plane++) {
			for (const codePoint of points) {
				const a = DonutCoordinates.address(plane, codePoint);
				expect(a).toBeLessThan(2 ** 26);
				expect(DonutCoordinates.locate(a)).toEqual({ plane, codePoint });
			}
		}
	});

	test.each([-1, PLANE_COUNT, 0.5, Number.NaN])("refuses plane %p", (p) => {
		expect(() => DonutCoordinates.address(p, 65)).toThrow(ValidationError);
	});

	test.each([-1, 0xd800, 0xdfff, 0x110000, 1.5, Number.NaN])(
		"refuses code point %p",
		(cp) => {
			expect(() => DonutCoordinates.address(0, cp)).toThrow(ValidationError);
		},
	);

	test.each([-1, PLANE_COUNT * PLANE_STRIDE, 0xd800, 0.5, Number.NaN])(
		"refuses address %p",
		(a) => {
			expect(() => DonutCoordinates.locate(a)).toThrow(ValidationError);
		},
	);
});

describe("wordAddresses", () => {
	test("Latin letters follow the language, other scripts the script", () => {
		expect(codes("chat", "fr")).toEqual(["fr", "fr", "fr", "fr"]);
		expect(codes("जय", "fr")).toEqual(["hi", "hi"]);
		expect(codes("a+🚀!", "en")).toEqual(["en", "math", "emoji", "special"]);
	});

	test("shared scripts are decided by each word on its own", () => {
		expect(new Set(codes("Привіт", "en"))).toEqual(new Set(["uk"]));
		expect(new Set(codes("Привет", "en"))).toEqual(new Set(["ru"]));
	});

	test.each(["", " ", "a b", "a\n", "\u0000", "x".repeat(25), "\ud800"])(
		"refuses the word %j",
		(word) => {
			expect(() => coordinates.wordAddresses(word, "en")).toThrow(
				ValidationError,
			);
		},
	);

	test.each(["", "xx", "EN", "emoji", "__proto__"])(
		"refuses the language %j",
		(language) => {
			expect(() => coordinates.wordAddresses("a", language)).toThrow(
				ValidationError,
			);
		},
	);
});

test("needs exactly 49 planes with unique codes", () => {
	const first = planes[0] as Plane;
	expect(() => new DonutCoordinates(planes.slice(1))).toThrow(ValidationError);
	expect(() => new DonutCoordinates([...planes, first])).toThrow(
		ValidationError,
	);
	expect(() => new DonutCoordinates([...planes.slice(0, 48), first])).toThrow(
		ValidationError,
	);
});
