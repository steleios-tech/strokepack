import { describe, expect, test } from "bun:test";
import {
	MAX_LANGUAGES,
	ValidationError,
	validateDatabaseUrl,
	validateLanguages,
} from "../src/domain/validation.ts";

describe("validateLanguages", () => {
	test("accepts valid input, trims names, drops extra keys", () => {
		expect(
			validateLanguages([{ code: "en", name: " English ", admin: true }]),
		).toEqual([{ code: "en", name: "English" }]);
		expect(validateLanguages([{ code: "fil", name: "Filipino" }])).toHaveLength(
			1,
		);
	});

	test("accepts exactly MAX_LANGUAGES", () => {
		const codes = Array.from(
			{ length: MAX_LANGUAGES },
			(_, i) =>
				String.fromCharCode(97 + Math.floor(i / 26)) +
				String.fromCharCode(97 + (i % 26)),
		);
		expect(
			validateLanguages(codes.map((code) => ({ code, name: code }))),
		).toHaveLength(MAX_LANGUAGES);
	});

	test.each([
		["not an array", { code: "en" }],
		["null", null],
		["empty array", []],
		["item is null", [null]],
		["item is array", [["en"]]],
		["code missing", [{ name: "English" }]],
		["code uppercase", [{ code: "EN", name: "English" }]],
		["code too short", [{ code: "e", name: "E" }]],
		["code too long", [{ code: "engl", name: "E" }]],
		[
			"code with injection",
			[{ code: "en'; DROP TABLE language;--", name: "x" }],
		],
		["code not string", [{ code: 12, name: "x" }]],
		["name missing", [{ code: "en" }]],
		["name blank", [{ code: "en", name: "   " }]],
		["name too long", [{ code: "en", name: "x".repeat(65) }]],
		[
			"duplicate code",
			[
				{ code: "en", name: "A" },
				{ code: "en", name: "B" },
			],
		],
	])("rejects %s", (_label, input) => {
		expect(() => validateLanguages(input)).toThrow(ValidationError);
	});

	test("rejects more than MAX_LANGUAGES", () => {
		const many = Array.from({ length: MAX_LANGUAGES + 1 }, (_, i) => ({
			code: "aa",
			name: String(i),
		}));
		expect(() => validateLanguages(many)).toThrow(/at most/);
	});
});

describe("validateDatabaseUrl", () => {
	test("accepts postgres and postgresql URLs", () => {
		expect(
			validateDatabaseUrl("postgres://u:p@localhost:5432/langdb"),
		).toContain("langdb");
		expect(validateDatabaseUrl("postgresql://localhost/langdb")).toContain(
			"langdb",
		);
	});

	test.each([
		[undefined],
		[""],
		["not a url"],
		["mysql://localhost/langdb"],
		["http://localhost/langdb"],
		["postgres://localhost"],
		["postgres://localhost/"],
	])("rejects %p", (url) => {
		expect(() => validateDatabaseUrl(url)).toThrow(ValidationError);
	});

	test("error messages never echo the URL (may contain a password)", () => {
		try {
			validateDatabaseUrl("mysql://user:secret@localhost/db");
		} catch (e) {
			expect((e as Error).message).not.toContain("secret");
		}
	});
});
