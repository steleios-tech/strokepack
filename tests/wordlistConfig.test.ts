import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { ValidationError } from "../src/domain/validation.ts";
import { parseWordListConfig } from "../src/infra/wordlistConfig.ts";

const sha = "a".repeat(64);
const dir = join("x", "data");

describe("parseWordListConfig", () => {
	test("accepts a plain file name and resolves it inside data/", () => {
		expect(
			parseWordListConfig(
				{ language: "en", file: "words_alpha.txt", sha256: sha },
				dir,
			),
		).toEqual({
			language: "en",
			filePath: join(dir, "words_alpha.txt"),
			sha256: sha,
		});
	});

	test.each([
		["not an object", "words.txt"],
		["null", null],
		["array", []],
		["bad language", { language: "EN", file: "w.txt", sha256: sha }],
		["missing file", { language: "en", sha256: sha }],
		["path traversal", { language: "en", file: "../.env", sha256: sha }],
		[
			"absolute path",
			{ language: "en", file: "C:/Windows/win.ini", sha256: sha },
		],
		["subfolder", { language: "en", file: "sub/w.txt", sha256: sha }],
		["backslash", { language: "en", file: "..\\w.txt", sha256: sha }],
		["dotfile", { language: "en", file: ".env", sha256: sha }],
		["bad sha", { language: "en", file: "w.txt", sha256: "abc" }],
	])("rejects %s", (_label, input) => {
		expect(() => parseWordListConfig(input, dir)).toThrow(ValidationError);
	});
});
