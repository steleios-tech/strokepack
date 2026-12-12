import { describe, expect, test } from "bun:test";
import { checkRepoUrl, GITHUB_MARK } from "../../site/src/GithubLink";

describe("checkRepoUrl", () => {
	test.each([
		"https://github.com/steleios-tech/strokepack",
		"https://github.com/a/b.c_d-e",
		"https://github.com/A1/x",
	])("accepts %p", (url) => {
		expect(checkRepoUrl(url)).toBe(url);
	});

	test.each([
		"",
		"http://github.com/o/r",
		"https://github.com/o",
		"https://github.com/o/r/",
		"https://github.com/o/r/issues",
		"https://github.com/o/r?x=1",
		"https://github.com/o/r#x",
		"https://user:pw@github.com/o/r",
		"https://github.com.evil.example/o/r",
		"https://gitlab.com/o/r",
		"https://github.com/-o/r",
		"https://github.com/o/..",
		"https://github.com/o/.",
		"javascript:alert(1)",
		'https://github.com/o/r"><script>',
		`https://github.com/${"a".repeat(40)}/r`,
	])("refuses %p", (url) => {
		expect(() => checkRepoUrl(url)).toThrow("not a GitHub repository address");
	});

	test("the mark is a decorative inline SVG with no links or scripts", () => {
		expect(GITHUB_MARK).toContain('aria-hidden="true"');
		expect(GITHUB_MARK).not.toMatch(/script|href|url\(/i);
	});
});
