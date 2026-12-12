import { describe, expect, test } from "bun:test";
import { checkRepoUrl, GITHUB_MARK } from "../../site/src/GithubLink";
import { repoLink } from "../../site/src/Layout";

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

describe("repoLink", () => {
	const repo = "https://github.com/o/r";
	test.each([
		["", "https://github.com/o/r"],
		["/issues", "https://github.com/o/r/issues"],
		["/blob/main/LICENSE", "https://github.com/o/r/blob/main/LICENSE"],
		[
			"/security/advisories/new",
			"https://github.com/o/r/security/advisories/new",
		],
	])("builds %p", (path, url) => {
		expect(repoLink(repo, path)).toBe(url);
	});

	test.each([
		"issues",
		"/",
		"//evil.example",
		"/../x",
		"/a/../b",
		"/.hidden",
		"/a b",
		"/a?x=1",
		"/a#x",
		"/a/",
	])("refuses %p", (path) => {
		expect(() => repoLink(repo, path)).toThrow("invalid repository path");
	});

	test("refuses a bad repository address too", () => {
		expect(() => repoLink("https://evil.example/o/r", "/issues")).toThrow(
			"not a GitHub repository address",
		);
	});
});
