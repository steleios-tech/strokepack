import { describe, expect, test } from "bun:test";
import { escapeHtml, safeUrl, slugify } from "../../site/src/Html.ts";
import {
	type CodeRenderer,
	type LinkResolver,
	MarkdownError,
	MarkdownRenderer,
	plainText,
} from "../../site/src/Markdown.ts";

/** A code renderer that just escapes, so these tests see the Markdown layer alone. */
const plainCode: CodeRenderer = {
	render: (code, lang) => `<pre data-lang="${lang}">${escapeHtml(code)}</pre>`,
};
const links: LinkResolver = {
	resolve: (h) =>
		h.endsWith(".src") ? null : h.replace(/\.md(#|$)/, ".html$1"),
};
const md = (s: string) => new MarkdownRenderer(plainCode, links).render(s);

describe("escaping and URLs", () => {
	test("escapeHtml covers the five characters", () => {
		expect(escapeHtml(`<a href="x">'&'</a>`)).toBe(
			"&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;",
		);
	});

	test("safeUrl allows relative, fragment, https, http and mailto", () => {
		for (const u of [
			"cli.md",
			"../a/b.md#x",
			"#top",
			"https://x.org/a?b=c",
			"http://x.org",
			"mailto:a@b.c",
		]) {
			expect(safeUrl(u)).toBe(u);
		}
	});

	test("safeUrl refuses dangerous or ambiguous URLs", () => {
		for (const u of [
			"javascript:alert(1)",
			"JaVaScRiPt:alert(1)",
			"data:text/html,x",
			"vbscript:x",
			"//evil.example/x",
			"java\tscript:x",
			"a b",
			"x\u0000y",
			"\\\\server\\share",
			"",
		]) {
			expect(safeUrl(u)).toBeNull();
		}
	});

	test("slugify is ASCII, lower case and never empty", () => {
		expect(slugify("Merkle proofs: RFC 6962!")).toBe("merkle-proofs-rfc-6962");
		expect(slugify("Café über")).toBe("cafe-uber");
		expect(slugify("¿?")).toBe("section");
	});
});

describe("raw HTML is never passed through", () => {
	test("tags in text, headings, tables and lists are escaped", () => {
		const { html } = md(
			[
				"# <script>alert(1)</script>",
				"",
				"<img src=x onerror=alert(1)>",
				"",
				"| <b> |",
				"|---|",
				"| <i> |",
				"",
				"- <svg/onload=x>",
			].join("\n"),
		);
		expect(html).not.toMatch(/<(script|img|b|i|svg)[\s>/]/);
		expect(html).toContain("&lt;script&gt;");
		expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
	});

	test("javascript: links render as their text only", () => {
		const { html } = md("[click](javascript:alert) and <javascript:alert>");
		expect(html).not.toContain("href");
		expect(html).toContain("click");
	});

	test("link labels and URLs cannot break out of the attribute", () => {
		const { html } = md('[x](https://a.org/"onmouseover="alert(1))');
		expect(html).not.toContain('"onmouseover');
	});

	test("external links get rel=noopener noreferrer", () => {
		expect(md("[a](https://x.org)").html).toContain(
			'<a href="https://x.org" rel="noopener noreferrer">a</a>',
		);
	});

	test("internal links go through the resolver; null renders text", () => {
		expect(md("[cli](cli.md#pack)").html).toContain(
			'<a href="cli.html#pack">cli</a>',
		);
		expect(md("[src](main.src)").html).toBe("<p>src</p>");
	});
});

describe("blocks", () => {
	test("title, summary and heading ids", () => {
		const d = md("# Hello `x`\n\nFirst **para**.\n\n## Part\n\n## Part");
		expect(d.title).toBe("Hello x");
		expect(d.summary).toBe("First para.");
		expect(d.headings.map((h) => h.id)).toEqual(["hello-x", "part", "part-2"]);
		expect(d.html).toContain('<h2 id="part-2">');
	});

	test("fenced code keeps its content literal and passes the language", () => {
		const { html } = md('```rust\nlet a = "<b>"; // **no**\n```');
		expect(html).toBe(
			'<pre data-lang="rust">let a = &quot;&lt;b&gt;&quot;; // **no**</pre>',
		);
	});

	test("an unterminated fence is an error with its line", () => {
		expect(() => md("text\n\n```ts\nlet x = 1;")).toThrow(MarkdownError);
		try {
			md("a\n\n```\nb");
		} catch (e) {
			expect((e as MarkdownError).line).toBe(3);
		}
	});

	test("NUL in the source is refused", () => {
		expect(() => md("a\u0000b")).toThrow("NUL");
	});

	test("tables: alignment classes, code with pipes, short rows padded", () => {
		const { html } = md("| a | b |\n|:--|--:|\n| `x|y` | 2 |\n| only |");
		expect(html).toContain('<th class="al-right">b</th>');
		expect(html).toContain("<code>x|y</code>");
		expect(html).toContain("<td>only</td><td");
		expect(html).not.toContain("style=");
	});

	test("tables: an escaped pipe is a literal pipe, in code and in text (GFM)", () => {
		const { html } = md(
			"| c | s |\n|---|---|\n| a | `\\\\|\\\\|/\\|` |\n| t | x \\| y |",
		);
		// The stroke string \|\|/| : each escaped pipe loses its backslash, other backslashes stay.
		expect(html).toContain("<td><code>\\|\\|/|</code></td>");
		expect(html).toContain("<td>x | y</td>");
		expect(html.match(/<tr>/g)?.length).toBe(3);
	});

	test("a table whose separator doesn't match is refused", () => {
		expect(() => md("| a | b |\n|---|\n| 1 | 2 |")).toThrow("separator");
	});

	test("lists: ordered with start, nested, loose items", () => {
		expect(md("3. a\n4. b").html).toBe(
			'<ol start="3"><li>a</li><li>b</li></ol>',
		);
		expect(md("- a\n  - b\n- c").html).toBe(
			"<ul><li>a<ul><li>b</li></ul></li><li>c</li></ul>",
		);
		expect(md("- a\n  more\n- b").html).toBe(
			"<ul><li>a more</li><li>b</li></ul>",
		);
	});

	test("block quotes and rules", () => {
		expect(md("> **Note** x").html).toBe(
			"<blockquote><p><strong>Note</strong> x</p></blockquote>",
		);
		expect(md("a\n\n---\n\nb").html).toBe("<p>a</p>\n<hr>\n<p>b</p>");
	});

	test("empty input renders nothing", () => {
		expect(md("")).toEqual({ title: "", summary: "", html: "", headings: [] });
		expect(md("\n\n  \n").html).toBe("");
	});
});

describe("inline", () => {
	test("code spans are literal, even with markdown inside", () => {
		expect(md("`**a** [b](c)`").html).toBe("<p><code>**a** [b](c)</code></p>");
		expect(md("`` a`b ``").html).toBe("<p><code>a`b</code></p>");
	});

	test("emphasis does not trigger inside words or on lone stars", () => {
		expect(md("snake_case_name and 2 * 3 * 4").html).toBe(
			"<p>snake_case_name and 2 * 3 * 4</p>",
		);
		expect(md("*a* _b_ **c**").html).toBe(
			"<p><em>a</em> <em>b</em> <strong>c</strong></p>",
		);
	});

	test("backslash escapes stay literal", () => {
		expect(md("\\*not em\\* and \\|").html).toBe("<p>*not em* and |</p>");
	});

	test("plainText strips tags and decodes the escapes it made", () => {
		expect(plainText("<b>a &amp; b</b>  &lt;c&gt;")).toBe("a & b <c>");
	});
});
