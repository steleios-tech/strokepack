import { describe, expect, test } from "bun:test";
import {
	checkDescription,
	checkImage,
	checkKeywords,
	checkOrigin,
	checkTitle,
	MAX_DESCRIPTION,
	MAX_KEYWORDS,
	MAX_TITLE,
	pageUrl,
	renderSeoHead,
	Seo,
	type SeoConfig,
	safeJson,
} from "../../site/src/Seo.ts";

const config = (over: Partial<SeoConfig> = {}): SeoConfig => ({
	url: "https://example.org",
	author: "Owner",
	keywords: ["OTA updates"],
	pages: {},
	...over,
});

/** The first 24 bytes of a PNG: signature, then the IHDR chunk's width and height. */
function pngHeader(width: number, height: number): Uint8Array {
	const b = new Uint8Array(33);
	b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
	const v = new DataView(b.buffer);
	v.setUint32(8, 13);
	b.set([0x49, 0x48, 0x44, 0x52], 12); // "IHDR"
	v.setUint32(16, width);
	v.setUint32(20, height);
	return b;
}

describe("checkImage", () => {
	const img = {
		path: "og-image.png",
		width: 1200,
		height: 630,
		alt: "Preview",
	};

	test("accepts a PNG of the stated size", () => {
		expect(() => checkImage(img, pngHeader(1200, 630))).not.toThrow();
	});
	test("refuses a PNG of another size", () => {
		expect(() => checkImage(img, pngHeader(1045, 531))).toThrow(
			"is 1045x531, settings say 1200x630",
		);
	});
	test.each([
		new Uint8Array(0),
		new TextEncoder().encode("<svg></svg> not a png at all"),
	])("refuses a file that is not a PNG", (bytes) => {
		expect(() => checkImage(img, bytes)).toThrow("is not a PNG file");
	});
	test.each([
		"../og.png",
		"og image.png",
		"og.jpg",
		"/og.png",
		"OG.png",
		".png",
	])("refuses path %p", (path) => {
		expect(() => checkImage({ ...img, path }, pngHeader(1200, 630))).toThrow(
			"plain .png file name",
		);
	});
	test.each([
		[0, 630],
		[1200.5, 630],
		[1200, 199],
		[5000, 630],
	])("refuses size %p x %p", (width, height) => {
		expect(() =>
			checkImage({ ...img, width, height }, pngHeader(1200, 630)),
		).toThrow("whole number from 200 to 4096");
	});
	test.each(["", "   ", "a".repeat(301), "line\nbreak"])(
		"refuses alt text %p",
		(alt) => {
			expect(() => checkImage({ ...img, alt }, pngHeader(1200, 630))).toThrow(
				"alt text",
			);
		},
	);
});

describe("checkOrigin", () => {
	test.each([
		"https://strokepack.io",
		"https://a.example.org",
		"https://x-y.io",
	])("accepts %p", (u) => {
		expect(checkOrigin(u)).toBe(u);
	});
	test.each([
		"http://strokepack.io",
		"https://strokepack.io/",
		"https://strokepack.io/docs",
		"https://strokepack.io?x",
		"https://user@strokepack.io",
		"https://localhost",
		"https://-bad.io",
		"https://Strokepack.io",
		"javascript:alert(1)",
		"",
	])("refuses %p", (u) => {
		expect(() => checkOrigin(u)).toThrow("site url must be https://host");
	});
});

describe("checkTitle", () => {
	test("accepts a title up to the limit", () => {
		expect(checkTitle("a".repeat(MAX_TITLE), "p")).toHaveLength(MAX_TITLE);
	});
	test.each(["", " padded", "padded "])("refuses empty or padded %p", (t) => {
		expect(() => checkTitle(t, "p")).toThrow("empty or padded");
	});
	test("refuses a title over the limit", () => {
		expect(() => checkTitle("a".repeat(MAX_TITLE + 1), "p")).toThrow(
			"longer than",
		);
	});
	test("refuses control characters", () => {
		expect(() => checkTitle("a\u0007b", "p")).toThrow("control character");
	});
});

describe("checkDescription", () => {
	test("accepts and trims", () => {
		expect(checkDescription("  text  ", "p")).toBe("text");
	});
	test("accepts exactly the limit", () => {
		expect(checkDescription("a".repeat(MAX_DESCRIPTION), "p")).toHaveLength(
			MAX_DESCRIPTION,
		);
	});
	test.each(["", "   "])("refuses empty %p", (d) => {
		expect(() => checkDescription(d, "p")).toThrow("description is empty");
	});
	test("refuses over the limit", () => {
		expect(() =>
			checkDescription("a".repeat(MAX_DESCRIPTION + 1), "p"),
		).toThrow("longer than");
	});
	test("refuses control characters", () => {
		expect(() => checkDescription("a\nb", "p")).toThrow("control character");
	});
});

describe("checkKeywords", () => {
	test("accepts normal keywords and an empty list", () => {
		expect(checkKeywords(["Mender", "ML-DSA-65", "Lean 4"], "p")).toHaveLength(
			3,
		);
		expect(checkKeywords([], "p")).toEqual([]);
	});
	test.each(["a,b", 'a"b', "<b>", "a\tb"])("refuses %p", (k) => {
		expect(() => checkKeywords([k], "p")).toThrow(
			"has a comma, quote, angle bracket or control character",
		);
	});
	test.each(["", " a", "a "])("refuses empty or padded %p", (k) => {
		expect(() => checkKeywords([k], "p")).toThrow("empty or padded");
	});
	test("refuses a keyword over the limit", () => {
		expect(() => checkKeywords(["a".repeat(61)], "p")).toThrow("too long");
	});
	test("refuses duplicates, ignoring case", () => {
		expect(() => checkKeywords(["Rust", "rust"], "p")).toThrow("listed twice");
	});
	test("refuses too many keywords", () => {
		const many = Array.from({ length: MAX_KEYWORDS + 1 }, (_, i) => `k${i}`);
		expect(() => checkKeywords(many, "p")).toThrow(`more than ${MAX_KEYWORDS}`);
	});
});

describe("pageUrl", () => {
	test("index is the bare origin; other pages keep their path", () => {
		expect(pageUrl("https://e.org", "index.html")).toBe("https://e.org/");
		expect(pageUrl("https://e.org", "docs/cli.html")).toBe(
			"https://e.org/docs/cli.html",
		);
	});
	test.each([
		"/abs.html",
		"../up.html",
		"a/../b.html",
		"a b.html",
		'a".html',
		"a?x",
		"a#x",
		"a\\b",
	])("refuses %p", (o) => {
		expect(() => pageUrl("https://e.org", o)).toThrow("invalid page path");
	});
});

describe("safeJson", () => {
	test("cannot close the script element or start a comment", () => {
		const out = safeJson({ x: "</script><!-- &   " });
		expect(out).not.toContain("<");
		expect(out).not.toContain(">");
		expect(out).not.toContain("&");
		expect(out).not.toContain(" ");
		expect(out).not.toContain(" ");
		expect(JSON.parse(out)).toEqual({ x: "</script><!-- &   " });
	});
});

describe("Seo", () => {
	test("a valid config has no problems", () => {
		const seo = new Seo(
			config({
				pages: { "a.html": { title: "T", description: "D", keywords: ["k"] } },
			}),
		);
		expect(seo.problems(new Set(["index.html", "a.html"]))).toEqual([]);
	});

	test("page keywords that repeat a site keyword are a problem", () => {
		const seo = new Seo(
			config({ pages: { "a.html": { keywords: ["ota updates"] } } }),
		);
		expect(seo.problems(new Set(["a.html"])).join()).toContain("listed twice");
	});

	test("an empty author is a problem", () => {
		expect(
			new Seo(config({ author: " " })).problems(new Set()).join(),
		).toContain("author is empty");
	});

	test("head uses the override, else the fallback, and clips long text at a word", () => {
		const seo = new Seo(
			config({ pages: { "a.html": { title: "Custom", description: "Mine" } } }),
		);
		expect(seo.head("a.html", "fallback", "n")).toMatchObject({
			title: "Custom",
			description: "Mine",
			canonical: "https://example.org/a.html",
		});
		const long = `${"word ".repeat(60)}end`;
		const h = seo.head("b.html", long, "n");
		expect(h.title).toBeUndefined();
		expect(h.description.length).toBeLessThanOrEqual(160);
		expect(h.description.endsWith("…")).toBe(true);
		expect(h.description).not.toContain("  ");
	});

	test("software JSON-LD names the repo, licence URL and author", () => {
		const seo = new Seo(config());
		const ld = JSON.parse(
			seo.softwareJsonLd({
				name: "n",
				description: "d",
				version: "1",
				repo: "https://github.com/o/r",
				license: "Apache-2.0",
			}),
		);
		expect(ld["@type"]).toBe("SoftwareSourceCode");
		expect(ld.license).toBe("https://www.apache.org/licenses/LICENSE-2.0");
		expect(ld.author).toEqual({
			"@type": "Person",
			name: "Owner",
			url: "https://example.org/about.html",
		});
	});

	test("software JSON-LD refuses an unknown licence", () => {
		expect(() =>
			new Seo(config()).softwareJsonLd({
				name: "n",
				description: "d",
				version: "1",
				repo: "https://github.com/o/r",
				license: "Custom",
			}),
		).toThrow("no licence URL");
	});

	test("sitemap lists the home page first, each page once", () => {
		const map = new Seo(config()).sitemap([
			"b.html",
			"index.html",
			"a.html",
			"a.html",
		]);
		const locs = [...map.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
		expect(locs).toEqual([
			"https://example.org/",
			"https://example.org/a.html",
			"https://example.org/b.html",
		]);
		expect(map.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
	});

	test("robots allows everything and points at the sitemap", () => {
		expect(new Seo(config()).robots()).toBe(
			"User-agent: *\nAllow: /\n\nSitemap: https://example.org/sitemap.xml\n",
		);
	});
});

describe("renderSeoHead", () => {
	test("with a picture: og:image tags and a large Twitter card", () => {
		const html = renderSeoHead(
			{
				canonical: "https://e.org/",
				description: "d",
				keywords: [],
				author: "a",
				siteName: "n",
				jsonLd: "",
				image: {
					url: "https://e.org/og-image.png",
					width: 1200,
					height: 630,
					alt: 'A "sphere" <3',
				},
			},
			"T",
		);
		expect(html).toContain(
			'<meta property="og:image" content="https://e.org/og-image.png">',
		);
		expect(html).toContain('<meta property="og:image:width" content="1200">');
		expect(html).toContain('<meta property="og:image:height" content="630">');
		expect(html).toContain(
			'<meta property="og:image:type" content="image/png">',
		);
		expect(html).toContain(
			'<meta property="og:image:alt" content="A &quot;sphere&quot; &lt;3">',
		);
		expect(html).toContain(
			'<meta name="twitter:card" content="summary_large_image">',
		);
		expect(html).toContain(
			'<meta name="twitter:image" content="https://e.org/og-image.png">',
		);
	});

	test("without a picture: a small Twitter card and no image tags", () => {
		const html = renderSeoHead(
			{
				canonical: "https://e.org/",
				description: "d",
				keywords: [],
				author: "a",
				siteName: "n",
				jsonLd: "",
			},
			"T",
		);
		expect(html).toContain('<meta name="twitter:card" content="summary">');
		expect(html).not.toContain("og:image");
		expect(html).not.toContain("twitter:image");
	});

	test("escapes every value and omits JSON-LD when there is none", () => {
		const html = renderSeoHead(
			{
				canonical: "https://e.org/a.html",
				description: 'say "hi" <b>',
				keywords: ["a", "b"],
				author: "A & B",
				siteName: "n",
				jsonLd: "",
			},
			"T <x>",
		);
		expect(html).toContain('<meta property="og:title" content="T &lt;x&gt;">');
		expect(html).toContain(
			'<meta name="twitter:description" content="say &quot;hi&quot; &lt;b&gt;">',
		);
		expect(html).toContain('<meta name="author" content="A &amp; B">');
		expect(html).toContain('<meta name="keywords" content="a, b">');
		expect(html).not.toContain("ld+json");
	});
});
