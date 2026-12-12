import { describe, expect, test } from "bun:test";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	PrismCodeRenderer,
	splitLines,
	UnknownLanguageError,
} from "../../site/src/CodeBlock.ts";
import { ISSUE_FORMS, issueFormLink } from "../../site/src/FeedbackPage.ts";
import { CSP, Layout, rel } from "../../site/src/Layout.ts";
import {
	BuildError,
	SiteBuilder,
	type SiteInput,
} from "../../site/src/SiteBuilder.ts";
import {
	resolveRequest,
	SECURITY_HEADERS,
	StaticServer,
} from "../../site/src/StaticServer.ts";

/** The first bytes of a PNG: signature, then the IHDR chunk's width and height. */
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

describe("code blocks", () => {
	const r = new PrismCodeRenderer();

	test("numbers every line and labels the language", () => {
		const html = r.render("fn main() {}\nlet x = 1;", "rust");
		expect(html).toContain('data-lang="rust"');
		expect(html).toContain('<span class="code-lang lang-rust">Rust</span>');
		expect(html.match(/class="ln"/g)?.length).toBe(2);
		expect(html).toContain('<span class="ln" aria-hidden="true">2</span>');
		expect(html).toContain('class="token keyword">fn</span>');
	});

	test("every supported language highlights, including Lean", () => {
		const samples: Record<string, string> = {
			bash: "echo 1",
			powershell: "$x = 1",
			ts: "const x = 1;",
			js: "let x = 1;",
			json: '{"a": 1}',
			go: "var x = 1",
			python: "x = 1",
			php: "<?php $x = 1;",
			java: "int x = 1;",
			toml: "a = 1",
			yaml: "a: 1",
			latex: "\\frac{1}{2}",
			lean: "def x := 1",
		};
		for (const [lang, code] of Object.entries(samples)) {
			expect(r.render(code, lang)).toContain("token");
		}
		expect(r.render("theorem t : True := by trivial", "lean")).toContain(
			'token keyword">theorem',
		);
	});

	test("text blocks are escaped, not highlighted", () => {
		const html = r.render("<script>x</script>", "text");
		expect(html).toContain("&lt;script&gt;");
		expect(html).not.toContain("<script>");
	});

	test("code is escaped inside highlighted blocks too", () => {
		expect(r.render('let s = "</code><script>";', "rust")).not.toContain(
			"<script>",
		);
	});

	test("an unknown language fails instead of losing highlighting", () => {
		expect(() => r.render("x", "cobol")).toThrow(UnknownLanguageError);
	});

	test("lines are not joined by newlines (no blank rows inside <pre>)", () => {
		expect(r.render("a\nb", "text")).not.toContain("</span>\n<span");
	});

	test("splitLines reopens spans that cross lines", () => {
		expect(splitLines('<span class="c">/* a\nb */</span> x')).toEqual([
			'<span class="c">/* a</span>',
			'<span class="c">b */</span> x',
		]);
		expect(splitLines("")).toEqual([""]);
	});

	test("splitLines refuses unbalanced or unexpected markup", () => {
		expect(() => splitLines("</span>")).toThrow("unbalanced");
		expect(() => splitLines('<span class="a">x')).toThrow("unclosed");
		expect(() => splitLines("<b>x</b>")).toThrow("unexpected");
	});
});

describe("layout", () => {
	test("relative links work from any depth", () => {
		expect(rel("index.html", "docs/cli.html")).toBe("docs/cli.html");
		expect(rel("docs/cli.html", "index.html")).toBe("../index.html");
		expect(rel("docs/cli.html", "docs/cli.html")).toBe("cli.html");
	});

	test("pages carry the CSP and escape their title", () => {
		const html = new Layout().render({
			out: "docs/x.html",
			title: '<x> "y"',
			description: "d",
			bodyHtml: "<p>b</p>",
			siteName: "s",
			tagline: "t",
			version: "1",
			license: "Apache-2.0",
			copyright: "© 2026 <A&B>",
			repo: "https://github.com/o/r",
			nav: [{ label: "Docs", out: "docs/x.html" }],
			footer: [
				{
					title: "Docs <&>",
					links: [
						{ label: "Here", out: "docs/x.html" },
						{ label: "Home", out: "index.html" },
						{ label: "Issues", repoPath: "/issues" },
					],
				},
			],
			kind: "page",
		});
		expect(html).toContain(`content="${CSP.replaceAll("'", "&#39;")}"`);
		expect(html).toContain("<title>&lt;x&gt; &quot;y&quot; · s</title>");
		expect(html).toContain("<p>© 2026 &lt;A&amp;B&gt; Licensed under");
		expect(html).toContain(
			'href="https://github.com/o/r/blob/main/LICENSE" target="_blank"',
		);
		// Footer: escaped titles, relative links, current page marked, repo links open a new tab.
		expect(html).toContain("<h2>Docs &lt;&amp;&gt;</h2>");
		expect(html).toContain('<a href="x.html" aria-current="page">Here</a>');
		expect(html).toContain('<a href="../index.html">Home</a>');
		expect(html).toContain(
			'<a class="ext" href="https://github.com/o/r/issues" target="_blank" rel="noopener noreferrer">Issues</a>',
		);
		expect(html).toContain(
			'<a class="gh-link" href="https://github.com/o/r" target="_blank" rel="noopener noreferrer">',
		);
		expect(html).toContain('href="../assets/style.css"');
		expect(CSP).toContain("default-src 'none'");
		expect(CSP).not.toContain("unsafe-inline");
		// The script makes no requests at all, and forms never post anywhere.
		expect(CSP).not.toContain("connect-src");
		expect(CSP).toContain("form-action 'none'");
	});
});

describe("site builder", () => {
	const make = () => {
		const root = mkdtempSync(join(tmpdir(), "site-"));
		mkdirSync(join(root, "docs"));
		mkdirSync(join(root, "assets"));
		writeFileSync(join(root, "assets", "style.css"), "body{}");
		writeFileSync(join(root, "docs", "a.md"), "# A\n\nSee [b](b.md#part).\n");
		writeFileSync(join(root, "docs", "b.md"), "# B\n\n## Part\n\ntext\n");
		// Pages the home template links to.
		for (const n of [
			"getting-started",
			"security",
			"use-cases",
			"compare",
			"about",
		]) {
			writeFileSync(join(root, "docs", `${n}.md`), `# ${n}\n`);
		}
		const input: SiteInput = {
			repoRoot: root,
			outDir: join(root, "dist"),
			assetsDir: join(root, "assets"),
			staticDir: join(root, "static"),
			site: {
				name: "n",
				tagline: "t",
				license: "Apache-2.0",
				copyright: "Copyright 2026 Owner",
				repo: "https://github.com/steleios-tech/strokepack",
				version: "1",
			},
			docs: [
				{
					title: "S",
					pages: [
						{ src: "docs/a.md", out: "docs/a.html", label: "A" },
						{ src: "docs/b.md", out: "docs/b.html", label: "B" },
					],
				},
			],
			pages: [
				{
					src: "docs/getting-started.md",
					out: "docs/getting-started.html",
					label: "G",
				},
				{ src: "docs/security.md", out: "docs/security.html", label: "S" },
				{ src: "docs/use-cases.md", out: "use-cases.html", label: "U" },
				{ src: "docs/compare.md", out: "compare.html", label: "C" },
				{ src: "docs/about.md", out: "about.html", label: "About" },
			],
			nav: [{ label: "Docs", out: "docs/a.html" }],
			seo: {
				url: "https://example.org",
				author: "Owner",
				keywords: ["OTA updates", "IoT"],
				pages: {
					"compare.html": {
						title: "n vs Mender & <RAUC>",
						description: "Compared with Mender and RAUC.",
						keywords: ["Mender"],
					},
				},
			},
			footer: [
				{
					title: "F",
					links: [
						{ label: "A", out: "docs/a.html" },
						{ label: "Code", repoPath: "" },
					],
				},
			],
			home: {
				hero: {
					eyebrow: "e",
					badges: ["Apache-2.0", "<b>"],
					title: "h",
					lead: "l",
					primary: { label: "p", out: "docs/a.html" },
					secondary: { label: "s", out: "docs/b.html" },
				},
				strengths: [],
				quickstart: { lang: "bash", title: "q", code: "echo hi" },
				steps: [],
				iot: [{ title: "Offline", body: "no network", icon: "offline" }],
				numbers: [],
				useCases: [],
				limits: ["none"],
			},
		};
		return { root, input };
	};
	const builder = new SiteBuilder(new PrismCodeRenderer());

	test("builds pages with resolved links and copied assets", () => {
		const { root, input } = make();
		expect(builder.build(input).pages).toBe(8);
		expect(
			readFileSync(join(root, "dist", "docs", "a.html"), "utf8"),
		).toContain('href="b.html#part"');
		expect(
			readFileSync(join(root, "dist", "assets", "style.css"), "utf8"),
		).toBe("body{}");
		rmSync(root, { recursive: true, force: true });
	});

	test("home page shows the Rust badge, IoT points and the sphere module, escaped", () => {
		const { root, input } = make();
		builder.build(input);
		const home = readFileSync(join(root, "dist", "index.html"), "utf8");
		expect(home).toContain("Built in Rust");
		expect(home).toContain('class="rust-icon"');
		expect(home).toContain("CC-BY 4.0");
		expect(home).toContain(
			'href="https://github.com/steleios-tech/strokepack" target="_blank" rel="noopener noreferrer"',
		);
		expect(home).toContain("View on GitHub");
		expect(home).toContain(
			'<p class="creator">Created by <a href="about.html">Stephen Williams</a>',
		);
		expect(home.match(/class="btn btn-gh"/g)?.length).toBe(2);
		// Every link that opens a new tab must also cut the opener and referrer.
		for (const tag of home.match(/<a [^>]*target="_blank"[^>]*>/g) ?? [])
			expect(tag).toContain('rel="noopener noreferrer"');
		// Header, hero button, closing "View on GitHub", footer "Star", footer "Code" link and licence.
		expect(home.match(/target="_blank"/g)?.length).toBe(6);
		expect(home).toContain("Offline");
		expect(home).toContain("&lt;b&gt;");
		expect(home).not.toContain("<b>");
		expect(home).toContain('<script type="module" src="assets/sphere.js">');
		rmSync(root, { recursive: true, force: true });
	});

	test("every page gets canonical, Open Graph and keyword tags; sitemap and robots are written", () => {
		const { root, input } = make();
		builder.build(input);
		const home = readFileSync(join(root, "dist", "index.html"), "utf8");
		expect(home).toContain(
			'<link rel="canonical" href="https://example.org/">',
		);
		expect(home).toContain(
			'<meta property="og:url" content="https://example.org/">',
		);
		expect(home).toContain('<meta name="keywords" content="OTA updates, IoT">');
		expect(home).toContain(
			'<script type="application/ld+json">{"@context":"https://schema.org"',
		);
		expect(home).toContain(
			'"codeRepository":"https://github.com/steleios-tech/strokepack"',
		);
		const cmp = readFileSync(join(root, "dist", "compare.html"), "utf8");
		// The override replaces the title and description, escaped.
		expect(cmp).toContain("<title>n vs Mender &amp; &lt;RAUC&gt;</title>");
		expect(cmp).toContain(
			'<meta property="og:title" content="n vs Mender &amp; &lt;RAUC&gt;">',
		);
		expect(cmp).toContain(
			'<meta name="description" content="Compared with Mender and RAUC.">',
		);
		expect(cmp).toContain(
			'<meta name="keywords" content="OTA updates, IoT, Mender">',
		);
		expect(cmp).toContain(
			'<link rel="canonical" href="https://example.org/compare.html">',
		);
		expect(cmp).not.toContain("application/ld+json");
		const doc = readFileSync(join(root, "dist", "docs", "a.html"), "utf8");
		expect(doc).toContain("<title>A · n</title>");
		expect(doc).toContain('<meta name="keywords" content="OTA updates, IoT">');
		const map = readFileSync(join(root, "dist", "sitemap.xml"), "utf8");
		expect(map).toContain("<loc>https://example.org/</loc>");
		expect(map).toContain("<loc>https://example.org/docs/b.html</loc>");
		expect(map.match(/<loc>/g)?.length).toBe(8);
		expect(readFileSync(join(root, "dist", "robots.txt"), "utf8")).toBe(
			"User-agent: *\nAllow: /\n\nSitemap: https://example.org/sitemap.xml\n",
		);
		rmSync(root, { recursive: true, force: true });
	});

	test("the preview picture is copied to the site root and named on every page", () => {
		const { root, input } = make();
		mkdirSync(join(root, "static"));
		writeFileSync(join(root, "static", "og-image.png"), pngHeader(1200, 630));
		input.seo.image = {
			path: "og-image.png",
			width: 1200,
			height: 630,
			alt: "Preview",
		};
		builder.build(input);
		expect(readFileSync(join(root, "dist", "og-image.png")).length).toBe(33);
		for (const page of ["index.html", "compare.html", join("docs", "a.html")]) {
			const html = readFileSync(join(root, "dist", page), "utf8");
			expect(html).toContain(
				'<meta property="og:image" content="https://example.org/og-image.png">',
			);
			expect(html).toContain(
				'<meta name="twitter:card" content="summary_large_image">',
			);
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("a wrong-sized or missing preview picture and odd static files fail the build", () => {
		const { root, input } = make();
		mkdirSync(join(root, "static"));
		writeFileSync(join(root, "static", "og-image.png"), pngHeader(800, 600));
		writeFileSync(join(root, "static", "run.sh"), "echo");
		writeFileSync(join(root, "static", "compare.txt"), "x");
		input.seo.image = {
			path: "og-image.png",
			width: 1200,
			height: 630,
			alt: "Preview",
		};
		const fail = () => {
			try {
				builder.build(input);
				throw new Error("build should have failed");
			} catch (e) {
				return (e as BuildError).problems.join(" | ");
			}
		};
		const p = fail();
		expect(p).toContain("seo: og-image.png is 800x600, settings say 1200x630");
		expect(p).toContain("static: run.sh: only plain .png or .txt file names");
		input.seo.image = {
			path: "other.png",
			width: 1200,
			height: 630,
			alt: "Preview",
		};
		expect(fail()).toContain("seo: other.png is not in the static folder");
		rmSync(root, { recursive: true, force: true });
	});

	test("the feedback page is built with its GitHub issue links, linked pages and sitemap entry", () => {
		const { root, input } = make();
		input.feedback = {
			privacy: "use-cases.html",
			security: "docs/security.html",
		};
		const report = builder.build(input);
		expect(report.pages).toBe(9);
		const html = readFileSync(join(root, "dist", "feedback.html"), "utf8");
		// No form and nothing posted: every way to send feedback is a GitHub issue form.
		expect(html).not.toContain("<form");
		for (const t of ["feedback.yml", "finding.yml", "idea.yml"])
			expect(html).toContain(
				`href="https://github.com/steleios-tech/strokepack/issues/new?template=${t}" target="_blank" rel="noopener noreferrer"`,
			);
		expect(html).toContain('<a href="use-cases.html">privacy notice</a>');
		expect(html).toContain(
			'<a href="docs/security.html">vulnerability policy</a>',
		);
		expect(readFileSync(join(root, "dist", "sitemap.xml"), "utf8")).toContain(
			"<loc>https://example.org/feedback.html</loc>",
		);
		rmSync(root, { recursive: true, force: true });
	});

	test("the feedback page needs its privacy and security pages to exist", () => {
		const { root, input } = make();
		input.feedback = { privacy: "privacy.html", security: "docs/nope.html" };
		try {
			builder.build(input);
			throw new Error("build should have failed");
		} catch (e) {
			const p = (e as BuildError).problems.join("\n");
			expect(p).toContain(
				"feedback: privacy page privacy.html is not a page of the site",
			);
			expect(p).toContain(
				"feedback: security page docs/nope.html is not a page of the site",
			);
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("SEO settings for unknown pages or with bad values fail the build", () => {
		const { root, input } = make();
		input.seo = {
			url: "http://example.org/",
			author: "Owner",
			keywords: ["a,b"],
			pages: { "nope.html": { title: "" } },
		};
		try {
			builder.build(input);
			throw new Error("build should have failed");
		} catch (e) {
			const p = (e as BuildError).problems.join("\n");
			expect(p).toContain("seo: site url must be https://host");
			expect(p).toContain('seo: site: keyword "a,b" has a comma');
			expect(p).toContain("seo: settings for unknown page nope.html");
			expect(p).toContain("seo: nope.html: title is empty");
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("footer links to unknown pages, bad repo paths and empty columns fail the build", () => {
		const { root, input } = make();
		input.footer = [
			{ title: "Bad", links: [{ label: "Gone", out: "docs/nope.html" }] },
			{ title: "Repo", links: [{ label: "Up", repoPath: "/../evil" }] },
			{ title: "Empty", links: [] },
		];
		try {
			builder.build(input);
			throw new Error("build should have failed");
		} catch (e) {
			const p = (e as BuildError).problems.join("\n");
			expect(p).toContain("footer: links to unknown page docs/nope.html");
			expect(p).toContain("footer: invalid repository path: /../evil");
			expect(p).toContain('footer: column "Empty" has no links');
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("a missing anchor, a broken link and a missing source all fail, together", () => {
		const { root, input } = make();
		writeFileSync(
			join(root, "docs", "a.md"),
			"# A\n\n[b](b.md#nope) [c](c.md)\n",
		);
		input.docs[0]?.pages.push({
			src: "docs/gone.md",
			out: "docs/gone.html",
			label: "G",
		});
		expect(() => builder.build(input)).toThrow(BuildError);
		input.docs[0]?.pages.pop();
		try {
			builder.build(input);
		} catch (e) {
			const p = (e as BuildError).problems.join("\n");
			expect(p).toContain("no heading #nope");
			expect(p).toContain("broken link c.md");
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("paths outside the repo are refused before anything is written", () => {
		const { root, input } = make();
		for (const bad of ["../x.md", "/etc/passwd", "C:/x.md", "docs\\a.md", ""]) {
			const i = structuredClone(input);
			i.docs[0]?.pages.push({ src: bad, out: "docs/z.html", label: "Z" });
			expect(() => builder.build(i)).toThrow(BuildError);
		}
		rmSync(root, { recursive: true, force: true });
	});

	test("refuses to clean an output folder outside the repo", () => {
		const { root, input } = make();
		expect(() => builder.build({ ...input, outDir: tmpdir() })).toThrow(
			"refusing to clean",
		);
		expect(() => builder.build({ ...input, outDir: root })).toThrow(
			"refusing to clean",
		);
		rmSync(root, { recursive: true, force: true });
	});

	test("a home page link to an unknown page fails the build", () => {
		const { root, input } = make();
		input.home.hero.primary.out = "docs/missing.html";
		expect(() => builder.build(input)).toThrow("unknown page");
		rmSync(root, { recursive: true, force: true });
	});
});

describe("preview server", () => {
	const root = mkdtempSync(join(tmpdir(), "serve-"));
	mkdirSync(join(root, "docs"));
	writeFileSync(join(root, "index.html"), "<p>home</p>");
	writeFileSync(join(root, "docs", "a.html"), "<p>a</p>");
	writeFileSync(join(root, "secret.key"), "k");
	writeFileSync(join(root, "og-image.png"), pngHeader(1200, 630));
	writeFileSync(join(root, "sitemap.xml"), "<urlset/>");
	const server = new StaticServer(root);
	const get = (path: string, method = "GET") =>
		server.handle(new Request(`http://127.0.0.1${path}`, { method }));

	test("serves files and folder index pages", () => {
		expect(resolveRequest(root, "/")).toBe(join(root, "index.html"));
		expect(resolveRequest(root, "/docs/a.html")).toBe(
			join(root, "docs", "a.html"),
		);
	});

	test("refuses traversal, encodings, NUL, backslashes and unknown types", () => {
		for (const p of [
			"/../x.html",
			"/docs/../../x",
			"/%2e%2e/x.html",
			"/a%00.html",
			"/docs\\a.html",
			"/%5c..%5cx",
			"/secret.key",
			"/%E0%A4%A",
			"/missing.html",
		]) {
			expect(resolveRequest(root, p)).toBeNull();
		}
	});

	test("responses carry the security headers; only GET and HEAD", async () => {
		const ok = get("/");
		expect(ok.status).toBe(200);
		expect(await ok.text()).toBe("<p>home</p>");
		for (const [k, v] of Object.entries(SECURITY_HEADERS))
			expect(ok.headers.get(k)).toBe(v);
		expect(ok.headers.get("Content-Security-Policy")).toContain(
			"frame-ancestors 'none'",
		);
		expect(get("/", "POST").status).toBe(405);
		expect(get("/secret.key").status).toBe(404);
	});

	test("serves the preview picture and the sitemap with their types", () => {
		const png = get("/og-image.png");
		expect(png.status).toBe(200);
		expect(png.headers.get("Content-Type")).toBe("image/png");
		expect(png.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(get("/sitemap.xml").headers.get("Content-Type")).toBe(
			"application/xml; charset=utf-8",
		);
	});

	test("cleanup", () => {
		rmSync(root, { recursive: true, force: true });
	});
});

describe("issue form links", () => {
	const repo = "https://github.com/steleios-tech/strokepack";

	test("a plain .yml name makes a new-issue link with that form", () => {
		expect(issueFormLink(repo, "feedback.yml")).toBe(
			"https://github.com/steleios-tech/strokepack/issues/new?template=feedback.yml",
		);
	});

	test.each([
		"",
		"feedback",
		"feedback.yaml",
		"Feedback.yml",
		"../feedback.yml",
		"a/b.yml",
		"feedback.yml&title=x",
		'x".yml',
		"-x.yml",
		`${"a".repeat(42)}.yml`,
	])("the form name %p is refused", (name) => {
		expect(() => issueFormLink(repo, name)).toThrow("invalid issue form name");
	});

	test("a repository that is not a GitHub URL is refused", () => {
		expect(() =>
			issueFormLink("https://evil.example/o/r", "feedback.yml"),
		).toThrow();
	});

	test("the issue forms the page links to all exist in the repository", () => {
		for (const t of Object.values(ISSUE_FORMS))
			expect(existsSync(join(".github", "ISSUE_TEMPLATE", t))).toBe(true);
	});
});
