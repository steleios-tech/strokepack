import {
	copyFileSync,
	existsSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { dirname, join, posix, resolve, sep } from "node:path";
import type { DocPage, DocSection } from "../site.config.ts";
import { FeedbackPage } from "./FeedbackPage.ts";
import { checkRepoUrl } from "./GithubLink";
import { type HomeContent, HomePage } from "./HomePage.ts";
import {
	type FooterColumn,
	Layout,
	type NavLink,
	rel,
	repoLink,
} from "./Layout.ts";
import {
	type CodeRenderer,
	type LinkResolver,
	MarkdownRenderer,
	type RenderedDoc,
} from "./Markdown.ts";
import { checkImage, Seo, type SeoConfig } from "./Seo.ts";

export interface SiteInput {
	repoRoot: string;
	outDir: string;
	assetsDir: string;
	/** Files copied as they are to the site root (the link-preview picture). */
	staticDir: string;
	site: {
		name: string;
		tagline: string;
		license: string;
		copyright: string;
		version: string;
		repo: string;
	};
	docs: DocSection[];
	pages: DocPage[];
	nav: NavLink[];
	footer: FooterColumn[];
	seo: SeoConfig;
	home: HomeContent;
	/** The feedback form page (feedback.html), linking to these pages. Omit for no form. */
	feedback?: { privacy: string; security: string };
}

const FEEDBACK_OUT = "feedback.html";

export interface BuildReport {
	pages: number;
	/** Links to repo files that are not pages; rendered as plain text. */
	unlinked: string[];
}

/** One problem per line, so a failed build lists everything at once. */
export class BuildError extends Error {
	override readonly name = "BuildError";
	constructor(readonly problems: string[]) {
		super(`site build failed:\n  ${problems.join("\n  ")}`);
	}
}

interface AnchorCheck {
	from: string;
	targetOut: string;
	id: string;
}

/**
 * Builds the static site. It is strict: a missing source, a broken link, a
 * missing #anchor or an unknown code language fails the build, so the
 * published site never has dead ends.
 */
export class SiteBuilder {
	private readonly layout = new Layout();

	constructor(private readonly code: CodeRenderer) {}

	build(input: SiteInput): BuildReport {
		const problems: string[] = [];
		const unlinked: string[] = [];
		const all = [...input.docs.flatMap((s) => s.pages), ...input.pages];
		const bySrc = new Map<string, DocPage>();
		const outs = new Set<string>(["index.html"]);
		if (input.feedback) outs.add(FEEDBACK_OUT);
		for (const p of all) {
			this.checkRelative(p.src, "source");
			this.checkRelative(p.out, "output");
			if (bySrc.has(p.src)) problems.push(`${p.src}: listed twice`);
			if (outs.has(p.out)) problems.push(`${p.out}: two pages write it`);
			bySrc.set(p.src, p);
			outs.add(p.out);
			if (!existsSync(join(input.repoRoot, p.src)))
				problems.push(`${p.src}: source file missing`);
		}
		if (problems.length > 0) throw new BuildError(problems);

		const anchors: AnchorCheck[] = [];
		const ids = new Map<string, Set<string>>();
		const rendered: { page: DocPage; doc: RenderedDoc }[] = [];

		for (const page of all) {
			const resolver: LinkResolver = {
				resolve: (href) => {
					const hashAt = href.indexOf("#");
					const path = hashAt === -1 ? href : href.slice(0, hashAt);
					const hash = hashAt === -1 ? "" : href.slice(hashAt + 1);
					if (path === "") {
						anchors.push({
							from: page.src,
							targetOut: page.out,
							id: decodeURIComponent(hash),
						});
						return href;
					}
					const target = posix.normalize(
						posix.join(posix.dirname(page.src), path),
					);
					const hit = bySrc.get(target);
					if (hit) {
						if (hash !== "")
							anchors.push({
								from: page.src,
								targetOut: hit.out,
								id: decodeURIComponent(hash),
							});
						return rel(page.out, hit.out) + (hash === "" ? "" : `#${hash}`);
					}
					if (
						!target.startsWith("../") &&
						existsSync(join(input.repoRoot, target))
					) {
						unlinked.push(`${page.src} -> ${target}`);
						return null;
					}
					problems.push(`${page.src}: broken link ${href}`);
					return null;
				},
			};
			try {
				const doc = new MarkdownRenderer(this.code, resolver).render(
					readFileSync(join(input.repoRoot, page.src), "utf8"),
				);
				if (doc.title === "")
					problems.push(`${page.src}: no "# Title" heading`);
				ids.set(page.out, new Set(doc.headings.map((h) => h.id)));
				rendered.push({ page, doc });
			} catch (e) {
				problems.push(
					`${page.src}: ${e instanceof Error ? e.message : String(e)}`,
				);
			}
		}
		for (const a of anchors) {
			if (!ids.get(a.targetOut)?.has(a.id))
				problems.push(`${a.from}: no heading #${a.id} in ${a.targetOut}`);
		}
		let homeHtml = "";
		try {
			homeHtml = new HomePage(this.code).render(
				input.home,
				"index.html",
				outs,
				checkRepoUrl(input.site.repo),
			);
		} catch (e) {
			problems.push(`home: ${e instanceof Error ? e.message : String(e)}`);
		}
		let feedbackHtml = "";
		if (input.feedback) {
			const f = input.feedback;
			for (const [what, out] of [
				["privacy", f.privacy],
				["security", f.security],
			] as const)
				if (!outs.has(out))
					problems.push(
						`feedback: ${what} page ${out} is not a page of the site`,
					);
			try {
				feedbackHtml = new FeedbackPage().render({
					privacy: rel(FEEDBACK_OUT, f.privacy),
					security: rel(FEEDBACK_OUT, f.security),
					issues: repoLink(checkRepoUrl(input.site.repo), "/issues/new/choose"),
				});
			} catch (e) {
				problems.push(
					`feedback: ${e instanceof Error ? e.message : String(e)}`,
				);
			}
		}
		const seo = new Seo(input.seo);
		problems.push(...seo.problems(outs));
		const staticFiles = existsSync(input.staticDir)
			? readdirSync(input.staticDir)
			: [];
		for (const f of staticFiles) {
			if (!/^[a-z0-9][a-z0-9-]{0,60}\.(png|txt)$/.test(f))
				problems.push(`static: ${f}: only plain .png or .txt file names`);
			else if (outs.has(f) || ["sitemap.xml", "robots.txt"].includes(f))
				problems.push(`static: ${f}: clashes with a generated file`);
		}
		if (input.seo.image) {
			const img = input.seo.image;
			try {
				if (!staticFiles.includes(img.path))
					throw new Error(`${img.path} is not in the static folder`);
				checkImage(img, readFileSync(join(input.staticDir, img.path)));
			} catch (e) {
				problems.push(`seo: ${e instanceof Error ? e.message : String(e)}`);
			}
		}
		let homeJsonLd = "";
		try {
			homeJsonLd = seo.softwareJsonLd({
				name: input.site.name,
				description: input.site.tagline,
				version: input.site.version,
				repo: checkRepoUrl(input.site.repo),
				license: input.site.license,
			});
		} catch (e) {
			problems.push(`seo: ${e instanceof Error ? e.message : String(e)}`);
		}
		for (const col of input.footer) {
			if (col.links.length === 0)
				problems.push(`footer: column "${col.title}" has no links`);
			for (const l of col.links) {
				if ("out" in l) {
					if (!outs.has(l.out))
						problems.push(`footer: links to unknown page ${l.out}`);
				} else {
					try {
						repoLink(input.site.repo, l.repoPath);
					} catch (e) {
						problems.push(
							`footer: ${e instanceof Error ? e.message : String(e)}`,
						);
					}
				}
			}
		}
		if (problems.length > 0) throw new BuildError(problems);

		this.cleanOut(input.outDir, input.repoRoot);
		const sidebar = input.docs.map((s) => ({
			title: s.title,
			pages: s.pages.map((p) => ({ label: p.label, out: p.out })),
		}));
		const docOuts = new Set(
			input.docs.flatMap((s) => s.pages.map((p) => p.out)),
		);
		const common = {
			siteName: input.site.name,
			tagline: input.site.tagline,
			version: input.site.version,
			license: input.site.license,
			copyright: input.site.copyright,
			repo: input.site.repo,
			nav: input.nav,
			footer: input.footer,
		};

		this.write(
			input.outDir,
			"index.html",
			this.layout.render({
				...common,
				out: "index.html",
				title: input.site.name,
				description: input.site.tagline,
				seo: seo.head(
					"index.html",
					input.site.tagline,
					input.site.name,
					homeJsonLd,
				),
				bodyHtml: homeHtml,
				kind: "home",
				modules: ["sphere.js"],
			}),
		);
		if (input.feedback)
			this.write(
				input.outDir,
				FEEDBACK_OUT,
				this.layout.render({
					...common,
					out: FEEDBACK_OUT,
					title: "Send feedback",
					description: `Tell the maintainer of ${input.site.name} what works, what is missing and what would stop you using it.`,
					seo: seo.head(
						FEEDBACK_OUT,
						`Tell the maintainer of ${input.site.name} what works, what is missing and what would stop you using it.`,
						input.site.name,
					),
					bodyHtml: feedbackHtml,
					kind: "page",
				}),
			);
		for (const { page, doc } of rendered) {
			const isDoc = docOuts.has(page.out);
			this.write(
				input.outDir,
				page.out,
				this.layout.render({
					...common,
					out: page.out,
					title: doc.title,
					description: doc.summary || input.site.tagline,
					seo: seo.head(
						page.out,
						doc.summary || input.site.tagline,
						input.site.name,
					),
					bodyHtml: isDoc
						? doc.html
						: `<article class="prose prose-page">${doc.html}</article>`,
					kind: isDoc ? "doc" : "page",
					sidebar: isDoc ? sidebar : undefined,
					headings: doc.headings,
				}),
			);
		}
		mkdirSync(join(input.outDir, "assets"), { recursive: true });
		for (const f of readdirSync(input.assetsDir)) {
			copyFileSync(join(input.assetsDir, f), join(input.outDir, "assets", f));
		}
		for (const f of staticFiles)
			copyFileSync(join(input.staticDir, f), join(input.outDir, f));
		// For search engines: every page, and where to find the list.
		const pageOuts = [
			"index.html",
			...(input.feedback ? [FEEDBACK_OUT] : []),
			...rendered.map((r) => r.page.out),
		];
		writeFileSync(join(input.outDir, "sitemap.xml"), seo.sitemap(pageOuts));
		writeFileSync(join(input.outDir, "robots.txt"), seo.robots());
		return {
			pages: rendered.length + 1 + (input.feedback ? 1 : 0),
			unlinked,
		};
	}

	private checkRelative(p: string, what: string): void {
		if (
			p === "" ||
			p.startsWith("/") ||
			p.includes("\\") ||
			p.split("/").includes("..") ||
			/^[a-z]:/i.test(p)
		) {
			throw new BuildError([
				`${what} path must be relative and inside the repo: ${p}`,
			]);
		}
	}

	/** Removes the old output, but only if it is a folder inside the repo. */
	private cleanOut(outDir: string, repoRoot: string): void {
		const out = resolve(outDir);
		const root = resolve(repoRoot);
		if (!out.startsWith(root + sep) || out === root) {
			throw new BuildError([`refusing to clean ${out}: not inside ${root}`]);
		}
		rmSync(out, { recursive: true, force: true });
		mkdirSync(out, { recursive: true });
	}

	private write(outDir: string, path: string, html: string): void {
		const file = join(outDir, path);
		mkdirSync(dirname(file), { recursive: true });
		writeFileSync(file, html);
	}
}
