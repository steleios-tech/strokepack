import { posix } from "node:path";
import { checkRepoUrl, GITHUB_MARK } from "./GithubLink";
import { escapeHtml } from "./Html.ts";
import type { Heading } from "./Markdown.ts";
import { RUST_LOGO } from "./RustLogo";
import { renderSeoHead, type SeoHead } from "./Seo.ts";

/**
 * The page shell. Pages are static: one stylesheet and one small
 * progressive-enhancement script, both same-origin. The script may only talk
 * to this same origin (connect-src 'self': the feedback form and anonymous
 * counts), so the Content-Security-Policy can forbid everything else.
 */
export const CSP =
	"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'";

export interface NavLink {
	label: string;
	out: string;
}

/** A footer link: a page of this site (`out`) or a path inside the GitHub repository (`repoPath`). */
export type FooterLink =
	| { label: string; out: string }
	| { label: string; repoPath: string };

export interface FooterColumn {
	title: string;
	links: FooterLink[];
}

/** A path inside the repository, such as "/issues" or "/blob/main/LICENSE": plain segments only. */
export function repoLink(repo: string, path: string): string {
	if (path !== "" && !/^(\/[A-Za-z0-9][A-Za-z0-9._-]*)+$/.test(path))
		throw new Error(`invalid repository path: ${path}`);
	return `${checkRepoUrl(repo)}${path}`;
}

export interface SidebarSection {
	title: string;
	pages: NavLink[];
}

export interface PageModel {
	/** Output path of this page, relative to the site root. */
	out: string;
	title: string;
	description: string;
	bodyHtml: string;
	siteName: string;
	tagline: string;
	version: string;
	license: string;
	copyright: string;
	/** The project's GitHub repository, https://github.com/<owner>/<repo>. */
	repo: string;
	nav: NavLink[];
	footer: FooterColumn[];
	sidebar?: SidebarSection[];
	headings?: Heading[];
	/** "home" pages get the wide layout without sidebars. */
	kind: "home" | "doc" | "page";
	/** Search and link-preview tags; the site build always sets them. */
	seo?: SeoHead;
	/** Extra same-origin ES modules for this page, under assets/. */
	modules?: string[];
}

/** A link from one output page to another, relative so the site works from any folder. */
export function rel(from: string, to: string): string {
	const r = posix.relative(posix.dirname(from), to);
	return r === "" ? posix.basename(to) : r;
}

export class Layout {
	render(p: PageModel): string {
		const repo = escapeHtml(checkRepoUrl(p.repo));
		const asset = (f: string) => escapeHtml(rel(p.out, `assets/${f}`));
		const nav = p.nav
			.map((n) => {
				const current =
					n.out === p.out ||
					(n.label === "Docs" &&
						p.kind === "doc" &&
						!p.nav.some((x) => x.out === p.out));
				return `<a href="${escapeHtml(rel(p.out, n.out))}"${current ? ' aria-current="page"' : ""}>${escapeHtml(n.label)}</a>`;
			})
			.join("");
		const title =
			p.seo?.title ??
			(p.kind === "home"
				? `${p.siteName} — ${p.tagline}`
				: `${p.title} · ${p.siteName}`);
		const description = p.seo?.description ?? p.description;
		return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${escapeHtml(CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
${p.seo ? renderSeoHead(p.seo, title) : ""}
<link rel="icon" href="${asset("favicon.svg")}" type="image/svg+xml">
<link rel="stylesheet" href="${asset("style.css")}">
<script src="${asset("site.js")}" defer></script>
${(p.modules ?? []).map((m) => `<script type="module" src="${asset(m)}"></script>`).join("")}
</head>
<body class="kind-${p.kind}">
<a class="skip" href="#main">Skip to content</a>
<header class="top">
<div class="top-inner">
<a class="brand" href="${escapeHtml(rel(p.out, "index.html"))}"><span class="brand-mark" aria-hidden="true">\\|/</span> ${escapeHtml(p.siteName)}</a>
<nav class="top-nav" aria-label="Main">${nav}</nav>
<a class="gh-link" href="${repo}" target="_blank" rel="noopener noreferrer">${GITHUB_MARK}<span>GitHub</span></a>
<span class="version">v${escapeHtml(p.version)}</span>
</div>
</header>
${p.kind === "doc" ? this.docBody(p) : `<main id="main" class="${p.kind}">${p.bodyHtml}</main>`}
<footer class="foot">
<div class="foot-inner">
<div class="foot-brand">
<a class="brand" href="${escapeHtml(rel(p.out, "index.html"))}"><span class="brand-mark" aria-hidden="true">\\|/</span> ${escapeHtml(p.siteName)}</a>
<p class="foot-tagline">${escapeHtml(p.tagline)}</p>
<p class="foot-badges"><span class="badge badge-rust">${RUST_LOGO}Built in Rust</span><span class="badge">${escapeHtml(p.license)}</span></p>
<a class="gh-link foot-gh" href="${repo}" target="_blank" rel="noopener noreferrer">${GITHUB_MARK}<span>Star or follow on GitHub</span></a>
</div>
<nav class="foot-cols" aria-label="Footer">
${p.footer.map((col) => this.footerColumn(p, col)).join("\n")}
</nav>
</div>
<div class="foot-bottom">
<div class="foot-bottom-inner">
<p>${escapeHtml(p.copyright)} Licensed under <a href="${escapeHtml(repoLink(p.repo, "/blob/main/LICENSE"))}" target="_blank" rel="noopener noreferrer">${escapeHtml(p.license)}</a>.</p>
<p>No cookies, no third-party requests. <a href="${escapeHtml(rel(p.out, "privacy.html"))}">Anonymous visit counts</a>.</p>
<p class="foot-version">v${escapeHtml(p.version)}</p>
</div>
</div>
</footer>
</body>
</html>
`;
	}

	private footerColumn(p: PageModel, col: FooterColumn): string {
		const items = col.links
			.map((l) => {
				if ("out" in l) {
					const current = l.out === p.out ? ' aria-current="page"' : "";
					return `<li><a href="${escapeHtml(rel(p.out, l.out))}"${current}>${escapeHtml(l.label)}</a></li>`;
				}
				return `<li><a class="ext" href="${escapeHtml(repoLink(p.repo, l.repoPath))}" target="_blank" rel="noopener noreferrer">${escapeHtml(l.label)}</a></li>`;
			})
			.join("");
		return `<div class="foot-col"><h2>${escapeHtml(col.title)}</h2><ul>${items}</ul></div>`;
	}

	private docBody(p: PageModel): string {
		const sidebar = (p.sidebar ?? [])
			.map(
				(s) =>
					`<div class="side-section"><h2>${escapeHtml(s.title)}</h2><ul>${s.pages
						.map(
							(pg) =>
								`<li><a href="${escapeHtml(rel(p.out, pg.out))}"${pg.out === p.out ? ' aria-current="page"' : ""}>${escapeHtml(pg.label)}</a></li>`,
						)
						.join("")}</ul></div>`,
			)
			.join("");
		const toc = (p.headings ?? []).filter(
			(h) => h.level === 2 || h.level === 3,
		);
		const tocHtml =
			toc.length < 2
				? ""
				: `<nav class="toc" aria-label="On this page"><h2>On this page</h2><ul>${toc
						.map(
							(h) =>
								`<li class="toc-${h.level}"><a href="#${escapeHtml(h.id)}">${escapeHtml(h.text)}</a></li>`,
						)
						.join("")}</ul></nav>`;
		return `<div class="doc-grid">
<details class="side-toggle"><summary>Documentation menu</summary><nav class="side" aria-label="Documentation">${sidebar}</nav></details>
<nav class="side side-wide" aria-label="Documentation">${sidebar}</nav>
<main id="main" class="doc"><article class="prose">${p.bodyHtml}</article></main>
${tocHtml}
</div>`;
	}
}
