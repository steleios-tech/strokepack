import { posix } from "node:path";
import { checkRepoUrl, GITHUB_MARK } from "./GithubLink";
import { escapeHtml } from "./Html.ts";
import type { Heading } from "./Markdown.ts";

/**
 * The page shell. Pages are fully static: one stylesheet and one small
 * progressive-enhancement script (copy buttons), both same-origin, so the
 * Content-Security-Policy can forbid everything else.
 */
export const CSP =
	"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; base-uri 'none'; form-action 'none'";

export interface NavLink {
	label: string;
	out: string;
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
	sidebar?: SidebarSection[];
	headings?: Heading[];
	/** "home" pages get the wide layout without sidebars. */
	kind: "home" | "doc" | "page";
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
			p.kind === "home"
				? `${p.siteName} — ${p.tagline}`
				: `${p.title} · ${p.siteName}`;
		return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${escapeHtml(CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(p.description)}">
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
<p><strong>${escapeHtml(p.siteName)}</strong> is open source under the ${escapeHtml(p.license)} license.</p>
<p>${escapeHtml(p.copyright)}</p>
<p>Source code and issues: <a href="${repo}" target="_blank" rel="noopener noreferrer">${repo.replace("https://", "")}</a></p>
<p>Static site, no tracking, no cookies, no third-party requests.</p>
</div>
</footer>
</body>
</html>
`;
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
