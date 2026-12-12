import type { FooterColumn } from "./src/Layout.ts";
/**
 * The site map. Every page is listed here; the build fails if a listed source
 * is missing, and links between Markdown files resolve only to listed pages.
 */
export interface DocPage {
	/** Source file, relative to the repo root. */
	src: string;
	/** Output path, relative to the site root. */
	out: string;
	/** Sidebar label (the page's own H1 is its title). */
	label: string;
}

export interface DocSection {
	title: string;
	pages: DocPage[];
}

export const SITE = {
	name: "strokepack",
	tagline:
		"Secure over-the-air updates for IoT and embedded devices: signed, encrypted, post-quantum, with a formally verified core.",
	license: "Apache-2.0",
	copyright: "Copyright 2026 Stephen Williams. Maintained by its author.",
	version: "0.1.0",
	repo: "https://github.com/steleios-tech/strokepack",
} as const;

const doc = (
	name: string,
	label: string,
	src = `docs/${name}.md`,
): DocPage => ({
	src,
	out: `docs/${name}.html`,
	label,
});

export const DOCS: DocSection[] = [
	{
		title: "Get started",
		pages: [
			doc("getting-started", "Getting started"),
			doc("cli", "CLI reference"),
			doc("exit-codes", "Exit codes"),
		],
	},
	{
		title: "Concepts",
		pages: [
			doc("pack-format", "Pack format"),
			doc("manifests", "Manifests & Merkle proofs"),
			doc("trust-roots", "Trust roots & roles"),
			doc("stroke-script", "The stroke script"),
			doc("language-planes", "Language planes"),
		],
	},
	{
		title: "Integrate",
		pages: [
			doc("typescript-api", "TypeScript API"),
			doc("readers", "Readers in six languages"),
			doc("sfi-format", "SFI index format", "docs/sfi/README.md"),
		],
	},
	{
		title: "Security",
		pages: [
			doc("security", "Security model"),
			doc("proofs", "Formal proofs (Lean 4)"),
		],
	},
	{
		title: "Research",
		pages: [
			doc("stroke-modes", "Benchmarks: stroke modes"),
			doc("hilbert-order", "Benchmarks: Hilbert order"),
			doc("thesis", "Thesis"),
		],
	},
	{
		title: "Project",
		pages: [
			doc("contributing", "Contributing", "CONTRIBUTING.md"),
			doc("security-policy", "Reporting vulnerabilities", "SECURITY.md"),
		],
	},
];

/** Stand-alone pages outside the docs sidebar. */
export const PAGES: DocPage[] = [
	{
		src: "site/content/use-cases.md",
		out: "use-cases.html",
		label: "Use cases",
	},
	{ src: "site/content/compare.md", out: "compare.html", label: "Compare" },
];

/** Top navigation: label and output path. */
/** Footer columns: pages of this site (out) or paths inside the GitHub repository (repoPath). */
export const FOOTER: FooterColumn[] = [
	{
		title: "Documentation",
		links: [
			{ label: "Getting started", out: "docs/getting-started.html" },
			{ label: "CLI reference", out: "docs/cli.html" },
			{ label: "Pack format", out: "docs/pack-format.html" },
			{ label: "Manifests & Merkle proofs", out: "docs/manifests.html" },
			{ label: "Trust roots & roles", out: "docs/trust-roots.html" },
			{ label: "Readers in six languages", out: "docs/readers.html" },
		],
	},
	{
		title: "Security",
		links: [
			{ label: "Security model", out: "docs/security.html" },
			{ label: "Formal proofs (Lean 4)", out: "docs/proofs.html" },
			{ label: "Vulnerability policy", out: "docs/security-policy.html" },
			{ label: "Report a vulnerability", repoPath: "/security/advisories/new" },
		],
	},
	{
		title: "Project",
		links: [
			{ label: "Use cases", out: "use-cases.html" },
			{ label: "Compare", out: "compare.html" },
			{ label: "Thesis", out: "docs/thesis.html" },
			{ label: "Contributing", out: "docs/contributing.html" },
			{ label: "Source code", repoPath: "" },
			{ label: "Report an issue", repoPath: "/issues/new/choose" },
			{ label: "Changelog", repoPath: "/blob/main/CHANGELOG.md" },
		],
	},
];

export const NAV: { label: string; out: string }[] = [
	{ label: "Docs", out: "docs/getting-started.html" },
	{ label: "Use cases", out: "use-cases.html" },
	{ label: "Compare", out: "compare.html" },
	{ label: "Security", out: "docs/security.html" },
	{ label: "Proofs", out: "docs/proofs.html" },
];
