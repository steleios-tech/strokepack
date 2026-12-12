import type { FooterColumn } from "./src/Layout.ts";
import type { SeoConfig } from "./src/Seo.ts";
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
	{ src: "site/content/about.md", out: "about.html", label: "About" },
	{ src: "site/content/privacy.md", out: "privacy.html", label: "Privacy" },
];

/** The feedback page (feedback.html: links to GitHub issue forms) and the pages it links to. */
export const FEEDBACK = {
	privacy: "privacy.html",
	security: "docs/security-policy.html",
};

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
			{ label: "Send feedback", out: "feedback.html" },
			{ label: "About the creator", out: "about.html" },
			{ label: "Use cases", out: "use-cases.html" },
			{ label: "Compare", out: "compare.html" },
			{ label: "Thesis", out: "docs/thesis.html" },
			{ label: "Contributing", out: "docs/contributing.html" },
			{ label: "Source code", repoPath: "" },
			{ label: "Report an issue", repoPath: "/issues/new/choose" },
			{ label: "Changelog", repoPath: "/blob/main/CHANGELOG.md" },
			{ label: "Privacy", out: "privacy.html" },
		],
	},
];

export const NAV: { label: string; out: string }[] = [
	{ label: "Docs", out: "docs/getting-started.html" },
	{ label: "Use cases", out: "use-cases.html" },
	{ label: "Compare", out: "compare.html" },
	{ label: "Security", out: "docs/security.html" },
	{ label: "Proofs", out: "docs/proofs.html" },
	{ label: "Feedback", out: "feedback.html" },
];

/**
 * Search and link-preview metadata. Competitor names appear only on the
 * Compare page, which compares against them in the open; the names are
 * their owners' trademarks and are used to identify them.
 */
export const SEO: SeoConfig = {
	url: "https://strokepack.io",
	image: {
		path: "og-image.png",
		width: 2400,
		height: 1260,
		alt: "strokepack: over-the-air updates that prove themselves. Signed, encrypted, post-quantum updates for drones, chips and cars, with core rules proved in Lean 4. strokepack.io",
	},
	author: "Stephen Williams",
	keywords: [
		"OTA updates",
		"over-the-air updates",
		"firmware updates",
		"secure software updates",
		"IoT security",
		"embedded devices",
		"signed updates",
		"encrypted updates",
		"post-quantum signatures",
		"ML-DSA-65",
		"ML-DSA-87",
		"CNSA 2.0",
		"SHA-384",
		"Ed25519",
		"AES-256-GCM",
		"rollback protection",
		"Merkle proofs",
		"formal verification",
		"Lean 4",
		"Rust",
		"open source",
		"software supply chain security",
	],
	pages: {
		"index.html": {
			title: "strokepack: secure, post-quantum OTA updates for IoT devices",
		},
		"compare.html": {
			title: "strokepack vs Mender, RAUC, SWUpdate, TUF and Uptane",
			description:
				"strokepack vs Mender, RAUC, SWUpdate, TUF, Uptane, IETF SUIT, AWS IoT and Azure Device Update: signing, encryption, post-quantum and offline updates.",
			keywords: [
				"Mender",
				"Mender alternative",
				"RAUC",
				"RAUC alternative",
				"SWUpdate",
				"SWUpdate alternative",
				"Eclipse hawkBit",
				"TUF",
				"The Update Framework",
				"Uptane",
				"IETF SUIT",
				"AWS IoT",
				"Azure Device Update",
				"Sigstore",
				"Certificate Transparency",
				"OTA update comparison",
			],
		},
		"about.html": {
			title: "Stephen Williams, creator of strokepack",
			description:
				"strokepack is created by Stephen Williams, founder of STELEIOS Technologies, with more than 20 years in industry at Siemens, the BBC and banks.",
			keywords: [
				"Stephen Williams",
				"STELEIOS Technologies",
				"strokepack creator",
			],
		},
		"feedback.html": {
			title: "Send feedback on strokepack",
			description:
				"Tell the maintainer of strokepack what works, what is missing and what would stop you using it for OTA updates, as a GitHub issue.",
			keywords: ["strokepack feedback", "early users"],
		},
		"privacy.html": {
			title: "Privacy at strokepack.io",
			description:
				"strokepack.io uses no cookies, no tracking and no third-party requests, and stores nothing about its visitors.",
		},
		"use-cases.html": {
			title: "strokepack use cases: firmware, automotive, medical, offline",
			description:
				"Where strokepack fits: firmware OTA, automotive ECUs, medical devices, EU Cyber Resilience Act products, air-gapped sites, satellites and ML models.",
			keywords: [
				"firmware OTA",
				"automotive ECU updates",
				"medical device updates",
				"EU Cyber Resilience Act",
				"air-gapped updates",
				"offline updates",
				"satellite software updates",
				"ML model signing",
				"plugin signing",
				"game DLC distribution",
				"industrial configuration",
				"research data archives",
				"release signing",
			],
		},
	},
};
