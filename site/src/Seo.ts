import { escapeHtml } from "./Html.ts";

/**
 * Search and link-preview metadata: per-page <meta> tags, Open Graph and
 * Twitter cards, a canonical URL, JSON-LD on the home page, sitemap.xml and
 * robots.txt. Everything is checked before it is written, and everything
 * written is escaped, so config text can never break out of an attribute,
 * the JSON-LD block or the XML.
 */
export interface PageSeo {
	/** A search-result title; replaces "<page title> · <site name>". */
	title?: string;
	/** A page-specific description; replaces the page's first paragraph. */
	description?: string;
	/** Added to the site-wide keywords on this page. */
	keywords?: string[];
}

/** The link-preview picture (LinkedIn, X, Slack): a PNG at the site root. */
export interface SeoImage {
	/** File name at the site root, such as "og-image.png". */
	path: string;
	width: number;
	height: number;
	/** Text for people who cannot see the picture. */
	alt: string;
}

export interface SeoConfig {
	/** The public origin, https://host with no path and no trailing slash. */
	url: string;
	image?: SeoImage;
	author: string;
	keywords: string[];
	/** Per-page overrides, keyed by output path such as "compare.html". */
	pages: Record<string, PageSeo>;
}

/** What the page shell needs to render the tags of one page. */
export interface SeoHead {
	canonical: string;
	/** A title override, or undefined to keep the page shell's own title. */
	title?: string;
	description: string;
	keywords: string[];
	author: string;
	siteName: string;
	/** JSON-LD for this page, already serialised safely, or "". */
	jsonLd: string;
	image?: { url: string; width: number; height: number; alt: string };
}

export interface SoftwareFacts {
	name: string;
	description: string;
	version: string;
	repo: string;
	license: string;
}

const ORIGIN =
	/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
/** True when the text has an ASCII control character (tab, newline, NUL and the like). */
const CONTROL = {
	test: (t: string): boolean =>
		[...t].some((c) => {
			const n = c.charCodeAt(0);
			return n < 0x20 || n === 0x7f;
		}),
};
export const MAX_DESCRIPTION = 300;
export const MAX_KEYWORD = 60;
export const MAX_KEYWORDS = 40;

const LICENSE_URLS: Record<string, string> = {
	"Apache-2.0": "https://www.apache.org/licenses/LICENSE-2.0",
};

export function checkOrigin(url: string): string {
	if (!ORIGIN.test(url))
		throw new Error(`site url must be https://host with no path: ${url}`);
	return url;
}

export function checkDescription(text: string, where: string): string {
	const t = text.trim();
	if (t === "") throw new Error(`${where}: description is empty`);
	if (t.length > MAX_DESCRIPTION)
		throw new Error(
			`${where}: description is longer than ${MAX_DESCRIPTION} characters`,
		);
	if (CONTROL.test(t))
		throw new Error(`${where}: description has a control character`);
	return t;
}

export const MAX_TITLE = 70;

export function checkTitle(text: string, where: string): string {
	const t = text.trim();
	if (t === "" || t !== text)
		throw new Error(`${where}: title is empty or padded`);
	if (t.length > MAX_TITLE)
		throw new Error(`${where}: title is longer than ${MAX_TITLE} characters`);
	if (CONTROL.test(t))
		throw new Error(`${where}: title has a control character`);
	return t;
}

export function checkKeywords(words: string[], where: string): string[] {
	if (words.length > MAX_KEYWORDS)
		throw new Error(`${where}: more than ${MAX_KEYWORDS} keywords`);
	const seen = new Set<string>();
	for (const w of words) {
		if (w.trim() !== w || w === "")
			throw new Error(`${where}: keyword "${w}" is empty or padded`);
		if (w.length > MAX_KEYWORD)
			throw new Error(`${where}: keyword "${w}" is too long`);
		if (/[,<>"]/.test(w) || CONTROL.test(w))
			throw new Error(
				`${where}: keyword "${w}" has a comma, quote, angle bracket or control character`,
			);
		const k = w.toLowerCase();
		if (seen.has(k))
			throw new Error(`${where}: keyword "${w}" is listed twice`);
		seen.add(k);
	}
	return words;
}

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** Checks the preview picture's settings, and that `bytes` is a PNG of exactly the stated size. */
export function checkImage(img: SeoImage, bytes: Uint8Array): void {
	if (!/^[a-z0-9][a-z0-9-]{0,60}\.png$/.test(img.path))
		throw new Error(`image path must be a plain .png file name: ${img.path}`);
	for (const [k, v] of [
		["width", img.width],
		["height", img.height],
	] as const)
		if (!Number.isInteger(v) || v < 200 || v > 4096)
			throw new Error(`image ${k} must be a whole number from 200 to 4096`);
	if (img.alt.trim() === "" || img.alt.length > 300 || CONTROL.test(img.alt))
		throw new Error(
			"image alt text must be 1 to 300 characters, no control characters",
		);
	if (bytes.length < 24 || PNG_SIGNATURE.some((b, i) => bytes[i] !== b))
		throw new Error(`${img.path} is not a PNG file`);
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const w = view.getUint32(16);
	const h = view.getUint32(20);
	if (w !== img.width || h !== img.height)
		throw new Error(
			`${img.path} is ${w}x${h}, settings say ${img.width}x${img.height}`,
		);
}

/** The public address of an output page; index.html is the bare origin. */
export function pageUrl(origin: string, out: string): string {
	if (
		out.startsWith("/") ||
		out.split("/").includes("..") ||
		/[\s"<>?#\\]/.test(out)
	)
		throw new Error(`invalid page path: ${out}`);
	return out === "index.html" ? `${origin}/` : `${origin}/${out}`;
}

/** JSON for a <script type="application/ld+json"> block: "<", ">" and "&" are escaped so the text cannot close the element. */
export function safeJson(value: unknown): string {
	return JSON.stringify(value)
		.replace(/</g, "\\u003c")
		.replace(/>/g, "\\u003e")
		.replace(/&/g, "\\u0026")
		.replaceAll(String.fromCharCode(0x2028), "\\u2028")
		.replaceAll(String.fromCharCode(0x2029), "\\u2029");
}

export class Seo {
	constructor(private readonly config: SeoConfig) {}

	/** Every problem in the config, checked against the pages that exist. */
	problems(outs: Set<string>): string[] {
		const out: string[] = [];
		const run = (f: () => unknown) => {
			try {
				f();
			} catch (e) {
				out.push(`seo: ${e instanceof Error ? e.message : String(e)}`);
			}
		};
		run(() => checkOrigin(this.config.url));
		run(() => {
			if (this.config.author.trim() === "" || CONTROL.test(this.config.author))
				throw new Error("author is empty or has a control character");
		});
		run(() => checkKeywords(this.config.keywords, "site"));
		for (const [page, s] of Object.entries(this.config.pages)) {
			if (!outs.has(page)) out.push(`seo: settings for unknown page ${page}`);
			if (s.title !== undefined) run(() => checkTitle(s.title as string, page));
			if (s.description !== undefined)
				run(() => checkDescription(s.description as string, page));
			if (s.keywords !== undefined)
				run(() =>
					checkKeywords(
						[...this.config.keywords, ...(s.keywords as string[])],
						page,
					),
				);
		}
		return out;
	}

	head(
		out: string,
		fallbackDescription: string,
		siteName: string,
		jsonLd = "",
	): SeoHead {
		const page = this.config.pages[out] ?? {};
		return {
			canonical: pageUrl(this.config.url, out),
			title: page.title,
			description: this.clip(page.description ?? fallbackDescription),
			keywords: [...this.config.keywords, ...(page.keywords ?? [])],
			author: this.config.author,
			siteName,
			jsonLd,
			image: this.config.image && {
				url: `${this.config.url}/${this.config.image.path}`,
				width: this.config.image.width,
				height: this.config.image.height,
				alt: this.config.image.alt,
			},
		};
	}

	/** Structured data for the home page: the project as open-source software. */
	softwareJsonLd(f: SoftwareFacts): string {
		const license = LICENSE_URLS[f.license];
		if (!license) throw new Error(`no licence URL known for ${f.license}`);
		return safeJson({
			"@context": "https://schema.org",
			"@type": "SoftwareSourceCode",
			name: f.name,
			description: f.description,
			url: `${this.config.url}/`,
			codeRepository: f.repo,
			programmingLanguage: ["Rust", "TypeScript"],
			license,
			version: f.version,
			keywords: this.config.keywords.join(", "),
			author: {
				"@type": "Person",
				name: this.config.author,
				url: `${this.config.url}/about.html`,
			},
		});
	}

	sitemap(outs: string[]): string {
		const urls = [...new Set(outs)]
			.sort((a, b) =>
				a === "index.html" ? -1 : b === "index.html" ? 1 : a.localeCompare(b),
			)
			.map(
				(o) =>
					`  <url><loc>${escapeHtml(pageUrl(this.config.url, o))}</loc></url>`,
			);
		return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`;
	}

	robots(): string {
		return `User-agent: *\nAllow: /\n\nSitemap: ${this.config.url}/sitemap.xml\n`;
	}

	/** Search results show about 160 characters; longer text is cut at a word. */
	private clip(text: string): string {
		const t = text.replace(/\s+/g, " ").trim();
		if (t.length <= 160) return t;
		const cut = t.slice(0, 157);
		const space = cut.lastIndexOf(" ");
		return `${(space > 100 ? cut.slice(0, space) : cut).replace(/[\s,.;:]+$/, "")}…`;
	}
}

/** The <head> tags for one page; `title` is the title the page shows. */
export function renderSeoHead(h: SeoHead, title: string): string {
	const m = (name: string, content: string) =>
		`<meta name="${name}" content="${escapeHtml(content)}">`;
	const og = (property: string, content: string) =>
		`<meta property="${property}" content="${escapeHtml(content)}">`;
	return [
		`<link rel="canonical" href="${escapeHtml(h.canonical)}">`,
		m("robots", "index, follow"),
		m("author", h.author),
		m("keywords", h.keywords.join(", ")),
		og("og:type", "website"),
		og("og:site_name", h.siteName),
		og("og:title", title),
		og("og:description", h.description),
		og("og:url", h.canonical),
		og("og:locale", "en_GB"),
		...(h.image
			? [
					og("og:image", h.image.url),
					og("og:image:type", "image/png"),
					og("og:image:width", String(h.image.width)),
					og("og:image:height", String(h.image.height)),
					og("og:image:alt", h.image.alt),
				]
			: []),
		m("twitter:card", h.image ? "summary_large_image" : "summary"),
		m("twitter:title", title),
		m("twitter:description", h.description),
		...(h.image
			? [m("twitter:image", h.image.url), m("twitter:image:alt", h.image.alt)]
			: []),
		...(h.jsonLd === ""
			? []
			: [`<script type="application/ld+json">${h.jsonLd}</script>`]),
	].join("\n");
}
