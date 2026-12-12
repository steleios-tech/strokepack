/**
 * HTML escaping. Every piece of text that reaches a page goes through one of
 * these; nothing from a Markdown file is ever emitted as raw HTML.
 */
const TEXT: Record<string, string> = {
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	'"': "&quot;",
	"'": "&#39;",
};

/** Escapes text for element content and quoted attribute values. */
export function escapeHtml(s: string): string {
	return s.replace(/[&<>"']/g, (c) => TEXT[c] ?? c);
}

/** URL schemes a link may use. Anything else (javascript:, data:, …) is refused. */
const SAFE_SCHEME = /^(https?:|mailto:)/i;
const ANY_SCHEME = /^[a-z][a-z0-9+.-]*:/i;

/**
 * Returns the URL if it is safe to put in an href, or null. Relative URLs and
 * fragments are allowed; absolute URLs must be http(s) or mailto. Control
 * characters and whitespace (which browsers strip to smuggle a scheme) are
 * refused outright.
 */
export function safeUrl(url: string): string | null {
	// biome-ignore lint/suspicious/noControlCharactersInRegex: refusing them is the point
	if (url === "" || /[\u0000- \u007f\\]/.test(url)) return null;
	if (ANY_SCHEME.test(url) && !SAFE_SCHEME.test(url)) return null;
	if (url.startsWith("//")) return null; // protocol-relative: off-site
	return url;
}

/** True for links that leave the site. */
export function isExternal(url: string): boolean {
	return SAFE_SCHEME.test(url);
}

/** A URL-safe id for a heading; empty text gives "section". */
export function slugify(text: string): string {
	const slug = text
		.toLowerCase()
		.normalize("NFKD")
		.replace(/[̀-ͯ]/g, "")
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "");
	return slug === "" ? "section" : slug;
}
