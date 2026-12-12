import { SECURITY_HEADERS } from "./StaticServer";

/**
 * Headers for a static host that reads a `_headers` file (Cloudflare Pages,
 * Netlify): the same headers the local preview server sends, plus HSTS, which
 * only makes sense over HTTPS. HSTS deliberately has no `preload`: preloading
 * is hard to undo and is a decision for the domain owner.
 */
export const HOSTED_HEADERS: Record<string, string> = {
	...SECURITY_HEADERS,
	"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
};

const NAME = /^[A-Za-z][A-Za-z0-9-]*$/;

/** Renders a `_headers` file applying `headers` to every path. Refuses names or values that could break the format. */
export function renderHeadersFile(headers: Record<string, string>): string {
	const lines = ["/*"];
	for (const [name, value] of Object.entries(headers)) {
		if (!NAME.test(name)) throw new Error(`invalid header name: ${name}`);
		if (value === "" || /[\r\n\0]/.test(value))
			throw new Error(`invalid value for header ${name}`);
		lines.push(`  ${name}: ${value}`);
	}
	if (lines.length === 1) throw new Error("no headers to write");
	return `${lines.join("\n")}\n`;
}
