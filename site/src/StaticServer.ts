import { existsSync, statSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";
import { CSP } from "./Layout.ts";

const TYPES: Record<string, string> = {
	".html": "text/html; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
	".xml": "application/xml; charset=utf-8",
	".json": "application/json",
	".txt": "text/plain; charset=utf-8",
};

/** Headers every response gets; the CSP matches the pages' own meta tag. */
export const SECURITY_HEADERS: Record<string, string> = {
	"Content-Security-Policy": `${CSP}; frame-ancestors 'none'`,
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy":
		"camera=(), microphone=(), geolocation=(), interest-cohort=()",
};

/**
 * Maps a request path to a file under root, or null. Refuses traversal,
 * encoded separators, NUL, backslashes and unknown file types; a folder maps
 * to its index.html.
 */
export function resolveRequest(root: string, pathname: string): string | null {
	let decoded: string;
	try {
		decoded = decodeURIComponent(pathname);
	} catch {
		return null;
	}
	if (
		decoded.includes("\0") ||
		decoded.includes("\\") ||
		decoded.split("/").includes("..")
	)
		return null;
	const base = resolve(root);
	let file = resolve(join(base, decoded));
	if (file !== base && !file.startsWith(base + sep)) return null;
	if (existsSync(file) && statSync(file).isDirectory())
		file = join(file, "index.html");
	if (!existsSync(file) || !statSync(file).isFile()) return null;
	if (!(extname(file) in TYPES)) return null;
	return file;
}

/** A read-only static server for previewing the built site on this machine. */
export class StaticServer {
	constructor(private readonly root: string) {}

	handle(req: Request): Response {
		if (req.method !== "GET" && req.method !== "HEAD") {
			return new Response("method not allowed", {
				status: 405,
				headers: { ...SECURITY_HEADERS, Allow: "GET, HEAD" },
			});
		}
		const url = new URL(req.url);
		const file = resolveRequest(this.root, url.pathname);
		if (file === null) {
			return new Response("not found", {
				status: 404,
				headers: {
					...SECURITY_HEADERS,
					"Content-Type": "text/plain; charset=utf-8",
				},
			});
		}
		return new Response(Bun.file(file), {
			headers: {
				...SECURITY_HEADERS,
				"Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
				"Cache-Control": "no-cache",
			},
		});
	}
}
