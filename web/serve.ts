import { join } from "node:path";
import { Logger } from "../src/infra/logger.ts";

/** Local preview of web/dist. Serves a fixed allowlist only, on loopback. */
const dist = join(import.meta.dir, "dist");
const FILES: Readonly<Record<string, string>> = {
	"/": "index.html",
	"/index.html": "index.html",
	"/app.js": "app.js",
	"/styles.css": "styles.css",
};
const logger = new Logger("web.serve");
const portText = process.env.PORT ?? "5173";
const port = Number(portText);
if (!/^[0-9]{1,5}$/.test(portText) || port < 1 || port > 65535) {
	logger.error("PORT must be a whole number from 1 to 65535");
	process.exit(2);
}

const server = Bun.serve({
	hostname: "127.0.0.1",
	port,
	fetch(req) {
		const path = new URL(req.url).pathname;
		if (path === "/favicon.ico") return new Response(null, { status: 204 });
		const name = FILES[path];
		if (req.method !== "GET" || name === undefined) {
			return new Response("Not found", { status: 404 });
		}
		return new Response(Bun.file(join(dist, name)), {
			headers: {
				"X-Content-Type-Options": "nosniff",
				// Preview always serves the latest build, never a stale cached copy.
				"Cache-Control": "no-store",
			},
		});
	},
});

logger.info("preview running", { url: server.url.href });
