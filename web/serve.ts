import { join } from "node:path";

/** Local preview of web/dist. Serves a fixed allowlist only, on loopback. */
const dist = join(import.meta.dir, "dist");
const FILES: Readonly<Record<string, string>> = {
	"/": "index.html",
	"/index.html": "index.html",
	"/app.js": "app.js",
	"/styles.css": "styles.css",
};
const port = Number(process.env.PORT ?? 5173);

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

console.log(
	JSON.stringify({
		time: new Date().toISOString(),
		level: "info",
		module: "web/serve",
		msg: "preview running",
		url: server.url.href,
	}),
);
