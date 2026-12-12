import { join } from "node:path";
import { StaticServer } from "./src/StaticServer.ts";

/**
 * Local preview of the built site: bun run site/serve.ts [port]
 * Binds to 127.0.0.1 only, so it is never reachable from the network.
 */
const portArg = process.argv[2] ?? process.env.SITE_PORT ?? "4321";
if (
	!/^\d{4,5}$/.test(portArg) ||
	Number(portArg) < 1024 ||
	Number(portArg) > 65535
) {
	throw new Error("usage: bun run site/serve.ts [port 1024-65535]");
}
const server = new StaticServer(join(import.meta.dir, "dist"));
const s = Bun.serve({
	hostname: "127.0.0.1",
	port: Number(portArg),
	fetch: (req) => server.handle(req),
});
console.log(
	JSON.stringify({
		time: new Date().toISOString(),
		level: "info",
		module: "site.serve",
		msg: "serving",
		url: `http://127.0.0.1:${s.port}/`,
	}),
);
