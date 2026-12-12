import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig, readSecret } from "../../server/src/config.ts";
import { JsonLogger } from "../../server/src/log.ts";
import { RateLimiter } from "../../server/src/services/RateLimiter.ts";
import { pagesFromSitemap } from "../../server/src/services/StatsService.ts";
import {
	utcDay,
	VisitorHasher,
} from "../../server/src/services/VisitorHasher.ts";
import { SECRET } from "./helpers.ts";

describe("RateLimiter", () => {
	test("allows up to the limit in a window, then refuses, then resets", () => {
		let t = 0;
		const r = new RateLimiter(3, 1000, 100, () => t);
		expect([r.allow("a"), r.allow("a"), r.allow("a"), r.allow("a")]).toEqual([
			true,
			true,
			true,
			false,
		]);
		expect(r.allow("b")).toBe(true);
		t = 999;
		expect(r.allow("a")).toBe(false);
		t = 1000;
		expect(r.allow("a")).toBe(true);
	});

	test("fails closed when the key table is full of live windows, and recovers once they expire", () => {
		let t = 0;
		const r = new RateLimiter(5, 1000, 2, () => t);
		expect(r.allow("a")).toBe(true);
		expect(r.allow("b")).toBe(true);
		expect(r.allow("c")).toBe(false);
		expect(r.allow("a")).toBe(true);
		t = 2000;
		expect(r.allow("c")).toBe(true);
	});

	test.each([
		[0, 1000],
		[1.5, 1000],
		[1, 0],
		[1, -5],
	])("refuses limit %p and window %p", (limit, windowMs) => {
		expect(() => new RateLimiter(limit, windowMs)).toThrow();
	});
});

describe("VisitorHasher", () => {
	const h = new VisitorHasher(SECRET);

	test("is stable within a day and changes across days, IPs and browsers", () => {
		const a = h.hash("2026-12-12", "1.2.3.4", "UA");
		expect(a).toMatch(/^[0-9a-f]{64}$/);
		expect(h.hash("2026-12-12", "1.2.3.4", "UA")).toBe(a);
		expect(h.hash("2026-12-13", "1.2.3.4", "UA")).not.toBe(a);
		expect(h.hash("2026-12-12", "1.2.3.5", "UA")).not.toBe(a);
		expect(h.hash("2026-12-12", "1.2.3.4", "UA2")).not.toBe(a);
	});

	test("a different secret gives different hashes", () => {
		const other = new VisitorHasher(new Uint8Array(32).fill(8));
		expect(other.hash("2026-12-12", "1.2.3.4", "UA")).not.toBe(
			h.hash("2026-12-12", "1.2.3.4", "UA"),
		);
	});

	test("only the first 512 characters of the user agent count", () => {
		const long = "x".repeat(512);
		expect(h.hash("2026-12-12", "ip", `${long}A`)).toBe(
			h.hash("2026-12-12", "ip", `${long}B`),
		);
	});

	test("refuses a short secret and a malformed day", () => {
		expect(() => new VisitorHasher(new Uint8Array(31))).toThrow(
			"at least 32 bytes",
		);
		expect(() => h.hash("12/12/2026", "ip", "ua")).toThrow("bad day");
	});

	test("utcDay is the UTC date", () => {
		expect(utcDay(new Date("2026-12-12T23:59:59.999Z"))).toBe("2026-12-12");
		expect(utcDay(new Date("2026-12-13T00:00:00Z"))).toBe("2026-12-13");
	});
});

describe("pagesFromSitemap", () => {
	test("keeps this origin's page paths only", () => {
		const xml = `<urlset>
  <url><loc>https://strokepack.io/</loc></url>
  <url><loc>https://strokepack.io/compare.html</loc></url>
  <url><loc>https://strokepack.io/docs/cli.html</loc></url>
  <url><loc>https://evil.example/x.html</loc></url>
  <url><loc>https://strokepack.io/../x.html</loc></url>
</urlset>`;
		expect([...pagesFromSitemap(xml, "https://strokepack.io")].sort()).toEqual([
			"/",
			"/compare.html",
			"/docs/cli.html",
		]);
	});
});

describe("config", () => {
	const env = {
		ORIGIN: "https://strokepack.io",
		DB_PATH: "/data/site.db",
		MIGRATIONS_DIR: "/app/server/migrations",
		SITE_DIR: "/srv/strokepack",
		VISITOR_SECRET_FILE: "/run/secret",
	};
	const secret = () => SECRET;

	test("loads with defaults", () => {
		const c = loadConfig(env, secret);
		expect(c).toMatchObject({
			port: 8787,
			host: "127.0.0.1",
			trustProxy: false,
			logLevel: "info",
			geoipCsv: "",
		});
		expect(c.secret).toBe(SECRET);
	});

	test.each([
		[{ ORIGIN: undefined }, "ORIGIN is required"],
		[{ ORIGIN: "http://strokepack.io" }, "ORIGIN must be"],
		[{ ORIGIN: "https://strokepack.io/" }, "ORIGIN must be"],
		[{ DB_PATH: " " }, "DB_PATH is required"],
		[{ PORT: "80" }, "PORT must be"],
		[{ PORT: "abc" }, "PORT must be"],
		[{ HOST: "10.0.0.1" }, "HOST must be"],
		[{ TRUST_PROXY: "yes" }, "TRUST_PROXY must be"],
		[{ LOG_LEVEL: "trace" }, "LOG_LEVEL must be"],
		[{ VISITOR_SECRET_FILE: undefined }, "VISITOR_SECRET_FILE is required"],
	])("refuses %p", (over, msg) => {
		expect(() => loadConfig({ ...env, ...over }, secret)).toThrow(msg);
	});

	test("accepts a local origin for testing", () => {
		expect(
			loadConfig({ ...env, ORIGIN: "http://127.0.0.1:4321" }, secret).origin,
		).toBe("http://127.0.0.1:4321");
	});

	test("readSecret wants 32+ bytes of lowercase hex", () => {
		const dir = mkdtempSync(join(tmpdir(), "secret-"));
		const f = join(dir, "s");
		writeFileSync(f, `${"ab".repeat(32)}\n`);
		expect(readSecret(f, false)).toHaveLength(32);
		for (const bad of [
			"ab".repeat(31),
			"AB".repeat(32),
			"zz".repeat(32),
			`${"ab".repeat(32)}a`,
			"",
		]) {
			writeFileSync(f, bad);
			expect(() => readSecret(f, false)).toThrow("secret file must hold");
		}
		rmSync(dir, { recursive: true, force: true });
	});
});

describe("JsonLogger", () => {
	test("writes one JSON line with time, level and module, and skips levels below the minimum", () => {
		const lines: string[] = [];
		const log = new JsonLogger("t", "info", (l) => lines.push(l));
		log.log("debug", "hidden");
		log.log("warn", "shown", { request_id: "r1" });
		expect(lines).toHaveLength(1);
		const o = JSON.parse(lines[0] ?? "{}");
		expect(o).toMatchObject({
			level: "warn",
			module: "t",
			msg: "shown",
			request_id: "r1",
		});
		expect(o.time).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
	});
});
