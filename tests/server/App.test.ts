import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { App, type AppDeps } from "../../server/src/http/App.ts";
import { MemoryLogger } from "../../server/src/log.ts";
import { AuditRepository } from "../../server/src/repos/AuditRepository.ts";
import { FeedbackRepository } from "../../server/src/repos/FeedbackRepository.ts";
import { StatsRepository } from "../../server/src/repos/StatsRepository.ts";
import { DownloadCatalog } from "../../server/src/services/DownloadCatalog.ts";
import { FeedbackService } from "../../server/src/services/FeedbackService.ts";
import { GeoIpIndex } from "../../server/src/services/GeoIp.ts";
import { StatsService } from "../../server/src/services/StatsService.ts";
import { VisitorHasher } from "../../server/src/services/VisitorHasher.ts";
import { memoryDb, SECRET } from "./helpers.ts";

const ORIGIN = "https://strokepack.io";
const NOW = new Date("2026-12-12T10:00:00Z");

function setup(over: Partial<AppDeps> = {}, peerIp = "81.2.69.10") {
	const db = memoryDb();
	const log = new MemoryLogger();
	const stats = new StatsRepository(db);
	const deps: AppDeps = {
		feedback: new FeedbackService(
			new FeedbackRepository(db),
			new AuditRepository(db),
			log,
		),
		stats: new StatsService(
			stats,
			new VisitorHasher(SECRET),
			new Set(["/", "/compare.html"]),
			"strokepack.io",
		),
		geo: GeoIpIndex.fromCsv("81.2.69.0,81.2.69.255,GB\n1.2.3.0,1.2.3.255,IN\n"),
		downloads: DownloadCatalog.empty(),
		log,
		origin: ORIGIN,
		trustProxy: false,
		now: () => NOW,
		...over,
	};
	const app = new App(deps, () => peerIp);
	return { app, db, log, stats };
}

const post = (
	path: string,
	body: unknown,
	headers: Record<string, string> = {},
) =>
	new Request(`http://api${path}`, {
		method: "POST",
		headers: { Origin: ORIGIN, "Content-Type": "application/json", ...headers },
		body: typeof body === "string" ? body : JSON.stringify(body),
	});

const feedback = {
	topic: "evaluating",
	message: "Looks great for our car ECUs.",
};

describe("feedback endpoint", () => {
	test("stores valid feedback: 201 with a reference, security headers, no cookies", async () => {
		const { app, db } = setup();
		const res = await app.handle(post("/api/feedback", feedback));
		expect(res.status).toBe(201);
		const out = (await res.json()) as { ok: boolean; ref: string };
		expect(out.ok).toBe(true);
		expect(out.ref).toMatch(/^FB-[A-Z2-7]{8}$/);
		expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(res.headers.get("Cache-Control")).toBe("no-store");
		expect(res.headers.get("X-Request-Id")).toMatch(/^[0-9a-f-]{36}$/);
		expect(res.headers.get("Set-Cookie")).toBeNull();
		expect(db.query("SELECT country FROM feedback").get()).toEqual({
			country: "GB",
		});
		expect(db.query("SELECT COUNT(*) AS n FROM audit_log").get()).toEqual({
			n: 1,
		});
	});

	test.each([
		[{ Origin: "https://evil.example" }, 403, "bad_origin"],
		[{ Origin: "" }, 403, "bad_origin"],
		[{ Origin: "https://strokepack.io.evil.example" }, 403, "bad_origin"],
		[{ "Content-Type": "text/plain" }, 415, "json_required"],
		[
			{ "Content-Type": "application/x-www-form-urlencoded" },
			415,
			"json_required",
		],
	])("refuses headers %p with %p", async (headers, status, error) => {
		const { app, db } = setup();
		const res = await app.handle(post("/api/feedback", feedback, headers));
		expect(res.status).toBe(status);
		expect(((await res.json()) as { error: string }).error).toBe(error);
		expect(db.query("SELECT COUNT(*) AS n FROM feedback").get()).toEqual({
			n: 0,
		});
	});

	test("refuses GET, bad JSON, bad UTF-8 and oversized bodies", async () => {
		const { app } = setup();
		expect(
			(await app.handle(new Request("http://api/api/feedback"))).status,
		).toBe(405);
		expect((await app.handle(post("/api/feedback", "{not json"))).status).toBe(
			400,
		);
		const bad = new Request("http://api/api/feedback", {
			method: "POST",
			headers: { Origin: ORIGIN, "Content-Type": "application/json" },
			body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
		});
		expect(
			((await (await app.handle(bad)).json()) as { error: string }).error,
		).toBe("bad_encoding");
		const big = await app.handle(
			post("/api/feedback", { ...feedback, message: "x".repeat(17_000) }),
		);
		expect(big.status).toBe(413);
	});

	test("invalid fields come back as 422 with the field errors", async () => {
		const { app } = setup();
		const res = await app.handle(
			post("/api/feedback", { topic: "nope", message: "x" }),
		);
		expect(res.status).toBe(422);
		const out = (await res.json()) as { fields: Record<string, string> };
		expect(Object.keys(out.fields).sort()).toEqual(["message", "topic"]);
	});

	test("five per hour per address, then 429", async () => {
		const { app } = setup();
		for (let i = 0; i < 5; i++)
			expect((await app.handle(post("/api/feedback", feedback))).status).toBe(
				201,
			);
		expect((await app.handle(post("/api/feedback", feedback))).status).toBe(
			429,
		);
	});
});

describe("beacons", () => {
	test("a page view is counted with country and referrer; the IP is not stored", async () => {
		const { app, db } = setup();
		const res = await app.handle(
			post(
				"/api/hit",
				{ p: "/compare.html", r: "https://www.linkedin.com/" },
				{ "Content-Type": "text/plain;charset=UTF-8" },
			),
		);
		expect(res.status).toBe(204);
		expect(
			db
				.query("SELECT day, path, country, referrer, views FROM page_views")
				.get(),
		).toEqual({
			day: "2026-12-12",
			path: "/compare.html",
			country: "GB",
			referrer: "linkedin.com",
			views: 1,
		});
		const dump = JSON.stringify(db.query("SELECT * FROM visitor_hashes").all());
		expect(dump).not.toContain("81.2.69.10");
	});

	test("unknown pages and click targets are accepted but not counted", async () => {
		const { app, db } = setup();
		expect(
			(await app.handle(post("/api/hit", { p: "/admin.html" }))).status,
		).toBe(204);
		expect((await app.handle(post("/api/click", { t: "evil" }))).status).toBe(
			204,
		);
		expect(db.query("SELECT COUNT(*) AS n FROM page_views").get()).toEqual({
			n: 0,
		});
		expect(db.query("SELECT COUNT(*) AS n FROM link_clicks").get()).toEqual({
			n: 0,
		});
	});

	test("a click is counted", async () => {
		const { app, db } = setup();
		await app.handle(post("/api/click", { t: "github" }));
		expect(
			db.query("SELECT target, country, clicks FROM link_clicks").get(),
		).toEqual({ target: "github", country: "GB", clicks: 1 });
	});

	test("beacons need the site's origin and a small JSON body", async () => {
		const { app } = setup();
		expect(
			(
				await app.handle(
					post("/api/hit", { p: "/" }, { Origin: "https://evil.example" }),
				)
			).status,
		).toBe(403);
		expect(
			(await app.handle(post("/api/hit", { p: "/", pad: "x".repeat(3000) })))
				.status,
		).toBe(413);
		expect(
			(
				await app.handle(
					post("/api/hit", { p: "/" }, { "Content-Type": "image/png" }),
				)
			).status,
		).toBe(415);
	});

	test("behind the proxy, the address comes from X-Forwarded-For; a malformed one falls back to the peer", async () => {
		const { app, db } = setup({ trustProxy: true }, "172.18.0.2");
		await app.handle(
			post("/api/hit", { p: "/" }, { "X-Forwarded-For": "1.2.3.4" }),
		);
		await app.handle(
			post("/api/hit", { p: "/" }, { "X-Forwarded-For": "<script>" }),
		);
		expect(
			db.query("SELECT country, views FROM page_views ORDER BY country").all(),
		).toEqual([
			{ country: "IN", views: 1 },
			{ country: "ZZ", views: 1 },
		]);
	});

	test("without the proxy setting, X-Forwarded-For is ignored", async () => {
		const { app, db } = setup({ trustProxy: false });
		await app.handle(
			post("/api/hit", { p: "/" }, { "X-Forwarded-For": "1.2.3.4" }),
		);
		expect(db.query("SELECT country FROM page_views").get()).toEqual({
			country: "GB",
		});
	});
});

describe("downloads and routing", () => {
	test("a listed file is served as an attachment with its checksum, and counted", async () => {
		const dir = mkdtempSync(join(tmpdir(), "dl-"));
		writeFileSync(join(dir, "tool.tar.gz"), "bytes");
		const sha = new Bun.CryptoHasher("sha256").update("bytes").digest("hex");
		writeFileSync(
			join(dir, "downloads.json"),
			JSON.stringify([{ name: "tool.tar.gz", sha256: sha }]),
		);
		const { app, db } = setup({ downloads: DownloadCatalog.load(dir) });
		const res = await app.handle(
			new Request("http://api/download/tool.tar.gz"),
		);
		expect(res.status).toBe(200);
		expect(await res.text()).toBe("bytes");
		expect(res.headers.get("Content-Disposition")).toBe(
			'attachment; filename="tool.tar.gz"',
		);
		expect(res.headers.get("X-Checksum-Sha256")).toBe(sha);
		const head = await app.handle(
			new Request("http://api/download/tool.tar.gz", { method: "HEAD" }),
		);
		expect(head.status).toBe(200);
		expect(
			db.query("SELECT file, downloads FROM site_downloads").get(),
		).toEqual({ file: "tool.tar.gz", downloads: 1 });
		expect(
			(await app.handle(new Request("http://api/download/..%2Fdownloads.json")))
				.status,
		).toBe(404);
		expect(
			(await app.handle(new Request("http://api/download/nope.bin"))).status,
		).toBe(404);
		expect(
			(
				await app.handle(
					new Request("http://api/download/tool.tar.gz", { method: "POST" }),
				)
			).status,
		).toBe(405);
		rmSync(dir, { recursive: true, force: true });
	});

	test("health, unknown paths, and errors that never leak details", async () => {
		const { app, log } = setup({
			stats: {
				pageView: () => {
					throw new Error("disk on fire at /data/site.db");
				},
			} as unknown as AppDeps["stats"],
		});
		expect(
			(await app.handle(new Request("http://api/api/health"))).status,
		).toBe(200);
		expect((await app.handle(new Request("http://api/api/nope"))).status).toBe(
			404,
		);
		const res = await app.handle(post("/api/hit", { p: "/" }));
		expect(res.status).toBe(500);
		const text = await res.text();
		expect(text).toBe('{"ok":false,"error":"server_error"}');
		expect(
			log.lines.some(
				(l) =>
					l.level === "error" &&
					String(l.fields.error).includes("disk on fire"),
			),
		).toBe(true);
	});

	test("refuses a bad origin setting", () => {
		expect(() => setup({ origin: "https://strokepack.io/" })).toThrow(
			"bad origin",
		);
	});
});
