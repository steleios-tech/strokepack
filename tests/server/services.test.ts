import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryLogger } from "../../server/src/log.ts";
import type {
	AuditEntry,
	AuditStore,
} from "../../server/src/repos/AuditRepository.ts";
import type {
	FeedbackRow,
	FeedbackStore,
	NewFeedback,
	Status,
} from "../../server/src/repos/FeedbackRepository.ts";
import type {
	StatsStore,
	StatsSummary,
} from "../../server/src/repos/StatsRepository.ts";
import { DownloadCatalog } from "../../server/src/services/DownloadCatalog.ts";
import {
	FeedbackService,
	isRef,
	newRef,
} from "../../server/src/services/FeedbackService.ts";
import {
	GithubDownloads,
	parseReleases,
} from "../../server/src/services/GithubDownloads.ts";
import { StatsService } from "../../server/src/services/StatsService.ts";
import { VisitorHasher } from "../../server/src/services/VisitorHasher.ts";
import { SECRET } from "./helpers.ts";

/** Fakes of the data layer, so the services are tested on their own. */
class FakeFeedback implements FeedbackStore {
	rows: FeedbackRow[] = [];
	insert(f: NewFeedback): number {
		this.rows.push({ ...f, id: this.rows.length + 1, status: "new" });
		return this.rows.length;
	}
	countSince(t: string): number {
		return this.rows.filter((r) => r.createdAt >= t).length;
	}
	list(limit: number, status?: Status): FeedbackRow[] {
		return this.rows
			.filter((r) => !status || r.status === status)
			.slice(0, limit);
	}
	byRef(ref: string): FeedbackRow | null {
		return this.rows.find((r) => r.ref === ref) ?? null;
	}
	setStatus(ref: string, status: Status): boolean {
		const r = this.byRef(ref);
		if (r) r.status = status;
		return r !== null;
	}
	delete(ref: string): boolean {
		const n = this.rows.length;
		this.rows = this.rows.filter((r) => r.ref !== ref);
		return this.rows.length < n;
	}
}

class FakeAudit implements AuditStore {
	entries: AuditEntry[] = [];
	append(e: AuditEntry): void {
		this.entries.push(e);
	}
	verify(): number | null {
		return null;
	}
}

class FakeStats implements StatsStore {
	calls: unknown[][] = [];
	addPageView(...a: unknown[]): void {
		this.calls.push(["view", ...a]);
	}
	addVisitor(...a: unknown[]): boolean {
		this.calls.push(["visitor", ...a]);
		return true;
	}
	rollUpVisitors(before: string): number {
		this.calls.push(["rollup", before]);
		return 0;
	}
	addClick(...a: unknown[]): void {
		this.calls.push(["click", ...a]);
	}
	addSiteDownload(...a: unknown[]): void {
		this.calls.push(["download", ...a]);
	}
	setGithubDownloads(...a: unknown[]): void {
		this.calls.push(["github", ...a]);
	}
	summary(): StatsSummary {
		throw new Error("not used");
	}
}

const ctx = {
	requestId: "req-1",
	country: "GB",
	now: new Date("2026-12-12T10:00:00Z"),
};
const body = {
	topic: "using",
	message: "We ship firmware to 400 drones.",
	email: "a@b.co",
	contactOk: true,
};

describe("FeedbackService", () => {
	const make = (cap?: number) => {
		const store = new FakeFeedback();
		const audit = new FakeAudit();
		const log = new MemoryLogger();
		return {
			store,
			audit,
			log,
			svc: new FeedbackService(store, audit, log, cap),
		};
	};

	test("stores valid feedback with the country, and audits it", () => {
		const { store, audit, svc } = make();
		const r = svc.submit(body, ctx);
		expect(r.kind).toBe("stored");
		if (r.kind !== "stored") return;
		expect(isRef(r.ref)).toBe(true);
		expect(store.rows[0]).toMatchObject({
			ref: r.ref,
			topic: "using",
			country: "GB",
			contactOk: true,
			email: "a@b.co",
		});
		expect(audit.entries).toEqual([
			{
				at: "2026-12-12T10:00:00.000Z",
				actor: "visitor",
				action: "feedback.create",
				resource: r.ref,
				requestId: "req-1",
				country: "GB",
			},
		]);
	});

	test("never logs the message or the email", () => {
		const { log, svc } = make();
		svc.submit(body, ctx);
		const text = JSON.stringify(log.lines);
		expect(text).not.toContain("400 drones");
		expect(text).not.toContain("a@b.co");
	});

	test("invalid input stores nothing", () => {
		const { store, audit, svc } = make();
		const r = svc.submit({ topic: "using", message: "short" }, ctx);
		expect(r.kind).toBe("invalid");
		expect(store.rows).toHaveLength(0);
		expect(audit.entries).toHaveLength(0);
	});

	test("the honeypot answers like success but stores nothing", () => {
		const { store, audit, log, svc } = make();
		const r = svc.submit({ ...body, website: "http://spam" }, ctx);
		expect(r.kind).toBe("stored");
		expect(store.rows).toHaveLength(0);
		expect(audit.entries).toHaveLength(0);
		expect(log.lines.some((l) => l.msg.includes("honeypot"))).toBe(true);
	});

	test("stops at the daily cap; the next day is fine again", () => {
		const { svc } = make(2);
		expect(svc.submit(body, ctx).kind).toBe("stored");
		expect(svc.submit(body, ctx).kind).toBe("stored");
		expect(svc.submit(body, ctx).kind).toBe("busy");
		expect(
			svc.submit(body, { ...ctx, now: new Date("2026-12-13T00:00:01Z") }).kind,
		).toBe("stored");
	});

	test("status changes and deletion check their input and are audited", () => {
		const { store, audit, svc } = make();
		const r = svc.submit(body, ctx);
		if (r.kind !== "stored") throw new Error("not stored");
		expect(svc.setStatus(r.ref, "read", "admin-cli")).toBe(true);
		expect(store.rows[0]?.status).toBe("read");
		expect(svc.setStatus("FB-ZZZZZZZZ", "read", "admin-cli")).toBe(false);
		expect(() => svc.setStatus(r.ref, "archived", "admin-cli")).toThrow(
			"status must be one of",
		);
		expect(() => svc.setStatus("FB-1", "read", "admin-cli")).toThrow(
			"not a feedback reference",
		);
		expect(() => svc.delete("x'; DROP TABLE feedback;--", "admin-cli")).toThrow(
			"not a feedback reference",
		);
		expect(() => svc.setStatus(r.ref, "done", "Bad Actor!")).toThrow(
			"bad actor",
		);
		expect(svc.delete(r.ref, "admin-cli")).toBe(true);
		expect(svc.delete(r.ref, "admin-cli")).toBe(false);
		expect(audit.entries.map((e) => e.action)).toEqual([
			"feedback.create",
			"feedback.status.read",
			"feedback.delete",
		]);
	});

	test("list checks its limit", () => {
		const { svc } = make();
		expect(() => svc.list(0)).toThrow();
		expect(() => svc.list(1001)).toThrow();
		expect(svc.list(1)).toEqual([]);
	});

	test("references are random and well-formed", () => {
		const refs = new Set(Array.from({ length: 200 }, newRef));
		expect(refs.size).toBe(200);
		for (const r of refs) expect(isRef(r)).toBe(true);
		for (const bad of [
			"FB-abcdefgh",
			"FB-ABCDEFG",
			"FB-ABCDEFGH1",
			"XX-ABCDEFGH",
			"FB-ABCDEFG8",
		])
			expect(isRef(bad)).toBe(false);
	});
});

describe("StatsService", () => {
	const pages = new Set(["/", "/compare.html"]);
	const v = {
		ip: "1.2.3.4",
		userAgent: "UA",
		country: "IN",
		now: new Date("2026-12-12T10:00:00Z"),
	};

	test("counts a view of a known page with its referring site, and the visitor", () => {
		const store = new FakeStats();
		const s = new StatsService(
			store,
			new VisitorHasher(SECRET),
			pages,
			"strokepack.io",
		);
		expect(
			s.pageView({ p: "/compare.html", r: "https://www.linkedin.com/feed" }, v),
		).toBe(true);
		expect(store.calls[0]).toEqual([
			"view",
			"2026-12-12",
			"/compare.html",
			"IN",
			"linkedin.com",
		]);
		expect(store.calls[1]?.[0]).toBe("visitor");
		expect(String(store.calls[1]?.[2])).toMatch(/^[0-9a-f]{64}$/);
		expect(JSON.stringify(store.calls)).not.toContain("1.2.3.4");
	});

	test.each([null, "x", {}, { p: "/nope.html" }, { p: "/../etc" }, { p: 5 }])(
		"ignores beacon %p",
		(b) => {
			const store = new FakeStats();
			const s = new StatsService(
				store,
				new VisitorHasher(SECRET),
				pages,
				"strokepack.io",
			);
			expect(s.pageView(b, v)).toBe(false);
			expect(store.calls).toEqual([]);
		},
	);

	test("counts known click targets only", () => {
		const store = new FakeStats();
		const s = new StatsService(
			store,
			new VisitorHasher(SECRET),
			pages,
			"strokepack.io",
		);
		expect(s.click({ t: "github" }, v)).toBe(true);
		expect(s.click({ t: "evil" }, v)).toBe(false);
		expect(s.click(null, v)).toBe(false);
		expect(store.calls).toEqual([["click", "2026-12-12", "github", "IN"]]);
	});

	test("downloads and roll-ups go to the store", () => {
		const store = new FakeStats();
		const s = new StatsService(
			store,
			new VisitorHasher(SECRET),
			pages,
			"strokepack.io",
		);
		s.download("a.tar.gz", v);
		s.rollUp(v.now);
		expect(store.calls).toEqual([
			["download", "2026-12-12", "a.tar.gz", "IN"],
			["rollup", "2026-12-12"],
		]);
	});
});

describe("GitHub downloads", () => {
	const releases = [
		{
			tag_name: "v0.1.0",
			assets: [{ name: "strokepack-linux.tar.gz", download_count: 12 }],
		},
		{ tag_name: "v0.0.9", assets: [] },
	];

	test("parses releases", () => {
		expect(parseReleases(releases)).toEqual([
			{
				tag: "v0.1.0",
				assets: [{ name: "strokepack-linux.tar.gz", downloads: 12 }],
			},
			{ tag: "v0.0.9", assets: [] },
		]);
	});

	test.each([
		[{}, "expected an array"],
		[[{ tag_name: "../x", assets: [] }], "bad tag_name"],
		[[{ tag_name: "v1", assets: "x" }], "bad assets"],
		[
			[{ tag_name: "v1", assets: [{ name: "a b", download_count: 1 }] }],
			"bad name",
		],
		[
			[{ tag_name: "v1", assets: [{ name: "a", download_count: -1 }] }],
			"bad download_count",
		],
		[
			[{ tag_name: "v1", assets: [{ name: "a", download_count: 1.5 }] }],
			"bad download_count",
		],
	])("refuses %p", (json, msg) => {
		expect(() => parseReleases(json)).toThrow(msg);
	});

	test("snapshot calls the fixed URL and stores the counts", async () => {
		const store = new FakeStats();
		const urls: string[] = [];
		const fetcher = (async (url: string) => {
			urls.push(url);
			return new Response(JSON.stringify(releases));
		}) as unknown as typeof fetch;
		const gh = new GithubDownloads(
			"steleios-tech/strokepack",
			store,
			new MemoryLogger(),
			fetcher,
		);
		expect(await gh.snapshot(new Date("2026-12-12T00:00:00Z"))).toBe(1);
		expect(urls).toEqual([
			"https://api.github.com/repos/steleios-tech/strokepack/releases?per_page=100",
		]);
		expect(store.calls).toEqual([
			["github", "2026-12-12", "v0.1.0", "strokepack-linux.tar.gz", 12],
		]);
	});

	test("an error answer stores nothing", async () => {
		const store = new FakeStats();
		const fetcher = (async () =>
			new Response("rate limited", { status: 403 })) as unknown as typeof fetch;
		const gh = new GithubDownloads("o/r", store, new MemoryLogger(), fetcher);
		await expect(gh.snapshot()).rejects.toThrow("answered 403");
		expect(store.calls).toEqual([]);
	});

	test.each(["", "o", "o/r/x", "https://evil/x", "-o/r", "o/r?x"])(
		"refuses repository %p",
		(repo) => {
			expect(
				() => new GithubDownloads(repo, new FakeStats(), new MemoryLogger()),
			).toThrow("bad GitHub repository");
		},
	);
});

describe("DownloadCatalog", () => {
	const sha = (s: string) =>
		new Bun.CryptoHasher("sha256").update(s).digest("hex");
	const setup = (manifest: unknown, files: Record<string, string> = {}) => {
		const dir = mkdtempSync(join(tmpdir(), "dl-"));
		for (const [n, c] of Object.entries(files)) writeFileSync(join(dir, n), c);
		if (manifest !== undefined)
			writeFileSync(join(dir, "downloads.json"), JSON.stringify(manifest));
		return dir;
	};

	test("no manifest means no downloads", () => {
		const dir = setup(undefined);
		expect(DownloadCatalog.load(dir).size).toBe(0);
		rmSync(dir, { recursive: true, force: true });
	});

	test("serves listed files that match their checksum", () => {
		const dir = setup([{ name: "tool-1.0.tar.gz", sha256: sha("bytes") }], {
			"tool-1.0.tar.gz": "bytes",
			"other.bin": "x",
		});
		const c = DownloadCatalog.load(dir);
		expect(c.get("tool-1.0.tar.gz")).toMatchObject({
			name: "tool-1.0.tar.gz",
			size: 5,
		});
		expect(c.get("other.bin")).toBeNull();
		for (const bad of [
			"../downloads.json",
			"downloads.json",
			"TOOL-1.0.tar.gz",
			"",
			"a/b",
		])
			expect(c.get(bad)).toBeNull();
		rmSync(dir, { recursive: true, force: true });
	});

	test.each([
		[{}, {}, "list of up to 200"],
		[[{ name: "../x", sha256: "0".repeat(64) }], {}, "bad file name"],
		[[{ name: "downloads.json", sha256: "0".repeat(64) }], {}, "bad file name"],
		[[{ name: "a.bin", sha256: "XYZ" }], { "a.bin": "x" }, "bad sha256"],
		[
			[{ name: "a.bin", sha256: "0".repeat(64) }],
			{ "a.bin": "x" },
			"does not match",
		],
	])("refuses manifest %p", (manifest, files, msg) => {
		const dir = setup(manifest, files as Record<string, string>);
		expect(() => DownloadCatalog.load(dir)).toThrow(msg);
		rmSync(dir, { recursive: true, force: true });
	});

	test("refuses a file listed twice and a missing file", () => {
		const s = sha("x");
		const dir = setup(
			[
				{ name: "a.bin", sha256: s },
				{ name: "a.bin", sha256: s },
			],
			{ "a.bin": "x" },
		);
		expect(() => DownloadCatalog.load(dir)).toThrow("listed twice");
		rmSync(dir, { recursive: true, force: true });
		const dir2 = setup([{ name: "gone.bin", sha256: s }]);
		expect(() => DownloadCatalog.load(dir2)).toThrow();
		rmSync(dir2, { recursive: true, force: true });
	});

	test("refuses a symbolic link", () => {
		const dir = setup([{ name: "link.bin", sha256: sha("x") }], {
			"real.bin": "x",
		});
		try {
			symlinkSync(join(dir, "real.bin"), join(dir, "link.bin"));
		} catch {
			rmSync(dir, { recursive: true, force: true });
			return; // creating links needs extra rights on Windows
		}
		expect(() => DownloadCatalog.load(dir)).toThrow("not a regular file");
		rmSync(dir, { recursive: true, force: true });
	});
});
