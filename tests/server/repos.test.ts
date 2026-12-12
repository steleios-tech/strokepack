import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { migrate } from "../../server/src/db/Db.ts";
import { AuditRepository } from "../../server/src/repos/AuditRepository.ts";
import {
	FeedbackRepository,
	type NewFeedback,
} from "../../server/src/repos/FeedbackRepository.ts";
import { StatsRepository } from "../../server/src/repos/StatsRepository.ts";
import { memoryDb } from "./helpers.ts";

const item = (over: Partial<NewFeedback> = {}): NewFeedback => ({
	ref: "FB-ABCDEFGH",
	createdAt: "2026-12-12T10:00:00.000Z",
	topic: "evaluating",
	useCase: "",
	message: "A message that is long enough.",
	name: "",
	email: "",
	contactOk: false,
	country: "GB",
	...over,
});

describe("migrations", () => {
	const dir = () => mkdtempSync(join(tmpdir(), "mig-"));

	test("apply once, in order, and are recorded", () => {
		const d = dir();
		writeFileSync(join(d, "001_a.sql"), "CREATE TABLE a (x INTEGER);");
		writeFileSync(join(d, "002_b.sql"), "CREATE TABLE b (x INTEGER);");
		const db = new Database(":memory:");
		expect(migrate(db, d)).toBe(2);
		expect(migrate(db, d)).toBe(0);
		expect(
			db.query("SELECT COUNT(*) AS n FROM schema_migrations").get(),
		).toEqual({ n: 2 });
		rmSync(d, { recursive: true, force: true });
	});

	test("refuse a gap, a bad name, and an edited migration", () => {
		const d = dir();
		writeFileSync(join(d, "001_a.sql"), "CREATE TABLE a (x INTEGER);");
		writeFileSync(join(d, "003_c.sql"), "CREATE TABLE c (x INTEGER);");
		expect(() => migrate(new Database(":memory:"), d)).toThrow("without gaps");
		rmSync(join(d, "003_c.sql"));
		writeFileSync(join(d, "002-B.sql"), "SELECT 1;");
		expect(() => migrate(new Database(":memory:"), d)).toThrow(
			"bad migration file name",
		);
		rmSync(join(d, "002-B.sql"));
		const db = new Database(":memory:");
		migrate(db, d);
		writeFileSync(
			join(d, "001_a.sql"),
			"CREATE TABLE a (x INTEGER, y INTEGER);",
		);
		expect(() => migrate(db, d)).toThrow("has been changed");
		rmSync(d, { recursive: true, force: true });
	});

	test("a failing migration leaves nothing behind", () => {
		const d = dir();
		writeFileSync(
			join(d, "001_a.sql"),
			"CREATE TABLE a (x INTEGER); THIS IS NOT SQL;",
		);
		const db = new Database(":memory:");
		expect(() => migrate(db, d)).toThrow();
		expect(
			db.query("SELECT name FROM sqlite_master WHERE name = 'a'").get(),
		).toBeNull();
		rmSync(d, { recursive: true, force: true });
	});
});

describe("FeedbackRepository", () => {
	test("insert, list, find, change status, delete", () => {
		const r = new FeedbackRepository(memoryDb());
		r.insert(item());
		r.insert(
			item({
				ref: "FB-BBBBBBBB",
				topic: "bug",
				email: "a@b.co",
				contactOk: true,
			}),
		);
		expect(r.list(10).map((f) => f.ref)).toEqual([
			"FB-BBBBBBBB",
			"FB-ABCDEFGH",
		]);
		expect(r.byRef("FB-BBBBBBBB")).toMatchObject({
			topic: "bug",
			contactOk: true,
			status: "new",
		});
		expect(r.setStatus("FB-BBBBBBBB", "done")).toBe(true);
		expect(r.list(10, "done").map((f) => f.ref)).toEqual(["FB-BBBBBBBB"]);
		expect(r.list(10, "new").map((f) => f.ref)).toEqual(["FB-ABCDEFGH"]);
		expect(r.setStatus("FB-ZZZZZZZZ", "done")).toBe(false);
		expect(r.delete("FB-ABCDEFGH")).toBe(true);
		expect(r.delete("FB-ABCDEFGH")).toBe(false);
		expect(r.byRef("FB-ABCDEFGH")).toBeNull();
	});

	test("counts items since a time", () => {
		const r = new FeedbackRepository(memoryDb());
		r.insert(item({ createdAt: "2026-12-11T23:00:00.000Z" }));
		r.insert(
			item({ ref: "FB-CCCCCCCC", createdAt: "2026-12-12T01:00:00.000Z" }),
		);
		expect(r.countSince("2026-12-12T00:00:00.000Z")).toBe(1);
	});

	test("the database itself refuses bad rows, even if the service were bypassed", () => {
		const r = new FeedbackRepository(memoryDb());
		const bad: Partial<NewFeedback>[] = [
			{ ref: "FB-abc" },
			{ ref: "FB-ABCDEFG1" },
			{ topic: "admin" as NewFeedback["topic"] },
			{ message: "short" },
			{ message: "x".repeat(5001) },
			{ name: "n".repeat(101) },
			{ country: "GBR" },
		];
		for (const b of bad) expect(() => r.insert(item(b))).toThrow();
		r.insert(item());
		expect(() => r.insert(item())).toThrow();
	});
});

describe("StatsRepository", () => {
	test("counts page views, visitors, clicks and downloads, and summarises them", () => {
		const s = new StatsRepository(memoryDb());
		s.addPageView("2026-12-12", "/", "GB", "linkedin.com");
		s.addPageView("2026-12-12", "/", "GB", "linkedin.com");
		s.addPageView("2026-12-12", "/compare.html", "IN", "");
		s.addPageView("2026-12-11", "/", "US", "");
		expect(s.addVisitor("2026-12-12", "h1")).toBe(true);
		expect(s.addVisitor("2026-12-12", "h1")).toBe(false);
		s.addVisitor("2026-12-12", "h2");
		s.addVisitor("2026-12-11", "h1");
		s.addClick("2026-12-12", "github", "GB");
		s.addClick("2026-12-12", "github", "IN");
		s.addSiteDownload("2026-12-12", "tool.tar.gz", "GB");
		s.setGithubDownloads("2026-12-11", "v0.1.0", "a.tar.gz", 3);
		s.setGithubDownloads("2026-12-12", "v0.1.0", "a.tar.gz", 5);
		s.setGithubDownloads("2026-12-12", "v0.1.0", "a.tar.gz", 6);

		const all = s.summary("2026-12-01");
		expect(all.views).toBe(4);
		expect(all.visitors).toBe(3);
		expect(all.topPages[0]).toEqual({ path: "/", views: 3 });
		expect(all.countries).toEqual([
			{ country: "GB", views: 2 },
			{ country: "IN", views: 1 },
			{ country: "US", views: 1 },
		]);
		expect(all.referrers).toEqual([{ referrer: "linkedin.com", views: 2 }]);
		expect(all.clicks).toEqual([{ target: "github", clicks: 2 }]);
		expect(all.siteDownloads).toEqual([{ file: "tool.tar.gz", downloads: 1 }]);
		expect(all.githubDownloads).toEqual([
			{ tag: "v0.1.0", asset: "a.tar.gz", downloads: 6 },
		]);
		expect(all.daily).toEqual([
			{ day: "2026-12-11", views: 1, visitors: 1 },
			{ day: "2026-12-12", views: 3, visitors: 2 },
		]);
		expect(s.summary("2026-12-12").views).toBe(3);
	});

	test("rolling up keeps the counts but deletes the hashes", () => {
		const db = memoryDb();
		const s = new StatsRepository(db);
		s.addPageView("2026-12-10", "/", "GB", "");
		s.addVisitor("2026-12-10", "a");
		s.addVisitor("2026-12-10", "b");
		s.addVisitor("2026-12-12", "c");
		expect(s.rollUpVisitors("2026-12-12")).toBe(2);
		expect(db.query("SELECT COUNT(*) AS n FROM visitor_hashes").get()).toEqual({
			n: 1,
		});
		expect(s.summary("2026-12-01").visitors).toBe(3);
		expect(s.rollUpVisitors("2026-12-12")).toBe(0);
		expect(s.summary("2026-12-01").visitors).toBe(3);
	});

	test("an empty database summarises to zeros", () => {
		const sum = new StatsRepository(memoryDb()).summary("2026-01-01");
		expect(sum).toMatchObject({
			views: 0,
			visitors: 0,
			topPages: [],
			githubDownloads: [],
			daily: [],
		});
	});
});

describe("AuditRepository", () => {
	const entry = (resource: string) => ({
		at: "2026-12-12T10:00:00.000Z",
		actor: "visitor",
		action: "feedback.create",
		resource,
		requestId: "r",
		country: "GB",
	});

	test("chains entries and verifies them", () => {
		const a = new AuditRepository(memoryDb());
		expect(a.verify()).toBeNull();
		a.append(entry("FB-AAAAAAAA"));
		a.append(entry("FB-BBBBBBBB"));
		expect(a.verify()).toBeNull();
	});

	test("refuses UPDATE and DELETE", () => {
		const db = memoryDb();
		const a = new AuditRepository(db);
		a.append(entry("FB-AAAAAAAA"));
		expect(() => db.exec("UPDATE audit_log SET actor = 'x'")).toThrow(
			"append-only",
		);
		expect(() => db.exec("DELETE FROM audit_log")).toThrow("append-only");
	});

	test("detects an edited or removed row even if the triggers were dropped", () => {
		const db = memoryDb();
		const a = new AuditRepository(db);
		for (const r of ["FB-AAAAAAAA", "FB-BBBBBBBB", "FB-CCCCCCCC"])
			a.append(entry(r));
		db.exec(
			"DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete;",
		);
		db.exec("UPDATE audit_log SET resource = 'FB-ZZZZZZZZ' WHERE id = 2");
		expect(a.verify()).toBe(2);
		db.exec("UPDATE audit_log SET resource = 'FB-BBBBBBBB' WHERE id = 2");
		expect(a.verify()).toBeNull();
		db.exec("DELETE FROM audit_log WHERE id = 2");
		expect(a.verify()).toBe(3);
	});
});
