import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { EXIT } from "../../src/strokepack/ExitCodes.ts";
import {
	canonicalReport,
	ReportError,
	type SignedReport,
	type UpdateReport,
	validateReport,
} from "../agent/Report.ts";
import {
	parseAuditQuery,
	queryAudit,
	suspiciousDevices,
} from "../server/AuditQuery.ts";
import { ReportService } from "../server/ReportService.ts";
import {
	type AuditEntry,
	InMemoryReportStore,
	verifyAuditChain,
} from "../server/ReportStore.ts";
import {
	DEFAULT_POLICY,
	decide,
	planOrder,
	seeded,
	summarize,
	unhealthyDevices,
	validatePolicy,
	waveSizes,
} from "../server/Rollout.ts";

const NOW = new Date("2026-12-11T12:00:00.000Z");
const base = (over: Partial<UpdateReport> = {}): UpdateReport => ({
	v: 1,
	deviceId: "edge-001",
	seq: 1,
	release: 2,
	previous: 1,
	code: "passed",
	exit: 0,
	ms: 40,
	health: { passed: 17, total: 17 },
	attempts: 1,
	fallback: false,
	sentAt: NOW.toISOString(),
	...over,
});
const signed = (r: UpdateReport, key: KeyObject): SignedReport => ({
	report: r,
	signature: sign(null, canonicalReport(r), key).toString("base64"),
});
const reason = (fn: () => unknown) => {
	try {
		fn();
		return "ok";
	} catch (e) {
		return e instanceof ReportError ? e.message : `other: ${e}`;
	}
};

const rep = (
	id: string,
	seq: number,
	code: UpdateReport["code"],
	release = 2,
): UpdateReport =>
	code === "passed"
		? base({ deviceId: id, seq, release })
		: base({
				deviceId: id,
				seq,
				release,
				previous: code === "already_newer" ? 5 : 1,
				code,
				exit: EXIT[code],
				health: null,
			});

describe("validateReport", () => {
	test("accepts a pass and a failure", () => {
		expect(validateReport(base())).toEqual(base());
		const failed = base({ code: "wrong_base", exit: 13, health: null });
		expect(validateReport(failed)).toEqual(failed);
		const unhealthy = base({
			code: "health_failed",
			exit: 21,
			health: { passed: 16, total: 17 },
		});
		expect(validateReport(unhealthy)).toEqual(unhealthy);
	});

	test("accepts already_newer, retries and fallbacks", () => {
		const skip = base({
			code: "already_newer",
			exit: 3,
			release: 2,
			previous: 5,
			health: null,
		});
		expect(validateReport(skip)).toEqual(skip);
		const same = { ...skip, previous: 2 };
		expect(validateReport(same)).toEqual(same);
		const retried = base({ attempts: 2 });
		expect(validateReport(retried)).toEqual(retried);
		const fellBack = base({ attempts: 2, fallback: true });
		expect(validateReport(fellBack)).toEqual(fellBack);
		expect(validateReport(base({ attempts: 5 })).attempts).toBe(5);
	});

	test("drops unknown fields (no mass assignment)", () => {
		const r = validateReport({ ...base(), admin: true, release: 2 });
		expect("admin" in r).toBe(false);
	});

	test.each([
		["not an object", null, "report must be an object"],
		["array", [], "report must be an object"],
		["version", { v: 3 }, "unknown report version"],
		["device id upper case", { deviceId: "EDGE-1" }, "bad deviceId"],
		["device id too short", { deviceId: "ed" }, "bad deviceId"],
		["device id with path", { deviceId: "../etc" }, "bad deviceId"],
		["device id too long", { deviceId: `e${"x".repeat(64)}` }, "bad deviceId"],
		["seq 0", { seq: 0 }, "bad seq"],
		["seq fraction", { seq: 1.5 }, "bad seq"],
		["seq string", { seq: "1" }, "bad seq"],
		["release 0", { release: 0 }, "bad release"],
		["release huge", { release: 2_000_000_000 }, "bad release"],
		["previous negative", { previous: -1 }, "bad previous release"],
		["unknown code", { code: "great" }, "unknown code"],
		["prototype code", { code: "__proto__" }, "unknown code"],
		["exit mismatch", { exit: 10 }, "exit does not match code"],
		["ms negative", { ms: -1 }, "bad ms"],
		["ms over 10 min", { ms: 600_001 }, "bad ms"],
		["health over total", { health: { passed: 18, total: 17 } }, "bad health"],
		["health total 0", { health: { passed: 0, total: 0 } }, "bad health"],
		["health missing", { health: undefined }, "bad health"],
		[
			"pass to same release",
			{ release: 1, previous: 1 },
			"passed must move to a newer release",
		],
		[
			"pass with failed check",
			{ health: { passed: 16, total: 17 } },
			"passed needs every health check passed",
		],
		[
			"pass without health",
			{ health: null },
			"passed needs every health check passed",
		],
		[
			"health_failed all ok",
			{ code: "health_failed", exit: 21 },
			"health_failed needs a failed health check",
		],
		["attempts 0", { attempts: 0 }, "bad attempts"],
		["attempts 6", { attempts: 6 }, "bad attempts"],
		["attempts fraction", { attempts: 1.5 }, "bad attempts"],
		["attempts missing", { attempts: undefined }, "bad attempts"],
		["fallback string", { fallback: "yes" }, "bad fallback"],
		["fallback missing", { fallback: undefined }, "bad fallback"],
		[
			"already_newer to a newer release",
			{ code: "already_newer", exit: 3, health: null, release: 2, previous: 1 },
			"already_newer needs a release no newer than the device's",
		],
		[
			"already_newer with health",
			{ code: "already_newer", exit: 3, release: 2, previous: 5 },
			"already_newer means nothing was attempted",
		],
		[
			"already_newer with retries",
			{
				code: "already_newer",
				exit: 3,
				health: null,
				release: 2,
				previous: 5,
				attempts: 2,
			},
			"already_newer means nothing was attempted",
		],
		[
			"already_newer with fallback",
			{
				code: "already_newer",
				exit: 3,
				health: null,
				release: 2,
				previous: 5,
				fallback: true,
			},
			"already_newer means nothing was attempted",
		],
		["sentAt not UTC", { sentAt: "2026-12-11T12:00:00+01:00" }, "bad sentAt"],
		["sentAt garbage", { sentAt: "yesterday" }, "bad sentAt"],
		[
			"sentAt impossible date",
			{ sentAt: "2026-13-45T12:00:00Z" },
			"bad sentAt",
		],
	])("rejects %s", (_name, over, msg) => {
		const input =
			over === null || Array.isArray(over) ? over : { ...base(), ...over };
		expect(reason(() => validateReport(input))).toBe(msg as string);
	});
});

describe("canonicalReport", () => {
	test("is stable and covers every field", () => {
		const a = new TextDecoder().decode(canonicalReport(base()));
		expect(a).toBe(new TextDecoder().decode(canonicalReport(base())));
		for (const over of [
			{ seq: 2 },
			{ code: "auth_failed" as const },
			{ ms: 41 },
			{ health: null },
			{ sentAt: "2026-12-11T12:00:01.000Z" },
		]) {
			expect(new TextDecoder().decode(canonicalReport(base(over)))).not.toBe(a);
		}
	});
});

describe("ReportService", () => {
	const dev = generateKeyPairSync("ed25519");
	const other = generateKeyPairSync("ed25519");
	const make = (opts = {}) => {
		const store = new InMemoryReportStore();
		const svc = new ReportService(
			new Map([["edge-001", dev.publicKey]]),
			store,
			opts,
		);
		return { store, svc };
	};
	const send = (svc: ReportService, body: unknown, now = NOW) =>
		svc.receive(typeof body === "string" ? body : JSON.stringify(body), now);

	test("accepts a genuine report and stores it", () => {
		const { store, svc } = make();
		expect(send(svc, signed(base(), dev.privateKey))).toEqual({
			accepted: true,
			reason: "accepted",
			deviceId: "edge-001",
		});
		expect(store.reports()).toHaveLength(1);
	});

	test.each([
		["not JSON", "{{", "invalid"],
		["array", "[]", "invalid"],
		["missing report", { signature: "x" }, "invalid"],
		["oversized", JSON.stringify({ pad: "x".repeat(17_000) }), "too_large"],
	])("rejects %s", (_n, body, why) => {
		const { store, svc } = make();
		expect(send(svc, body).reason).toBe(why);
		expect(store.reports()).toHaveLength(0);
	});

	test("unknown device", () => {
		const { svc } = make();
		const r = send(svc, signed(base({ deviceId: "edge-999" }), dev.privateKey));
		expect(r).toEqual({
			accepted: false,
			reason: "unknown_device",
			deviceId: "edge-999",
		});
	});

	test("signed with another key", () => {
		const { svc } = make();
		expect(send(svc, signed(base(), other.privateKey)).reason).toBe(
			"bad_signature",
		);
	});

	test("field edited after signing", () => {
		const { svc } = make();
		const s = signed(
			base({ code: "auth_failed", exit: 10, health: null }),
			dev.privateKey,
		);
		const edited = {
			...s,
			report: {
				...s.report,
				code: "passed",
				exit: 0,
				health: { passed: 17, total: 17 },
			},
		};
		expect(send(svc, edited).reason).toBe("bad_signature");
	});

	test.each([undefined, 42, "", "not base64!", "A".repeat(88)])(
		"malformed signature %p",
		(sig) => {
			const { svc } = make();
			expect(send(svc, { report: base(), signature: sig }).reason).toBe(
				"bad_signature",
			);
		},
	);

	test("replay and out-of-order seq", () => {
		const { svc } = make();
		const first = signed(base({ seq: 5 }), dev.privateKey);
		expect(send(svc, first).accepted).toBe(true);
		expect(send(svc, first).reason).toBe("replay");
		expect(send(svc, signed(base({ seq: 4 }), dev.privateKey)).reason).toBe(
			"replay",
		);
		expect(send(svc, signed(base({ seq: 6 }), dev.privateKey)).accepted).toBe(
			true,
		);
	});

	test("stale or future sentAt", () => {
		const { svc } = make();
		const old = new Date(NOW.getTime() - 6 * 60_000).toISOString();
		const future = new Date(NOW.getTime() + 6 * 60_000).toISOString();
		expect(
			send(svc, signed(base({ sentAt: old }), dev.privateKey)).reason,
		).toBe("stale");
		expect(
			send(svc, signed(base({ seq: 2, sentAt: future }), dev.privateKey))
				.reason,
		).toBe("stale");
		const edge = new Date(NOW.getTime() - 5 * 60_000).toISOString();
		expect(
			send(svc, signed(base({ seq: 3, sentAt: edge }), dev.privateKey))
				.accepted,
		).toBe(true);
	});

	test("rate limit per device, reset after the window", () => {
		const { svc } = make({ rateLimit: 3, rateWindowMs: 1000 });
		const at = (seq: number, ms: number) =>
			send(
				svc,
				signed(base({ seq }), dev.privateKey),
				new Date(NOW.getTime() + ms),
			);
		expect([1, 2, 3].map((s) => at(s, 0).accepted)).toEqual([true, true, true]);
		expect(at(4, 10).reason).toBe("rate_limited");
		expect(at(5, 1000).accepted).toBe(true);
	});

	test("forged reports can't use up a real device's rate limit", () => {
		const { svc } = make({ rateLimit: 2 });
		for (let i = 0; i < 10; i++)
			send(svc, signed(base({ seq: i + 1 }), other.privateKey));
		expect(send(svc, signed(base(), dev.privateKey)).accepted).toBe(true);
	});

	test("a device that keeps flooding is blocked until unblocked", () => {
		const { svc } = make({ rateLimit: 1, rateWindowMs: 60_000, blockAfter: 3 });
		const at = (seq: number) =>
			send(svc, signed(base({ seq }), dev.privateKey)).reason;
		expect(at(1)).toBe("accepted");
		expect([at(2), at(3)]).toEqual(["rate_limited", "rate_limited"]);
		expect(svc.blocked()).toEqual([]);
		expect(at(4)).toBe("rate_limited"); // third strike
		expect(svc.blocked()).toEqual(["edge-001"]);
		// Blocked even after the rate window has passed.
		expect(
			send(
				svc,
				signed(base({ seq: 5 }), dev.privateKey),
				new Date(NOW.getTime() + 120_000),
			).reason,
		).toBe("blocked");
		expect(svc.unblock("edge-001")).toBe(true);
		expect(svc.unblock("edge-001")).toBe(false);
		expect(
			send(
				svc,
				signed(base({ seq: 6 }), dev.privateKey),
				new Date(NOW.getTime() + 120_000),
			).accepted,
		).toBe(true);
	});

	test("forged reports can't get a real device blocked", () => {
		const { svc } = make({ rateLimit: 1, blockAfter: 1 });
		for (let i = 0; i < 10; i++)
			send(svc, signed(base({ seq: i + 1 }), other.privateKey));
		expect(svc.blocked()).toEqual([]);
		expect(send(svc, signed(base(), dev.privateKey)).accepted).toBe(true);
	});

	test.each([0, -1, 1.5, Number.NaN])("blockAfter %p is refused", (n) => {
		expect(() => make({ blockAfter: n })).toThrow("blockAfter");
	});

	test("every attempt is audited, chain intact", () => {
		const { store, svc } = make();
		send(svc, signed(base(), dev.privateKey));
		send(svc, "{{");
		send(svc, signed(base({ seq: 2 }), other.privateKey));
		const audit = store.audit();
		expect(audit.map((e) => [e.accepted, e.reason])).toEqual([
			[true, "accepted"],
			[false, "invalid"],
			[false, "bad_signature"],
		]);
		expect(verifyAuditChain(audit)).toBe(true);
	});
});

describe("verifyAuditChain", () => {
	const chain = () => {
		const s = new InMemoryReportStore();
		for (const r of ["accepted", "replay", "accepted"]) {
			s.appendAudit({
				at: NOW.toISOString(),
				deviceId: "edge-001",
				accepted: r === "accepted",
				reason: r,
			});
		}
		return [...s.audit()];
	};

	test("empty and intact chains pass", () => {
		expect(verifyAuditChain([])).toBe(true);
		expect(verifyAuditChain(chain())).toBe(true);
	});

	test("entries are frozen", () => {
		const e = chain()[0] as AuditEntry;
		expect(() => {
			(e as { accepted: boolean }).accepted = false;
		}).toThrow();
	});

	test("edited, removed or reordered entries break it", () => {
		const c = chain();
		expect(
			verifyAuditChain([
				{ ...(c[1] as AuditEntry), accepted: true },
				...c.slice(2),
			]),
		).toBe(false);
		expect(
			verifyAuditChain([
				c[0],
				{ ...(c[1] as AuditEntry), reason: "accepted" },
				c[2],
			] as AuditEntry[]),
		).toBe(false);
		expect(verifyAuditChain([c[0], c[2]] as AuditEntry[])).toBe(false);
		expect(verifyAuditChain([c[1], c[0], c[2]] as AuditEntry[])).toBe(false);
		expect(verifyAuditChain(c.slice(1))).toBe(false);
	});
});

describe("Rollout", () => {
	test("wave sizes are cumulative and at least 1", () => {
		expect(waveSizes(200, DEFAULT_POLICY.waves)).toEqual([10, 50, 100, 200]);
		expect(waveSizes(3, DEFAULT_POLICY.waves)).toEqual([1, 1, 2, 3]);
		expect(() => waveSizes(0, [1])).toThrow();
		expect(() => waveSizes(1.5, [1])).toThrow();
	});

	test.each([
		[{ waves: [] }],
		[{ waves: [0.5] }],
		[{ waves: [0, 1] }],
		[{ waves: [0.5, 0.5, 1] }],
		[{ waves: [0.6, 0.3, 1] }],
		[{ waves: [0.5, 1.2] }],
		[{ maxFailureRate: -0.1 }],
		[{ maxFailureRate: 1.1 }],
		[{ maxFailureRate: Number.NaN }],
		[{ minReports: 0 }],
		[{ minReports: 2.5 }],
	])("rejects policy %p", (over) => {
		expect(() => validatePolicy({ ...DEFAULT_POLICY, ...over })).toThrow();
	});

	test("accepts the default and a single-wave policy", () => {
		expect(validatePolicy(DEFAULT_POLICY)).toBe(DEFAULT_POLICY);
		expect(() =>
			validatePolicy({ ...DEFAULT_POLICY, waves: [1] }),
		).not.toThrow();
	});

	test("summarize counts the latest report per targeted device", () => {
		const reports = [
			rep("edge-001", 1, "auth_failed"),
			rep("edge-001", 2, "passed"), // retried and passed
			rep("edge-002", 1, "wrong_base"),
			rep("edge-003", 1, "passed", 3), // other release: ignored
			rep("edge-009", 1, "passed"), // not targeted: ignored
		];
		const s = summarize(2, ["edge-001", "edge-002", "edge-003"], reports);
		expect([s.passed, s.failed, s.pending]).toEqual([1, 1, 1]);
		expect(s.byCode).toEqual({ wrong_base: 1 });
		expect(s.devices).toEqual({
			"edge-001": "passed",
			"edge-002": "wrong_base",
			"edge-003": "pending",
		});
	});

	test("after the deadline silent devices are no_report failures", () => {
		const s = summarize(
			2,
			["edge-001", "edge-002"],
			[rep("edge-001", 1, "passed")],
			true,
		);
		expect([s.passed, s.failed, s.pending]).toEqual([1, 1, 0]);
		expect(s.byCode).toEqual({ no_report: 1 });
	});

	test("decide: waits for enough reports, then pauses above the limit", () => {
		const policy = { ...DEFAULT_POLICY, maxFailureRate: 0.2, minReports: 5 };
		const ids = ["a01", "a02", "a03", "a04", "a05"].map((x) => `edge-${x}`);
		const with_ = (fails: number, reported = 5) =>
			summarize(
				2,
				ids,
				ids
					.slice(0, reported)
					.map((id, i) => rep(id, 1, i < fails ? "auth_failed" : "passed")),
			);
		expect(decide(with_(4, 4), policy)).toBe("continue"); // only 4 reported
		expect(decide(with_(1), policy)).toBe("continue"); // 20%: at the limit
		expect(decide(with_(2), policy)).toBe("pause"); // 40%
	});

	test("summarize: skipped, recovered and security counts", () => {
		const ids = ["edge-001", "edge-002", "edge-003", "edge-004", "edge-005"];
		const s = summarize(2, ids, [
			rep("edge-001", 1, "already_newer"),
			base({ deviceId: "edge-002", attempts: 2 }),
			base({ deviceId: "edge-003", attempts: 2, fallback: true }),
			rep("edge-004", 1, "signature_failed"),
			base({ deviceId: "edge-005" }),
		]);
		expect([s.passed, s.failed, s.skipped, s.pending]).toEqual([3, 1, 1, 0]);
		expect(s.recovered).toEqual({ retried: 1, fallback: 1 });
		expect(s.security).toBe(1);
		expect(s.byCode).toEqual({ signature_failed: 1 });
		expect(s.devices["edge-001"]).toBe("already_newer");
	});

	test("decide: one refused signature stops at once", () => {
		const s = summarize(
			4,
			["edge-001"],
			[rep("edge-001", 1, "signature_failed", 4)],
		);
		expect(decide(s, { ...DEFAULT_POLICY, minReports: 100 })).toBe(
			"stop_security",
		);
	});

	test("decide: skipped devices don't count as reports", () => {
		const ids = Array.from({ length: 10 }, (_, i) => `edge-0${10 + i}`);
		const s = summarize(
			2,
			ids,
			ids.map((id, i) => rep(id, 1, i < 9 ? "already_newer" : "auth_failed")),
		);
		expect(decide(s, { ...DEFAULT_POLICY, minReports: 5 })).toBe("continue");
	});
});

describe("planOrder", () => {
	const fleet = Array.from(
		{ length: 50 },
		(_, i) => `edge-${String(i + 1).padStart(3, "0")}`,
	);

	test("every device exactly once", () => {
		const order = planOrder(fleet, 2, { seed: 7 });
		expect(order).toHaveLength(fleet.length);
		expect([...order].sort()).toEqual(fleet);
	});

	test("deterministic for the same seed and release", () => {
		expect(planOrder(fleet, 3, { seed: 7 })).toEqual(
			planOrder(fleet, 3, { seed: 7 }),
		);
	});

	test("a different order for every release", () => {
		const first = (r: number) => planOrder(fleet, r, { seed: 7 }).slice(0, 5);
		expect(first(2)).not.toEqual(first(3));
		expect(first(3)).not.toEqual(first(4));
		// No device leads all three first waves.
		const shared = first(2).filter(
			(id) => first(3).includes(id) && first(4).includes(id),
		);
		expect(shared.length).toBeLessThan(5);
	});

	test("canary first in the given order, held back last", () => {
		const hold = new Set(["edge-001", "edge-002"]);
		const order = planOrder(fleet, 2, {
			seed: 7,
			canary: ["edge-050", "edge-010"],
			holdBack: hold,
		});
		expect(order.slice(0, 2)).toEqual(["edge-050", "edge-010"]);
		expect(new Set(order.slice(-2))).toEqual(hold);
		expect(order).toHaveLength(fleet.length);
	});

	test("held back wins over canary", () => {
		const order = planOrder(fleet, 2, {
			seed: 7,
			canary: ["edge-001"],
			holdBack: new Set(["edge-001"]),
		});
		expect(order.at(-1)).toBe("edge-001");
		expect(order.filter((id) => id === "edge-001")).toHaveLength(1);
	});

	test("rejects duplicates and unknown canaries", () => {
		expect(() => planOrder(["edge-001", "edge-001"], 2, { seed: 1 })).toThrow(
			"duplicate",
		);
		expect(() =>
			planOrder(fleet, 2, { seed: 1, canary: ["edge-999"] }),
		).toThrow("not in the fleet");
	});

	test("empty fleet gives an empty plan", () => {
		expect(planOrder([], 2, { seed: 1 })).toEqual([]);
	});

	test("seeded: same seed same numbers, all in [0, 1)", () => {
		const a = seeded(42);
		const b = seeded(42);
		const xs = Array.from({ length: 100 }, () => a());
		expect(xs).toEqual(Array.from({ length: 100 }, () => b()));
		expect(xs.every((x) => x >= 0 && x < 1)).toBe(true);
	});
});

describe("unhealthyDevices", () => {
	const ids = Array.from({ length: 10 }, (_, i) => `edge-0${10 + i}`);
	const run = (fails: number, extra: UpdateReport[] = []) =>
		summarize(
			2,
			ids,
			[
				...ids
					.slice(0, 9)
					.map((id, i) => rep(id, 1, i < fails ? "wrong_base" : "passed")),
				...extra,
			],
			true,
		);

	test("failed and silent devices on a good release", () => {
		// 1 failed + 1 no_report of 10: 80% passed.
		expect(unhealthyDevices(run(1))).toEqual(new Set(["edge-010", "edge-019"]));
	});

	test("skipped devices are not unhealthy", () => {
		const s = run(0, [rep("edge-019", 1, "already_newer")]);
		expect(unhealthyDevices(s)).toEqual(new Set());
	});

	test("a bad release blames the release, not the devices", () => {
		expect(unhealthyDevices(run(5))).toEqual(new Set());
	});

	test("nothing reported: nobody is held back", () => {
		expect(unhealthyDevices(summarize(2, ids, []))).toEqual(new Set());
	});
});

describe("AuditQuery", () => {
	const q = (s: string) => parseAuditQuery(new URLSearchParams(s));

	test("defaults", () => {
		expect(q("")).toEqual({ filter: "all", device: null, limit: 50 });
		expect(q("device=")).toEqual({ filter: "all", device: null, limit: 50 });
	});

	test("accepts valid values, including the limit bounds", () => {
		expect(q("filter=rejected&device=edge-042&limit=1")).toEqual({
			filter: "rejected",
			device: "edge-042",
			limit: 1,
		});
		expect(q("filter=accepted&limit=200").limit).toBe(200);
	});

	test.each([
		["filter=everything", "filter"],
		["filter=", "filter"],
		["device=EDGE-1", "bad device id"],
		["device=../x", "bad device id"],
		["device=ab", "bad device id"],
		[`device=e${"x".repeat(64)}`, "bad device id"],
		["limit=0", "limit"],
		["limit=201", "limit"],
		["limit=-1", "limit"],
		["limit=1.5", "limit"],
		["limit=abc", "limit"],
		["limit=1000", "limit"],
		["limit=", "limit"],
		["admin=1", "unknown parameter"],
	])("rejects %s", (query, msg) => {
		expect(() => q(query)).toThrow(msg);
	});

	const entries = () => {
		const s = new InMemoryReportStore();
		s.appendAudit({
			at: "2026-12-11T12:00:00.000Z",
			deviceId: "edge-001",
			accepted: true,
			reason: "accepted",
		});
		s.appendAudit({
			at: "2026-12-11T12:00:01.000Z",
			deviceId: "edge-001",
			accepted: false,
			reason: "replay",
		});
		s.appendAudit({
			at: "2026-12-11T12:00:02.000Z",
			deviceId: "edge-002",
			accepted: false,
			reason: "bad_signature",
		});
		s.appendAudit({
			at: "2026-12-11T12:00:03.000Z",
			deviceId: null,
			accepted: false,
			reason: "invalid",
		});
		s.appendAudit({
			at: "2026-12-11T12:00:04.000Z",
			deviceId: "edge-999",
			accepted: false,
			reason: "unknown_device",
		});
		for (let i = 0; i < 3; i++)
			s.appendAudit({
				at: "2026-12-11T12:00:05.000Z",
				deviceId: "edge-003",
				accepted: false,
				reason: "rate_limited",
			});
		s.appendAudit({
			at: "2026-12-11T12:00:06.000Z",
			deviceId: "edge-003",
			accepted: false,
			reason: "blocked",
		});
		return s.audit();
	};

	test("filters by result and device, newest first, limited", () => {
		const all = entries();
		expect(queryAudit(all, q("")).total).toBe(all.length);
		expect(
			queryAudit(all, q("filter=accepted")).entries.map((e) => e.reason),
		).toEqual(["accepted"]);
		const rej = queryAudit(all, q("filter=rejected&limit=2"));
		expect(rej.total).toBe(all.length - 1);
		expect(rej.entries.map((e) => e.reason)).toEqual([
			"blocked",
			"rate_limited",
		]);
		expect(
			queryAudit(all, q("device=edge-001")).entries.map((e) => e.reason),
		).toEqual(["replay", "accepted"]);
		expect(queryAudit(all, q("device=edge-404")).total).toBe(0);
	});

	test("suspicious devices: flags, worst first, unattributed left out", () => {
		const enrolled = new Set(["edge-001", "edge-002", "edge-003"]);
		const list = suspiciousDevices(entries(), (id) => enrolled.has(id), [
			"edge-003",
		]);
		expect(list.map((d) => [d.deviceId, d.flags])).toEqual([
			["edge-003", ["blocked", "flooding"]],
			["edge-001", ["replay"]],
			["edge-002", ["impersonation"]],
			["edge-999", ["not_enrolled"]],
		]);
		expect(list[0]?.reasons).toEqual({ rate_limited: 3, blocked: 1 });
		expect(list[0]?.rejected).toBe(4);
	});

	test("no rejections, no suspects", () => {
		expect(suspiciousDevices([], () => true, [])).toEqual([]);
	});
});
