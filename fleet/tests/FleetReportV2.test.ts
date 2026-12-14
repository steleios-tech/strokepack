import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { EXIT } from "../../src/strokepack/ExitCodes.ts";
import {
	canonicalReport,
	type DeviceSlots,
	ReportError,
	type SlotReport,
	type UpdateReport,
	validateReport,
} from "../agent/Report.ts";
import { type DeviceView, fleetView } from "../server/FleetStatus.ts";
import { ReportService } from "../server/ReportService.ts";
import { InMemoryReportStore } from "../server/ReportStore.ts";
import { type Catalog, triage } from "../server/Triage.ts";

/**
 * v2 device reports (ML-DSA-87, A/B slot status, pre-flight), the report
 * server's key binding, the fleet view and triage: every rule with a case
 * that passes and one that fails.
 */
const NOW = new Date("2027-06-01T12:00:00.000Z");
const DAY = 86_400_000;
const H = (c: string) => c.repeat(96);
const EMPTY: SlotReport = {
	status: "empty",
	release: 0,
	manifestVersion: 0,
	packSha384: H("0"),
};
const slot = (
	release: number,
	status: SlotReport["status"] = "installed",
): SlotReport => ({
	status,
	release,
	manifestVersion: release,
	packSha384: H(String(release % 10)),
});
/** Release `floor` committed in b; a failed release 3 in a. */
const slots = (over: Partial<DeviceSlots> = {}): DeviceSlots => ({
	generation: 9,
	committed: "b",
	floor: 2,
	trial: null,
	a: slot(3, "failed"),
	b: slot(2),
	...over,
});
const v2 = (over: Partial<UpdateReport> = {}): UpdateReport => ({
	v: 2,
	deviceId: "edge-001",
	seq: 1,
	release: 3,
	previous: 2,
	code: "health_failed",
	exit: EXIT.health_failed,
	ms: 10,
	health: { passed: 0, total: 1 },
	attempts: 1,
	fallback: false,
	sentAt: NOW.toISOString(),
	slots: slots(),
	preflight: { clean: true, committed: true, trial: null },
	...over,
});
const passed = (over: Partial<UpdateReport> = {}) =>
	v2({
		code: "passed",
		exit: 0,
		release: 3,
		health: { passed: 1, total: 1 },
		slots: slots({ committed: "a", floor: 3, a: slot(3), b: slot(2) }),
		...over,
	});
const why = (r: unknown) => {
	try {
		validateReport(r);
		return "ok";
	} catch (e) {
		return e instanceof ReportError ? e.message : `other: ${e}`;
	}
};

describe("v2 report validation", () => {
	test("accepts a pass, a health failure, a refusal and a heartbeat", () => {
		expect(validateReport(passed())).toEqual(passed());
		expect(validateReport(v2())).toEqual(v2());
		const refused = v2({
			code: "rollback_refused",
			exit: 12,
			release: 1,
			health: null,
		});
		expect(why(refused)).toBe("ok");
		const heartbeat = v2({
			code: "already_newer",
			exit: 3,
			release: 2,
			health: null,
		});
		expect(why(heartbeat)).toBe("ok");
		const unreadable = v2({
			code: "auth_failed",
			exit: 10,
			health: null,
			slots: null,
			preflight: null,
		});
		expect(why(unreadable)).toBe("ok");
	});

	test("provisioning (a fresh device) may skip the pre-flight", () => {
		const first = passed({
			release: 1,
			previous: 0,
			preflight: null,
			slots: slots({ committed: "a", floor: 1, a: slot(1), b: EMPTY }),
		});
		expect(why(first)).toBe("ok");
		expect(why({ ...first, previous: 1, release: 2 })).not.toBe("ok");
	});

	test("a trial in progress is reported", () => {
		const r = v2({
			code: "start_failed",
			exit: 20,
			health: null,
			slots: slots({
				trial: { slot: "a", attemptsLeft: 1, attemptsUsed: 1 },
				a: slot(3),
			}),
		});
		expect(why(r)).toBe("ok");
	});

	test.each([
		[
			"v2 without slots",
			(r: UpdateReport) => {
				const { slots: _, ...rest } = r;
				return rest;
			},
		],
		[
			"v2 without preflight",
			(r: UpdateReport) => {
				const { preflight: _, ...rest } = r;
				return rest;
			},
		],
		["v1 with slots", (r: UpdateReport) => ({ ...r, v: 1 })],
		[
			"extra slot field",
			(r: UpdateReport) => ({
				...r,
				slots: { ...r.slots, extra: 1 },
			}),
		],
		[
			"slot c",
			(r: UpdateReport) => ({
				...r,
				slots: { ...(r.slots as DeviceSlots), committed: "c" },
			}),
		],
		[
			"negative floor",
			(r: UpdateReport) => ({
				...r,
				slots: { ...(r.slots as DeviceSlots), floor: -1 },
			}),
		],
		[
			"unknown slot status",
			(r: UpdateReport) => ({
				...r,
				slots: {
					...(r.slots as DeviceSlots),
					a: { ...slot(3), status: "ok" },
				},
			}),
		],
		[
			"upper-case hash",
			(r: UpdateReport) => ({
				...r,
				slots: {
					...(r.slots as DeviceSlots),
					a: { ...slot(3, "failed"), packSha384: "A".repeat(96) },
				},
			}),
		],
		[
			"short hash",
			(r: UpdateReport) => ({
				...r,
				slots: {
					...(r.slots as DeviceSlots),
					a: { ...slot(3, "failed"), packSha384: "ab" },
				},
			}),
		],
		[
			"empty slot with data",
			(r: UpdateReport) => ({
				...r,
				slots: { ...(r.slots as DeviceSlots), a: { ...EMPTY, release: 1 } },
			}),
		],
		[
			"installed slot without data",
			(r: UpdateReport) => ({
				...r,
				slots: {
					...(r.slots as DeviceSlots),
					a: { ...EMPTY, status: "installed" },
				},
			}),
		],
		[
			"floor without a committed slot",
			(r: UpdateReport) => ({
				...r,
				slots: { ...(r.slots as DeviceSlots), committed: null },
			}),
		],
		[
			"committed slot not at the floor",
			(r: UpdateReport) => ({
				...r,
				slots: { ...(r.slots as DeviceSlots), floor: 1 },
				previous: 1,
			}),
		],
		[
			"trial on the committed slot",
			(r: UpdateReport) => ({
				...r,
				slots: {
					...(r.slots as DeviceSlots),
					trial: { slot: "b", attemptsLeft: 1, attemptsUsed: 0 },
				},
			}),
		],
		[
			"trial on a failed slot",
			(r: UpdateReport) => ({
				...r,
				code: "start_failed",
				exit: 20,
				health: null,
				slots: {
					...(r.slots as DeviceSlots),
					trial: { slot: "a", attemptsLeft: 1, attemptsUsed: 0 },
				},
			}),
		],
		[
			"trial with no attempts",
			(r: UpdateReport) => ({
				...r,
				code: "start_failed",
				exit: 20,
				health: null,
				slots: {
					...(r.slots as DeviceSlots),
					a: slot(3),
					trial: { slot: "a", attemptsLeft: 0, attemptsUsed: 0 },
				},
			}),
		],
		[
			"trial with 11 attempts",
			(r: UpdateReport) => ({
				...r,
				code: "start_failed",
				exit: 20,
				health: null,
				slots: {
					...(r.slots as DeviceSlots),
					a: slot(3),
					trial: { slot: "a", attemptsLeft: 6, attemptsUsed: 5 },
				},
			}),
		],
		["floor below previous", (r: UpdateReport) => ({ ...r, previous: 3 })],
		[
			"pass not committed",
			(r: UpdateReport) => ({
				...r,
				code: "passed",
				exit: 0,
				health: { passed: 1, total: 1 },
			}),
		],
		[
			"health failure that moved the floor",
			(r: UpdateReport) => ({
				...r,
				slots: slots({ committed: "a", floor: 3, a: slot(3) }),
			}),
		],
		[
			"health failure without the failed slot",
			(r: UpdateReport) => ({
				...r,
				slots: slots({ a: slot(1, "failed") }),
			}),
		],
		[
			"no slots for a pass",
			(r: UpdateReport) => ({
				...r,
				code: "passed",
				exit: 0,
				health: { passed: 1, total: 1 },
				slots: null,
				preflight: null,
			}),
		],
		[
			"preflight without slots",
			(r: UpdateReport) => ({
				...r,
				code: "auth_failed",
				exit: 10,
				health: null,
				slots: null,
			}),
		],
		[
			"clean preflight that failed a check",
			(r: UpdateReport) => ({
				...r,
				preflight: { clean: true, committed: false, trial: null },
			}),
		],
		[
			"dirty preflight that passed every check",
			(r: UpdateReport) => ({
				...r,
				preflight: { clean: false, committed: true, trial: null },
			}),
		],
		[
			"update after a failed preflight",
			(r: UpdateReport) => ({
				...r,
				preflight: { clean: false, committed: false, trial: null },
			}),
		],
		[
			"update without a preflight",
			(r: UpdateReport) => ({
				...r,
				preflight: null,
			}),
		],
		[
			"preflight extra field",
			(r: UpdateReport) => ({
				...r,
				preflight: { clean: true, committed: true, trial: null, x: 1 },
			}),
		],
	])("refuses %s", (_, change) => {
		expect(why(change(v2()))).not.toBe("ok");
	});

	test("a failed pre-flight is reported as no_valid_slot", () => {
		const r = v2({
			code: "no_valid_slot",
			exit: 19,
			health: null,
			release: 3,
			preflight: { clean: false, committed: false, trial: null },
		});
		expect(why(r)).toBe("ok");
	});

	test("v2 signs a different message than v1, and covers the slots", () => {
		const a = Buffer.from(canonicalReport(v2())).toString();
		expect(a.startsWith('["strokepack-report-v2",2,')).toBe(true);
		const b = Buffer.from(
			canonicalReport(v2({ slots: slots({ generation: 10 }) })),
		).toString();
		expect(a).not.toBe(b);
		const c = Buffer.from(
			canonicalReport(
				v2({ preflight: { clean: true, committed: true, trial: true } }),
			),
		).toString();
		expect(a).not.toBe(c);
	});
});

describe("report server: key-bound versions and the CNSA profile", () => {
	const pq = generateKeyPairSync("ml-dsa-87" as "ed25519");
	const ed = generateKeyPairSync("ed25519");
	const body = (r: UpdateReport, key: KeyObject, sig?: string) =>
		JSON.stringify({
			report: r,
			signature: sig ?? sign(null, canonicalReport(r), key).toString("base64"),
		});
	const v1 = (): UpdateReport => {
		const { slots: _s, preflight: _p, ...rest } = passed();
		return { ...rest, v: 1 };
	};
	const service = (opts = {}) =>
		new ReportService(
			new Map([
				["edge-001", pq.publicKey],
				["edge-002", ed.publicKey],
			]),
			new InMemoryReportStore(),
			opts,
		);

	test("an ML-DSA-87 device's v2 report is accepted", () => {
		expect(service().receive(body(passed(), pq.privateKey), NOW).reason).toBe(
			"accepted",
		);
	});

	test("an ML-DSA-87 device can't be talked down to v1", () => {
		expect(service().receive(body(v1(), pq.privateKey), NOW).reason).toBe(
			"wrong_version",
		);
	});

	test("an Ed25519 device can't send v2", () => {
		const r = passed({ deviceId: "edge-002" });
		expect(service().receive(body(r, ed.privateKey), NOW).reason).toBe(
			"wrong_version",
		);
	});

	test("a legacy Ed25519 device still sends v1, unless CNSA is required", () => {
		const r = { ...v1(), deviceId: "edge-002" };
		expect(service().receive(body(r, ed.privateKey), NOW).reason).toBe(
			"accepted",
		);
		expect(() => service({ requirePostQuantum: true })).toThrow();
		const pqOnly = new ReportService(
			new Map([["edge-001", pq.publicKey]]),
			new InMemoryReportStore(),
			{ requirePostQuantum: true },
		);
		expect(pqOnly.receive(body(passed(), pq.privateKey), NOW).reason).toBe(
			"accepted",
		);
	});

	test("a private key or an unknown key type can't be enrolled", () => {
		const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
		for (const key of [rsa.publicKey, pq.privateKey]) {
			expect(
				() =>
					new ReportService(
						new Map([["edge-001", key]]),
						new InMemoryReportStore(),
					),
			).toThrow();
		}
	});

	test("changed slot status breaks the signature", () => {
		const r = passed();
		const sig = sign(null, canonicalReport(r), pq.privateKey).toString(
			"base64",
		);
		const forged = {
			...r,
			slots: { ...(r.slots as DeviceSlots), generation: 99 },
		};
		expect(
			service().receive(body(forged, pq.privateKey, sig), NOW).reason,
		).toBe("bad_signature");
	});

	test.each([
		["empty", ""],
		["Ed25519-sized", `${"A".repeat(86)}==`],
		["one character short", "A".repeat(6171)],
		["bad padding", `${"A".repeat(6170)}=A`],
		["non-canonical padding bits", `${"A".repeat(6169)}B==`],
		["not base64", "!".repeat(6172)],
	])("refuses a %s ML-DSA-87 signature", (_, sig) => {
		expect(
			service().receive(body(passed(), pq.privateKey, sig), NOW).reason,
		).toBe("bad_signature");
	});

	test("another device's ML-DSA-87 key doesn't verify", () => {
		const other = generateKeyPairSync("ml-dsa-87" as "ed25519");
		expect(
			service().receive(body(passed(), other.privateKey), NOW).reason,
		).toBe("bad_signature");
	});
});

describe("fleet view: silence and gaps", () => {
	const at = (days: number, seq: number, id = "edge-001") =>
		v2({
			deviceId: id,
			seq,
			code: "already_newer",
			exit: 3,
			release: 2,
			health: null,
			sentAt: new Date(NOW.getTime() + days * DAY).toISOString(),
		});

	test("a device quiet past the window is silent; one that comes back is returned", () => {
		const reports = [at(0, 1), at(0, 1, "edge-002"), at(200, 2, "edge-002")];
		const v = fleetView(
			["edge-001", "edge-002", "edge-003"],
			reports,
			new Date(NOW.getTime() + 201 * DAY),
			30 * DAY,
		);
		expect(v.silent).toEqual(["edge-001"]);
		expect(v.returned).toEqual(["edge-002"]);
		expect(v.neverSeen).toEqual(["edge-003"]);
		expect(v.devices["edge-002"]?.gapMs).toBe(200 * DAY);
		expect(v.devices["edge-001"]?.gapMs).toBeNull();
	});

	test("reports out of order are ordered by seq, not arrival", () => {
		const v = fleetView(["edge-001"], [at(10, 2), at(0, 1)], NOW, 30 * DAY);
		expect(v.devices["edge-001"]?.last.seq).toBe(2);
		expect(v.devices["edge-001"]?.gapMs).toBe(10 * DAY);
	});

	test("reports from devices not enrolled are ignored", () => {
		const v = fleetView(["edge-001"], [at(0, 1, "edge-999")], NOW, 30 * DAY);
		expect(v.devices).toEqual({});
	});

	test.each([0, -1, 1.5, Number.NaN])("refuses a silence window of %p", (w) => {
		expect(() => fleetView([], [], NOW, w)).toThrow();
	});
});

describe("triage: each status gets its own handling", () => {
	const packs = new Map([
		[1, H("1")],
		[2, H("2")],
		[3, H("3")],
		[9, H("9")],
	]);
	const catalog: Catalog = { proven: 9, packs };
	const view = (r: UpdateReport, gapMs: number | null = null): DeviceView => ({
		deviceId: r.deviceId,
		last: r,
		running: r.slots?.floor ?? 0,
		slots: r.slots,
		lastSeen: r.sentAt,
		gapMs,
	});
	const opts = { silent: false, gapMs: 30 * DAY };
	const t = (r: UpdateReport, gap: number | null = null, c = catalog) =>
		triage(view(r, gap), c, opts);
	const onNine = slots({ committed: "a", floor: 9, a: slot(9), b: slot(2) });
	const heartbeat = (s: DeviceSlots, over: Partial<UpdateReport> = {}) =>
		v2({
			code: "already_newer",
			exit: 3,
			release: s.floor,
			previous: s.floor,
			health: null,
			slots: s,
			...over,
		});

	test("never seen, or silent: wait", () => {
		expect(triage(undefined, catalog, opts)).toEqual({
			kind: "wait",
			why: "never_seen",
		});
		expect(
			triage(view(heartbeat(onNine)), catalog, { ...opts, silent: true }),
		).toEqual({ kind: "wait", why: "silent" });
	});

	test("clean and on the proven release: nothing to do", () => {
		expect(t(heartbeat(onNine))).toEqual({ kind: "none", why: "up_to_date" });
	});

	test("behind: install the proven release, saying whether it returned after a gap", () => {
		const behind = heartbeat(slots());
		expect(t(behind)).toEqual({
			kind: "install",
			release: 9,
			why: "behind",
			skipped: 6,
		});
		expect(t(behind, 180 * DAY)).toEqual({
			kind: "install",
			release: 9,
			why: "returned_after_gap",
			skipped: 6,
		});
	});

	test("a trial: finish it if current, abort it if stale or damaged", () => {
		const withTrial = (release: number) =>
			slots({
				a: slot(release),
				trial: { slot: "a", attemptsLeft: 1, attemptsUsed: 1 },
			});
		const pre = { clean: true, committed: true, trial: true };
		expect(t(heartbeat(withTrial(9), { preflight: pre }))).toEqual({
			kind: "finish_trial",
			release: 9,
		});
		expect(t(heartbeat(withTrial(3), { preflight: pre }))).toEqual({
			kind: "abort_trial",
			release: 3,
			why: "stale_trial",
		});
		expect(
			t(
				heartbeat(withTrial(9), {
					code: "no_valid_slot",
					exit: 19,
					preflight: { clean: false, committed: true, trial: false },
				}),
			),
		).toEqual({ kind: "abort_trial", release: 9, why: "damaged_trial" });
		// A trial of the release being rolled out now may finish.
		expect(
			t(heartbeat(withTrial(3), { preflight: pre }), null, {
				...catalog,
				proven: 2,
				rolling: 3,
			}),
		).toEqual({ kind: "finish_trial", release: 3 });
	});

	test("nothing that can run: reprovision", () => {
		const down = heartbeat(slots(), {
			code: "no_valid_slot",
			exit: 19,
			preflight: { clean: false, committed: false, trial: null },
		});
		expect(t(down)).toMatchObject({ kind: "reprovision" });
		const lostKey = v2({
			code: "key_missing",
			exit: 11,
			health: null,
			slots: null,
			preflight: null,
		});
		expect(t(lostKey)).toEqual({ kind: "reprovision", why: "device key lost" });
		const never = heartbeat(
			slots({ committed: null, floor: 0, a: slot(3, "failed"), b: EMPTY }),
			{ release: 1, previous: 0 },
		);
		expect(t(never)).toEqual({ kind: "reprovision", why: "never provisioned" });
		const { slots: _s, preflight: _p, ...legacy } = heartbeat(onNine);
		expect(t({ ...legacy, v: 1 })).toMatchObject({ kind: "reprovision" });
	});

	test("anything we can't vouch for: quarantine", () => {
		const unreadable = v2({
			code: "auth_failed",
			exit: 10,
			health: null,
			slots: null,
			preflight: null,
		});
		expect(t(unreadable)).toMatchObject({ kind: "quarantine" });
		// A slot whose pack hash is not the published one.
		const foreign = heartbeat(
			slots({
				committed: "a",
				floor: 9,
				a: { ...slot(9), packSha384: H("f") },
			}),
		);
		expect(t(foreign)).toEqual({
			kind: "quarantine",
			why: "slot a holds software that was never published",
		});
		// A release we never published at all.
		const unknown = heartbeat(slots({ committed: "a", floor: 7, a: slot(7) }));
		expect(t(unknown)).toMatchObject({ kind: "quarantine" });
		// Even a failed slot must hold published software.
		const foreignFailed = heartbeat(
			slots({ a: { ...slot(3, "failed"), packSha384: H("e") } }),
		);
		expect(t(foreignFailed)).toMatchObject({ kind: "quarantine" });
	});
});
