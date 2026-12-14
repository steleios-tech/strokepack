import { afterAll, describe, expect, test } from "bun:test";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExitName } from "../../src/strokepack/ExitCodes.ts";
import {
	type SlotStatus,
	StrokepackCli,
} from "../../src/strokepack/Strokepack.ts";
import { asReported, DeviceAgent, type Offer } from "../agent/DeviceAgent.ts";
import { digestFile } from "../agent/Download.ts";
import type { Preflight, SignedReport, UpdateReport } from "../agent/Report.ts";
import { fleetView } from "../server/FleetStatus.ts";
import { ReportService } from "../server/ReportService.ts";
import { InMemoryReportStore } from "../server/ReportStore.ts";
import {
	decide,
	type RolloutPolicy,
	summarize,
	validatePolicy,
	waveSizes,
} from "../server/Rollout.ts";
import { type Action, type Catalog, triage } from "../server/Triage.ts";

/**
 * A/B install across a fleet, end to end: the real strokepack binary on
 * every device, device reports signed with ML-DSA-87 (FIPS 204, CNSA 2.0)
 * and checked by the real report server in its post-quantum-only mode, and
 * the fleet's own rollout rules (waves, failure rate, security stop).
 *
 * Every device has its own identity (its own report key, enrolled with the
 * server), its own slots folder and device state file; the fleet shares one
 * pack key and one manifest signer, as a real fleet does. Before every
 * update a device runs its pre-flight check (slot-verify) and only a clean
 * device installs anything. The server offers a release only to devices
 * whose own last report shows them clean, and handles every other device by
 * the status it reported (Triage.ts).
 *
 * Two devices go dark after provisioning and come back six months later,
 * each in a different state; they are detected, triaged and caught up.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);
const FLEET = 20;
const DAY = 86_400_000;
const SILENT_AFTER = 30 * DAY;
const SLOW = 300_000;

const app = (release: number, broken = false) =>
	new TextEncoder().encode(
		`#!/bin/sh\necho release ${release}\n${broken ? "exit 1\n" : ""}${"x".repeat(64 * release)}\n`,
	);
/** The device's health check of a started release. */
const healthy = (data: Uint8Array) =>
	!new TextDecoder().decode(data).includes("exit 1");

describe.skipIf(!existsSync(exe))("A/B install across a fleet", () => {
	const dir = mkdtempSync(join(tmpdir(), "fleet-slots-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const at = (...p: string[]) => join(dir, ...p);
	const fleetKey = { keyFile: at("fleet.key") };
	for (const k of ["fleet.key", "other-fleet.key"]) {
		Bun.spawnSync([exe, "keygen", at(k)]);
	}
	for (const k of ["build", "thief"]) {
		Bun.spawnSync([
			exe,
			"sign-keygen",
			at(`${k}.sign`),
			at(`${k}.pub`),
			"--ml-dsa-87",
		]);
	}
	const builder = new StrokepackCli(exe, fleetKey, {
		signKey: at("build.sign"),
	});
	const thief = new StrokepackCli(exe, fleetKey, { signKey: at("thief.sign") });

	/** The fleet's clock: moves 1 s per report, and jumps for "months later". */
	let clock = Date.now();
	const now = () => new Date(clock);

	// The build side's lab device: installs every release it publishes, so
	// the catalog holds each pack's hash exactly as a slot will hold it.
	const lab = new StrokepackCli(exe, fleetKey, { verifyKey: at("build.pub") });
	mkdirSync(at("lab"));
	const packs = new Map<number, string>();
	const catalog: { proven: number; rolling?: number } = { proven: 0 };
	const currentCatalog = (): Catalog => ({ ...catalog, packs });

	let manifestVersion = 0;
	/** Packs a release and signs a manifest for it. */
	const publish = (
		release: number,
		opts: { broken?: boolean; by?: StrokepackCli; lifeDays?: number } = {},
	): Offer => {
		const bin = at(`app${release}${opts.broken ? "-broken" : ""}.bin`);
		const pack = `${bin}.spk`;
		writeFileSync(bin, app(release, opts.broken));
		builder.pack(bin, pack, { release });
		const manifest = at(`m${++manifestVersion}.spm`);
		(opts.by ?? builder).manifest(manifest, [{ name: "app", pack }], {
			manifestVersion,
			expiresInSeconds: Math.round(((opts.lifeDays ?? 1 / 24) * DAY) / 1000),
		});
		if (opts.by === undefined) {
			lab.slotInstall(pack, {
				slots: at("lab", "slots"),
				manifest,
				name: "app",
				state: at("lab", "device.state"),
			});
			const s = lab.slotStatus(at("lab", "slots"));
			packs.set(release, s.slots[s.trial?.slot ?? "a"].packSha384);
		}
		return {
			release,
			name: "app",
			variants: [
				{ hash: "sha384", pack, manifest, digest: digestFile(pack, "sha384") },
			],
		};
	};

	// The report server: ML-DSA-87 device keys only (CNSA 2.0 profile).
	const store = new InMemoryReportStore();
	const enrolled = new Map<string, KeyObject>();
	let service: ReportService;

	/** Delivers a signed report; every genuine one must be accepted. */
	const deliver = (signed: SignedReport): UpdateReport => {
		const r = service.receive(JSON.stringify(signed), now());
		expect(r).toEqual({
			accepted: true,
			reason: "accepted",
			deviceId: signed.report.deviceId,
		});
		return signed.report;
	};

	/**
	 * A fleet device: the shared device agent (DeviceAgent.ts) with this
	 * test's clock and health check; its reports go to the real server.
	 */
	class FleetDevice {
		readonly agent: DeviceAgent;
		/** Set when the device's time has moved on (months later). */
		startTime: number | undefined;
		/** The last offer it received (a device keeps it while offline). */
		cached: Offer | undefined;
		constructor(readonly id: string) {
			const { publicKey, privateKey } = generateKeyPairSync(
				"ml-dsa-87" as "ed25519",
			);
			enrolled.set(id, publicKey);
			this.agent = new DeviceAgent({
				id,
				home: at(id),
				exe,
				secret: fleetKey,
				verifyKey: at("build.pub"),
				reportKey: privateKey,
				attempts: 2,
				health: (run) =>
					healthy(run.data) ? { passed: 1, total: 1 } : { passed: 0, total: 1 },
				now: () => {
					clock += 1000;
					return now();
				},
				startTime: () => this.startTime,
			});
		}
		get slots() {
			return this.agent.slots;
		}
		get cli() {
			return this.agent.cli;
		}
		status() {
			return this.agent.status();
		}
		boot() {
			return this.agent.boot();
		}
		install(offer: Offer, attempts = 2) {
			this.cached = offer;
			return this.agent.install(offer, { attempts });
		}
		async update(offer: Offer): Promise<UpdateReport> {
			this.cached = offer;
			return deliver(await this.agent.update(offer));
		}
		preflight() {
			return this.agent.preflight();
		}
		heartbeat(): UpdateReport {
			return deliver(this.agent.heartbeat());
		}
		send(
			release: number,
			previous: number,
			code: ExitName,
			health: UpdateReport["health"],
			preflight: Preflight | null,
		): UpdateReport {
			return deliver(
				this.agent.report({ release, previous, code, health, preflight }),
			);
		}
	}

	const devices = Array.from(
		{ length: FLEET },
		(_, i) => new FleetDevice(`edge-${String(i + 1).padStart(3, "0")}`),
	);
	service = new ReportService(enrolled, store, { requirePostQuantum: true });
	const ids = devices.map((d) => d.id);
	const [late1, late2] = devices.slice(FLEET - 2) as [FleetDevice, FleetDevice];
	const online = devices.slice(0, FLEET - 2);
	// Device faults sit in the last wave, as a real fleet's would be spread.
	const [crashing, damagedSlot, damagedRecord, wrongFleet] = online.slice(
		-4,
	) as [FleetDevice, FleetDevice, FleetDevice, FleetDevice];
	const policy: RolloutPolicy = validatePolicy({
		waves: [0.1, 0.25, 0.5, 1],
		maxFailureRate: 0.2,
		minReports: 2,
	});

	const view = () => fleetView(ids, store.reports(), now(), SILENT_AFTER);
	/** The server's decision for one device, from its own reports. */
	const actionFor = (d: FleetDevice, offering = false): Action => {
		const v = view();
		return triage(v.devices[d.id], currentCatalog(), {
			// An offer may go to a quiet device (an offline one won't answer);
			// silence only decides how a returning device is handled.
			silent: !offering && v.silent.includes(d.id),
			gapMs: SILENT_AFTER,
		});
	};
	/**
	 * Devices the server offers a new release to: those whose own last
	 * report shows them clean and on the proven release.
	 */
	const eligible = (from: readonly FleetDevice[]) =>
		from.filter((d) => actionFor(d, true).kind === "none");

	/** A staged rollout over the given devices, judged after each wave. */
	const rollout = async (offer: Offer, targets: readonly FleetDevice[]) => {
		catalog.rolling = offer.release;
		const reports: UpdateReport[] = [];
		const sizes = waveSizes(targets.length, policy.waves);
		const targetIds = targets.map((d) => d.id);
		let done = 0;
		let decision: ReturnType<typeof decide> = "continue";
		for (const size of sizes) {
			for (const d of targets.slice(done, size)) {
				reports.push(await d.update(offer));
			}
			done = size;
			decision = decide(
				summarize(offer.release, targetIds.slice(0, done), reports),
				policy,
			);
			if (decision !== "continue") break;
		}
		const summary = summarize(offer.release, targetIds.slice(0, done), reports);
		if (decision === "continue") catalog.proven = offer.release;
		catalog.rolling = undefined;
		return { decision, summary, offered: done };
	};

	/** The server's view of each device equals what the device really holds. */
	const expectExactStatus = (ds: readonly FleetDevice[]) => {
		const v = view();
		for (const d of ds) {
			expect(v.devices[d.id]?.slots).toEqual(asReported(d.status()));
		}
	};
	const oldOffer = (): Offer => ({
		release: 2,
		name: "app",
		variants: [
			{
				hash: "sha384",
				pack: at("app2.bin.spk"),
				manifest: at("m2.spm"),
				digest: digestFile(at("app2.bin.spk"), "sha384"),
			},
		],
	});

	test(
		"provisioning: every device commits release 1 and reports it",
		async () => {
			const r1 = publish(1);
			const { decision, summary } = await rollout(r1, devices);
			expect(decision).toBe("continue");
			expect(summary.passed).toBe(FLEET);
			expect(catalog.proven).toBe(1);
			for (const d of devices) {
				const s = d.status();
				expect(s.floor).toBe(1);
				expect(s.trial).toBeNull();
				expect(actionFor(d)).toEqual({ kind: "none", why: "up_to_date" });
			}
			expectExactStatus(devices);
		},
		SLOW,
	);

	test(
		"two devices go dark: one idle, one in the middle of an update",
		async () => {
			const r2 = publish(2);
			// late2 receives release 2 and loses power before starting it.
			late2.install(r2);
			expect(late2.status().trial).toEqual({
				slot: "b",
				attemptsLeft: 2,
				attemptsUsed: 0,
			});
			// late1 holds the same offer. Neither reports from now on.
			late1.cached = r2;
			const { decision, summary } = await rollout(r2, eligible(online));
			expect(decision).toBe("continue");
			expect(summary.passed).toBe(online.length);
			expect(catalog.proven).toBe(2);
			expect(view().byRelease).toEqual({ 1: 2, 2: online.length });
		},
		SLOW,
	);

	test(
		"a bad release is stopped in the first wave; nobody is left on it",
		async () => {
			const before = online.map((d) => d.status());
			const r3 = publish(3, { broken: true });
			const { decision, summary, offered } = await rollout(
				r3,
				eligible(online),
			);
			expect(decision).toBe("pause");
			expect(offered).toBe(waveSizes(online.length, policy.waves)[0] ?? 0);
			expect(summary.byCode).toEqual({ health_failed: offered });
			expect(catalog.proven).toBe(2);
			online.forEach((d, i) => {
				const s = d.status();
				expect(s.floor).toBe(2);
				expect(s.trial).toBeNull();
				if (i >= offered) expect(s).toEqual(before[i] as SlotStatus);
				else expect(s.slots.a).toMatchObject({ status: "failed", release: 3 });
			});
			// Devices that rejected release 3 are still clean and current.
			for (const d of online) expect(actionFor(d).kind).toBe("none");
			expectExactStatus(online);
		},
		SLOW,
	);

	test(
		"a device that crashes during its trial falls back by itself",
		async () => {
			const r4 = publish(4);
			crashing.install(r4);
			expect(crashing.boot()).toMatchObject({ trial: true, release: 4 });
			expect(crashing.boot()).toMatchObject({ trial: true, release: 4 });
			// Out of starts: back on the committed release, with no server.
			expect(crashing.boot()).toMatchObject({ trial: false, release: 2 });
			const s = crashing.status();
			expect(s.trial).toBeNull();
			expect(s.slots.a).toMatchObject({ status: "failed", release: 4 });
		},
		SLOW,
	);

	test(
		"device faults are caught by the pre-flight and handled by their status",
		async () => {
			// Faults appear on three devices after their last report: the
			// server still thinks they are clean, so they get the offer.
			const pack = join(damagedSlot.slots, "b", "pack.bin");
			const goodPack = readFileSync(pack);
			const badPack = Buffer.from(goodPack);
			badPack[40] = (badPack[40] ?? 0) ^ 1;
			writeFileSync(pack, badPack);
			const record = join(damagedRecord.slots, "slots.record");
			const goodRecord = readFileSync(record);
			const badRecord = Buffer.from(goodRecord);
			badRecord[12] = (badRecord[12] ?? 0) ^ 1;
			writeFileSync(record, badRecord);
			wrongFleet.agent.useSecret({ keyFile: at("other-fleet.key") });

			const before = damagedSlot.status();
			const r5 = publish(5);
			const { decision, summary } = await rollout(r5, eligible(online));
			expect(decision).toBe("continue");
			expect(summary.byCode).toEqual({ no_valid_slot: 1, auth_failed: 2 });
			expect(summary.passed).toBe(online.length - 3);
			// The damaged device refused before installing: nothing changed.
			expect(damagedSlot.status()).toEqual(before);
			const v = view();
			expect(v.devices[damagedSlot.id]?.last.preflight).toEqual({
				clean: false,
				committed: false,
				trial: null,
			});
			expect(v.down).toEqual([damagedSlot.id]);
			// The crashed device was clean (its failed slot never runs).
			expect(v.devices[crashing.id]?.last.code).toBe("passed");

			// Each is handled by what it reported.
			expect(actionFor(damagedSlot)).toEqual({
				kind: "reprovision",
				why: "the committed slot fails its check",
			});
			for (const d of [damagedRecord, wrongFleet]) {
				expect(actionFor(d)).toMatchObject({ kind: "quarantine" });
				expect(v.devices[d.id]?.slots).toBeNull();
			}
			// None of them is offered anything until it is repaired.
			expect(eligible(online)).toHaveLength(online.length - 3);

			// A replayed older release: the agent skips it (already_newer),
			// and strokepack itself refuses it if it is installed anyway.
			for (const d of online.slice(0, 3)) {
				expect((await d.update(oldOffer())).code).toBe("already_newer");
				expect(() => d.install(oldOffer())).toThrow(
					expect.objectContaining({ code: "rollback_refused" }),
				);
				expect(d.status().floor).toBe(5);
			}

			// A manifest signed by a key the fleet doesn't trust: the first
			// device refuses it and the rollout stops at once.
			const forged = publish(6, { by: thief });
			const r = await rollout(forged, eligible(online));
			expect(r.decision).toBe("stop_security");
			// The first wave only; every device in it refused the forgery.
			expect(r.offered).toBe(
				waveSizes(online.length - 3, policy.waves)[0] ?? 0,
			);
			expect(r.summary.security).toBe(r.offered);
			expect(catalog.proven).toBe(5);

			// Repair (technician, security review): then the devices update.
			writeFileSync(pack, goodPack);
			writeFileSync(record, goodRecord);
			wrongFleet.agent.useSecret({ keyFile: fleetKey.keyFile });
			for (const d of [damagedSlot, damagedRecord, wrongFleet]) {
				expect((await d.update(r5)).code).toBe("passed");
				expect(actionFor(d)).toEqual({ kind: "none", why: "up_to_date" });
			}
			expectExactStatus(online);
		},
		SLOW,
	);

	test(
		"a trial left running on a device is aborted before the next release",
		async () => {
			// A field engineer left release 7 on trial on one device.
			const r7 = publish(7);
			const d = online[5] as FleetDevice;
			d.install(r7, 10);
			expect(d.boot()).toMatchObject({ trial: true, release: 7 });
			d.send(7, 5, "start_failed", null, null);
			expect(actionFor(d)).toEqual({
				kind: "abort_trial",
				release: 7,
				why: "stale_trial",
			});
			d.cli.slotAbort(d.slots);
			// Every handled action ends with a report, so the server's view is
			// never stale: here, the trial is gone and the device is clean.
			const pre = d.preflight();
			expect(pre).toEqual({ clean: true, committed: true, trial: null });
			d.send(7, 5, "start_failed", null, pre);
			expect(view().devices[d.id]?.slots?.trial).toBeNull();
			expect(actionFor(d)).toEqual({ kind: "none", why: "up_to_date" });
		},
		SLOW,
	);

	test(
		"six months later: the gap devices are detected, triaged and caught up",
		async () => {
			// The online fleet checks in every four weeks; the two dark
			// devices don't. Every heartbeat is a signed, checked report.
			for (let month = 1; month <= 6; month++) {
				clock += 28 * DAY;
				for (const d of online) {
					d.startTime = Math.floor(clock / 1000);
					expect(d.heartbeat().code).toBe("already_newer");
				}
				expect(view().silent).toEqual(month === 1 ? [] : [late1.id, late2.id]);
			}
			// Five and a half months on, the fleet takes release 9.
			clock += 2 * DAY;
			const r9 = publish(9, { lifeDays: 300 });
			const targets = eligible(online);
			expect(targets).toHaveLength(online.length);
			const { decision, summary } = await rollout(r9, targets);
			expect(decision).toBe("continue");
			expect(summary.passed).toBe(online.length);
			expect(catalog.proven).toBe(9);

			// Two weeks later the server sees two devices silent for months.
			clock += 12 * DAY;
			let v = view();
			expect(v.silent).toEqual([late1.id, late2.id]);
			expect(v.byRelease).toEqual({ 1: 2, 9: online.length });
			for (const d of [late1, late2]) {
				expect(actionFor(d)).toEqual({ kind: "wait", why: "silent" });
			}

			// They come back. Their clocks say six months on.
			for (const d of [late1, late2]) d.startTime = Math.floor(clock / 1000);
			// late1 still boots its committed release: a start never checks
			// expiry, so a device offline for months is never bricked.
			expect(late1.boot()).toMatchObject({ trial: false, release: 1 });
			// Each first tries the offer it held: its manifest expired months
			// ago, so it is refused and changes nothing; the device reports.
			for (const d of [late1, late2]) {
				const before = d.status();
				const report = await d.update(d.cached as Offer);
				expect(report.code).toBe("manifest_expired");
				expect(report.preflight?.clean).toBe(true);
				expect(d.status()).toEqual(before);
			}

			// The server detects them as returned after a gap, and handles
			// each by the status it reported.
			v = view();
			expect(v.returned).toEqual([late1.id, late2.id]);
			expect(v.devices[late1.id]?.gapMs).toBeGreaterThan(180 * DAY);
			expect(v.silent).toEqual([]);
			expect(actionFor(late1)).toEqual({
				kind: "install",
				release: 9,
				why: "returned_after_gap",
				skipped: 7,
			});
			// late2 holds a trial of release 2, superseded long ago.
			expect(v.devices[late2.id]?.slots?.trial).toEqual({
				slot: "b",
				attemptsLeft: 2,
				attemptsUsed: 0,
			});
			expect(actionFor(late2)).toEqual({
				kind: "abort_trial",
				release: 2,
				why: "stale_trial",
			});

			// Handling: late2 drops its stale trial and re-checks clean; then
			// both go straight to the proven release with a fresh manifest.
			late2.cli.slotAbort(late2.slots);
			expect(late2.cli.slotVerify(late2.slots).clean).toBe(true);
			for (const d of [late1, late2]) {
				const report = await d.update(r9);
				expect(report).toMatchObject({
					code: "passed",
					previous: 1,
					release: 9,
				});
				expect(d.boot()).toMatchObject({ trial: false, release: 9 });
				expect(actionFor(d)).toEqual({ kind: "none", why: "up_to_date" });
			}
			// An old manifest can't take them back: by now it has expired
			// (expiry is checked before the version), and nothing changes.
			for (const d of [late1, late2]) {
				const before = d.status();
				expect((await d.update(oldOffer())).code).toBe("already_newer");
				expect(() => d.install(oldOffer())).toThrow(
					expect.objectContaining({ code: "manifest_expired" }),
				);
				expect(d.status()).toEqual(before);
			}

			// The whole fleet: one release, every device's status exact.
			v = view();
			expect(v.byRelease).toEqual({ 9: FLEET });
			expect(v.down).toEqual([]);
			expect(v.inTrial).toEqual([]);
			expectExactStatus(devices);
		},
		SLOW,
	);

	test("the server accepted every genuine report, and logged each one", () => {
		const audit = store.audit();
		expect(audit.length).toBe(store.reports().length);
		expect(audit.every((e) => e.accepted)).toBe(true);
	});
});
