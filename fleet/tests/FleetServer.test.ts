import { afterAll, describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StrokepackCli } from "../../src/strokepack/Strokepack.ts";
import {
	type Capabilities,
	DeviceAgent,
	type Offer,
} from "../agent/DeviceAgent.ts";
import type { HashAlg } from "../agent/Digest.ts";
import { digestFile } from "../agent/Download.ts";
import { InMemoryDeviceRegistry } from "../server/Enrolment.ts";
import { FleetServer } from "../server/FleetServer.ts";
import {
	CommandError,
	InMemoryCommandLog,
} from "../server/OperatorCommands.ts";
import { InMemoryReportStore } from "../server/ReportStore.ts";
import { coverage, offerFor } from "../server/Targeting.ts";
import {
	command,
	directory,
	operator,
	pqKeys,
	signed,
	spki,
} from "./helpers.ts";

/**
 * The fleet server core, end to end: it refuses to start below the CNSA
 * 2.0 level; a mixed fleet of real device agents is enrolled through
 * signed operator commands, targeted, updated and monitored; a device
 * whose report count was damaged recovers it from the server; a revoked
 * device is shut out; every log's hash chain verifies.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);

const admins = [operator("ada", "admin"), operator("grace", "admin")] as const;
const ops = [
	operator("linus", "operator"),
	operator("ken", "operator"),
] as const;
const [ada, grace] = admins;
const [linus, ken] = ops;

const newServer = (
	over: Partial<ConstructorParameters<typeof FleetServer>[0]> = {},
) => {
	const serverKeys = pqKeys();
	const server = new FleetServer({
		serverKey: serverKeys.privateKey,
		registry: new InMemoryDeviceRegistry(),
		store: new InMemoryReportStore(),
		operators: directory([...admins, ...ops]),
		commandLog: new InMemoryCommandLog(),
		profiles: ["hardware", "keyfile", "dev"],
		allowDevProfile: true,
		...over,
	});
	return { server, serverPublic: serverKeys.publicKey };
};

const reasonOf = (fn: () => unknown) => {
	try {
		fn();
		return "accepted";
	} catch (e) {
		return e instanceof CommandError ? e.reason : `untyped: ${e}`;
	}
};

describe("the CNSA 2.0 gate", () => {
	test("refuses to start with a weaker server key", () => {
		expect(() =>
			newServer({ serverKey: generateKeyPairSync("ed25519").privateKey }),
		).toThrow("ML-DSA-87");
		expect(() => newServer({ serverKey: pqKeys().publicKey })).toThrow(
			"ML-DSA-87",
		);
	});

	test("enrols the dev profile only when a test or demo asks for it", () => {
		expect(() => newServer({ allowDevProfile: false })).toThrow("dev profile");
		const { server } = newServer({
			profiles: undefined,
			allowDevProfile: false,
		});
		const body = signed(
			command("enrol", {
				deviceId: "edge-900",
				publicKey: spki(pqKeys().publicKey),
				hashes: "sha384,sha512",
				minHash: "sha384",
				profile: "dev",
			}),
			ada,
			grace,
		);
		expect(reasonOf(() => server.execute(body))).toBe("not_applied");
		expect(server.snapshot().commands.at(-1)).toMatchObject({
			accepted: false,
			reason: "not_applied",
		});
	});

	test("v1 (Ed25519) reports are refused even from an enrolled id", () => {
		const { server } = newServer();
		// The registry takes ML-DSA-87 keys only, so an Ed25519 device can't
		// even be enrolled: the server can never be talked down to v1.
		const body = signed(
			command("enrol", {
				deviceId: "edge-901",
				publicKey: spki(generateKeyPairSync("ed25519").publicKey),
				hashes: "sha384",
				minHash: "sha384",
				profile: "hardware",
			}),
			ada,
			grace,
		);
		expect(reasonOf(() => server.execute(body))).toBe("not_applied");
	});
});

describe("rollout control", () => {
	test("start needs two operators; one can pause or stop; stop is final", () => {
		const { server } = newServer();
		const run = (
			kind: "rollout_start" | "rollout_pause" | "rollout_stop",
			...by: (typeof linus)[]
		) => server.execute(signed(command(kind, { release: 5 }), ...by));
		expect(reasonOf(() => run("rollout_start", linus))).toBe("needs_approval");
		expect(run("rollout_start", linus, ken).detail).toEqual({
			release: 5,
			from: null,
			to: "rolling",
		});
		expect(run("rollout_pause", ken).detail).toMatchObject({ to: "paused" });
		expect(reasonOf(() => run("rollout_pause", ken))).toBe("not_applied");
		expect(run("rollout_start", ken, linus).detail).toMatchObject({
			from: "paused",
			to: "rolling",
		});
		expect(run("rollout_stop", linus).detail).toMatchObject({ to: "stopped" });
		expect(reasonOf(() => run("rollout_start", linus, ken))).toBe(
			"not_applied",
		);
		expect(server.rollout(5)).toBe("stopped");
		expect(server.snapshot().chains.commands).toBe(true);
	});
});

describe.skipIf(!existsSync(exe))(
	"a mixed fleet on the server (strokepack)",
	() => {
		const dir = mkdtempSync(join(tmpdir(), "fleet-server-test-"));
		afterAll(() => rmSync(dir, { recursive: true, force: true }));
		const at = (...p: string[]) => join(dir, ...p);
		const secret = { keyFile: at("fleet.key") };
		Bun.spawnSync([exe, "keygen", secret.keyFile]);
		Bun.spawnSync([
			exe,
			"sign-keygen",
			at("build.sign"),
			at("build.pub"),
			"--ml-dsa-87",
		]);
		const builder = new StrokepackCli(exe, secret, {
			signKey: at("build.sign"),
		});
		const publish = (release: number): Offer => {
			const bin = at(`app${release}.bin`);
			writeFileSync(bin, `release ${release}\n${"w".repeat(70 * release)}\n`);
			return {
				release,
				name: "app",
				variants: (["sha384", "sha512"] as HashAlg[]).map((hash) => {
					const pack = `${bin}-${hash}.spk`;
					const manifest = `${bin}-${hash}.spm`;
					builder.pack(bin, pack, { release, hash });
					builder.manifest(manifest, [{ name: "app", pack }], {
						manifestVersion: release,
						expiresInSeconds: 3600,
					});
					return { hash, pack, manifest, digest: digestFile(pack, hash) };
				}),
			};
		};

		const { server, serverPublic } = newServer();
		const CAPS: Capabilities[] = [
			{ hashes: ["sha384", "sha512"], minHash: "sha384" },
			{ hashes: ["sha384", "sha512"], minHash: "sha512" },
			{ hashes: ["sha384"], minHash: "sha384" },
		];
		const FLEET = 9;
		const agents = Array.from({ length: FLEET }, (_, i) => {
			const id = `edge-${String(i + 1).padStart(3, "0")}`;
			const { publicKey, privateKey } = pqKeys();
			const capabilities = CAPS[i % CAPS.length] as Capabilities;
			// Enrolment is an operator command: two admins sign it.
			server.execute(
				signed(
					command("enrol", {
						deviceId: id,
						publicKey: spki(publicKey),
						hashes: capabilities.hashes.join(","),
						minHash: capabilities.minHash,
						profile: i % CAPS.length === 2 ? "keyfile" : "hardware",
					}),
					ada,
					grace,
				),
			);
			return new DeviceAgent({
				id,
				home: at(id),
				exe,
				secret,
				verifyKey: at("build.pub"),
				reportKey: privateKey,
				capabilities,
				serverKey: serverPublic,
				health: () => ({ passed: 1, total: 1 }),
			});
		});
		/** A device's signed report, delivered: the server must accept it. */
		const deliver = (s: { report: { deviceId: string } }) =>
			server.reports.receive(JSON.stringify(s));
		const rollOut = async (release: Offer) => {
			server.execute(
				signed(
					command("rollout_start", { release: release.release }),
					linus,
					ken,
				),
			);
			for (const a of agents) {
				const offer = offerFor(
					server.device(a.id) as NonNullable<ReturnType<typeof server.device>>,
					release,
				);
				expect(offer).not.toBeNull();
				const report = await a.update(offer as Offer);
				expect(deliver(report)).toMatchObject({ accepted: true });
				expect(report.report.code).toBe("passed");
			}
		};

		test("enrolled through commands; every device served by one release", async () => {
			const snap = server.snapshot();
			expect(snap.inventory).toMatchObject({
				active: FLEET,
				byProfile: { hardware: 6, keyfile: 3 },
				byMinHash: { sha384: 6, sha512: 3 },
			});
			const r1 = publish(1);
			const cov = coverage(server.devices(), r1);
			expect(cov.unservable).toEqual([]);
			expect(cov.bySuite.sha384).toHaveLength(3);
			expect(cov.bySuite.sha512).toHaveLength(6);
			await rollOut(r1);
			await rollOut(publish(2));
			const after = server.snapshot();
			expect(after.fleet.byRelease).toEqual({ 2: FLEET });
			expect(after.chains).toEqual({
				reports: true,
				registry: true,
				commands: true,
			});
		});

		test("a lost report count is recovered from the server; forgeries are not", () => {
			const a = agents[4] as DeviceAgent;
			writeFileSync(at(a.id, "report.seq"), "garbage");
			expect(a.seqNeedsRecovery()).toBe(true);
			expect(() => a.heartbeat()).toThrow("recover it");

			const req1 = a.seqRecoveryRequest();
			const real = server.seqRecovery.answer(req1);
			expect(real.ok).toBe(true);
			// A replayed request gets no second answer.
			expect(server.seqRecovery.answer(req1)).toEqual({
				ok: false,
				reason: "replay",
			});
			// An old answer for a new request is refused by the device.
			a.seqRecoveryRequest();
			expect(() => a.applySeqRecovery((real as { body: string }).body)).toThrow(
				"refused",
			);
			expect(a.seqNeedsRecovery()).toBe(true);

			// The real thing: the count continues above the server's.
			const req2 = a.seqRecoveryRequest();
			const ans = server.seqRecovery.answer(req2);
			expect(ans.ok).toBe(true);
			const last = a.applySeqRecovery((ans as { body: string }).body);
			expect(last).toBe((ans as { lastSeq: number }).lastSeq);
			expect(last).toBeGreaterThan(0);
			const hb = a.heartbeat();
			expect(hb.report.seq).toBe(last + 1);
			expect(deliver(hb)).toMatchObject({ accepted: true });
		});

		test("a revoked device is shut out at once", () => {
			const a = agents[0] as DeviceAgent;
			server.execute(signed(command("revoke", { deviceId: a.id }), grace, ada));
			expect(deliver(a.heartbeat())).toMatchObject({
				accepted: false,
				reason: "unknown_device",
			});
			expect(server.seqRecovery.answer(a.seqRecoveryRequest())).toEqual({
				ok: false,
				reason: "unknown_device",
			});
			const snap = server.snapshot();
			expect(snap.inventory.revoked).toEqual([a.id]);
			expect(snap.chains).toEqual({
				reports: true,
				registry: true,
				commands: true,
			});
		});
	},
);
