import { afterAll, describe, expect, test } from "bun:test";
import { generateKeyPairSync, type KeyObject, verify } from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import { StrokepackCli } from "../../src/strokepack/Strokepack.ts";
import {
	type AgentConfig,
	asReported,
	DEFAULT_CAPABILITIES,
	DeviceAgent,
	type Offer,
	type PackVariant,
	validCapabilities,
	validOffer,
} from "../agent/DeviceAgent.ts";
import type { HashAlg } from "../agent/Digest.ts";
import { digestFile } from "../agent/Download.ts";
import { canonicalReport, validateReport } from "../agent/Report.ts";

/**
 * The shared device agent: its input checks, how it picks a pack in a mixed
 * fleet, and the real update path against the strokepack binary (faults,
 * aborts, already-newer, sequence numbers kept across restarts), with every
 * report checked against the shared wire format (valid v2, ML-DSA-87
 * signature, increasing sequence numbers). The fleet server's own checks
 * are tested in the other files here.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);
const pq = () => generateKeyPairSync("ml-dsa-87" as "ed25519");
const H = (c: string, n: number) => c.repeat(n);

const variant = (
	hash: HashAlg,
	over: Partial<PackVariant> = {},
): PackVariant => ({
	hash,
	pack: `r1-${hash}.spk`,
	manifest: `r1-${hash}.spm`,
	digest: { alg: hash, hex: H("a", hash === "sha384" ? 96 : 128) },
	...over,
});
const offer = (over: Partial<Offer> = {}): Offer => ({
	release: 1,
	name: "app",
	variants: [variant("sha384"), variant("sha512")],
	...over,
});
const code = (fn: () => unknown): string => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};

describe("validCapabilities", () => {
	test.each([
		["the default", DEFAULT_CAPABILITIES],
		["SHA-512 only", { hashes: ["sha384", "sha512"], minHash: "sha512" }],
		["older firmware", { hashes: ["sha384"], minHash: "sha384" }],
		["SHA-512 alone", { hashes: ["sha512"], minHash: "sha384" }],
	])("accepts %s", (_, c) => {
		expect(() => validCapabilities(c)).not.toThrow();
	});
	test("drops repeated suites", () => {
		expect(
			validCapabilities({ hashes: ["sha384", "sha384"], minHash: "sha384" })
				.hashes,
		).toEqual(["sha384"]);
	});
	test.each<[string, unknown]>([
		["null", null],
		["no suites", { hashes: [], minHash: "sha384" }],
		["SHA-256", { hashes: ["sha256"], minHash: "sha384" }],
		["an unknown suite", { hashes: ["md5"], minHash: "sha384" }],
		["a SHA-256 floor", { hashes: ["sha384"], minHash: "sha256" }],
		["a floor no suite meets", { hashes: ["sha384"], minHash: "sha512" }],
		["hashes not a list", { hashes: "sha384", minHash: "sha384" }],
	])("refuses %s", (_, c) => {
		expect(() => validCapabilities(c)).toThrow();
	});
});

describe("validOffer", () => {
	test("accepts a release in both suites", () => {
		expect(validOffer(offer())).toEqual(offer());
	});
	test.each<[string, unknown]>([
		["null", null],
		["release 0", offer({ release: 0 })],
		["a fractional release", offer({ release: 1.5 })],
		["a huge release", offer({ release: 1e12 })],
		["a release as text", { ...offer(), release: "2" }],
		["a bad name", offer({ name: "../app" })],
		["an empty name", offer({ name: "" })],
		["no variants", offer({ variants: [] })],
		[
			"five variants",
			offer({ variants: Array(5).fill(variant("sha384")) as PackVariant[] }),
		],
		[
			"two SHA-384 variants",
			offer({ variants: [variant("sha384"), variant("sha384")] }),
		],
		[
			"a SHA-256 variant",
			{ ...offer(), variants: [{ ...variant("sha384"), hash: "sha256" }] },
		],
		[
			"a digest in another suite",
			offer({
				variants: [
					variant("sha512", { digest: { alg: "sha384", hex: H("a", 96) } }),
				],
			}),
		],
		[
			"a short digest",
			offer({
				variants: [variant("sha384", { digest: { alg: "sha384", hex: "ab" } })],
			}),
		],
		[
			"an upper-case digest",
			offer({
				variants: [
					variant("sha384", { digest: { alg: "sha384", hex: H("A", 96) } }),
				],
			}),
		],
		[
			"an empty pack path",
			offer({ variants: [variant("sha384", { pack: "" })] }),
		],
		[
			"a NUL in the manifest path",
			offer({ variants: [variant("sha384", { manifest: "a\0b" })] }),
		],
	])("refuses %s", (_, o) => {
		expect(() => validOffer(o)).toThrow();
	});
});

describe.skipIf(!existsSync(exe))("the device agent (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "agent-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const at = (...p: string[]) => join(dir, ...p);
	const secret = { keyFile: at("fleet.key") };
	Bun.spawnSync([exe, "keygen", secret.keyFile]);
	Bun.spawnSync([exe, "sign-keygen", at("build.sign"), at("build.pub")]);
	const builder = new StrokepackCli(exe, secret, { signKey: at("build.sign") });
	const app = (r: number, broken = false) =>
		`release ${r}\n${broken ? "BROKEN\n" : ""}${"q".repeat(90 * r)}\n`;
	/** A release, packed in the given suites. */
	const publish = (
		release: number,
		suites: readonly HashAlg[] = ["sha384", "sha512"],
		broken = false,
	): Offer => {
		const bin = at(`app${release}${broken ? "x" : ""}.bin`);
		writeFileSync(bin, app(release, broken));
		return {
			release,
			name: "app",
			variants: suites.map((hash) => {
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
	const r1 = publish(1);
	const r2 = publish(2);
	const r3sha384 = publish(3, ["sha384"]);
	const r4broken = publish(4, ["sha384", "sha512"], true);

	const keys = new Map<string, KeyObject>();
	const lastSeq = new Map<string, number>();
	const healthy = { passed: 1, total: 1 };
	let n = 0;
	const agent = (over: Partial<AgentConfig> = {}, id = `dev-${++n}`) => {
		const { publicKey, privateKey } = pq();
		keys.set(id, publicKey);
		return new DeviceAgent({
			id,
			home: at(id),
			exe,
			secret,
			verifyKey: at("build.pub"),
			reportKey: privateKey,
			health: (run) =>
				new TextDecoder().decode(run.data).includes("BROKEN")
					? { passed: 0, total: 1 }
					: healthy,
			...over,
		});
	};
	/**
	 * Every report must be what a fleet server accepts: a valid v2 report
	 * (the shared wire format), its ML-DSA-87 signature verified with the
	 * device's enrolled key, and a sequence number above the last one.
	 */
	const accepted = (s: Awaited<ReturnType<DeviceAgent["update"]>>) => {
		const r = validateReport(s.report);
		expect(r.v).toBe(2);
		const key = keys.get(r.deviceId) as KeyObject;
		expect(
			verify(null, canonicalReport(r), key, Buffer.from(s.signature, "base64")),
		).toBe(true);
		expect(r.seq).toBeGreaterThan(lastSeq.get(r.deviceId) ?? 0);
		lastSeq.set(r.deviceId, r.seq);
		return s.report;
	};

	test("the constructor refuses what a device must not run with", () => {
		const ed = generateKeyPairSync("ed25519").privateKey;
		expect(() => agent({ reportKey: ed })).toThrow("ML-DSA-87");
		expect(() => agent({ reportKey: pq().publicKey })).toThrow("private");
		expect(() => agent({}, "Bad_ID")).toThrow("device id");
		for (const attempts of [0, 11, 1.5]) {
			expect(() => agent({ attempts })).toThrow("attempts");
		}
		expect(() =>
			agent({
				binding: { deviceKey: at("k"), counter: at("c"), profile: "keyfile" },
			}),
		).toThrow("counterHelper");
		expect(() =>
			agent({ capabilities: { hashes: ["sha384"], minHash: "sha512" } }),
		).toThrow();
	});

	test("a mixed fleet takes one release, each device its strongest pack", async () => {
		const devices = [
			agent(),
			agent({ capabilities: { hashes: ["sha384"], minHash: "sha384" } }),
			agent({
				capabilities: { hashes: ["sha384", "sha512"], minHash: "sha512" },
			}),
		];
		expect(devices.map((d) => d.choose(r1).hash)).toEqual([
			"sha512",
			"sha384",
			"sha512",
		]);
		for (const d of devices) {
			for (const o of [r1, r2]) {
				const r = accepted(await d.update(o));
				expect(r).toMatchObject({ v: 2, code: "passed", release: o.release });
				expect(r.slots).toEqual(asReported(d.status()));
			}
			expect(d.status().floor).toBe(2);
		}
	});

	test("no pack the device can verify: offer_unsupported, nothing installed", async () => {
		const d = agent({
			capabilities: { hashes: ["sha384", "sha512"], minHash: "sha512" },
		});
		accepted(await d.update(r1));
		const before = d.status();
		expect(code(() => d.choose(r3sha384))).toBe("offer_unsupported");
		const r = accepted(await d.update(r3sha384));
		expect(r.code).toBe("offer_unsupported");
		expect(r.exit).toBe(23);
		expect(d.status()).toEqual(before);
		// An older-firmware device takes the same offer.
		const old = agent({
			capabilities: { hashes: ["sha384"], minHash: "sha384" },
		});
		accepted(await old.update(r1));
		expect(accepted(await old.update(r3sha384)).code).toBe("passed");
	});

	test("a damaged download is fetched once more; damaged twice installs nothing", async () => {
		const damaged = (v: PackVariant) => {
			const bad = `${v.pack}.bad`;
			const b = readFileSync(v.pack);
			b[b.length >> 1] = (b[b.length >> 1] as number) ^ 1;
			writeFileSync(bad, b);
			return bad;
		};
		const once = agent({
			transport: (v, attempt) => (attempt === 1 ? damaged(v) : v.pack),
		});
		const r = accepted(await once.update(r1));
		expect(r).toMatchObject({ code: "passed", attempts: 2 });
		const always = agent({ transport: (v) => damaged(v) });
		const bad = accepted(await always.update(r1));
		expect(bad).toMatchObject({ code: "download_corrupt", attempts: 1 });
		expect(always.status().committed).toBeNull();
	});

	test("a failed health check or start aborts back to the committed release", async () => {
		const d = agent();
		accepted(await d.update(r1));
		const sick = accepted(await d.update(r4broken));
		expect(sick).toMatchObject({
			code: "health_failed",
			health: { passed: 0, total: 1 },
		});
		expect(d.status()).toMatchObject({ floor: 1, trial: null });
		expect(d.boot()).toMatchObject({ trial: false, release: 1 });

		let fail = true;
		const e = agent({
			health: () => {
				if (fail) throw new UpdateError("start_failed", "port taken");
				return healthy;
			},
		});
		fail = false;
		accepted(await e.update(r1));
		fail = true;
		const r = accepted(await e.update(r2));
		expect(r).toMatchObject({ code: "start_failed", health: null });
		expect(e.status()).toMatchObject({ floor: 1, trial: null });
		// A probe that answers nonsense fails closed too.
		const odd = agent({ health: () => ({ passed: 2, total: 1 }) });
		expect(accepted(await odd.update(r1)).code).toBe("internal");
		expect(odd.status().committed).toBeNull();
	});

	test("already newer: nothing installed; heartbeats report the exact status", async () => {
		const d = agent();
		accepted(await d.update(r2));
		const before = d.status();
		expect(accepted(await d.update(r1))).toMatchObject({
			code: "already_newer",
			release: 1,
			previous: 2,
		});
		expect(d.status()).toEqual(before);
		const hb = accepted(d.heartbeat());
		expect(hb).toMatchObject({
			code: "already_newer",
			release: 2,
			preflight: { clean: true, committed: true, trial: null },
		});
		// A device that can't read its record says so, signed.
		d.useSecret({ keyFile: at("dev-missing.key") });
		const lost = accepted(d.heartbeat());
		expect(lost.slots).toBeNull();
		expect(lost.code).not.toBe("already_newer");
	});

	test("report sequence numbers survive a restart; a damaged store fails loudly", async () => {
		const { publicKey, privateKey } = pq();
		keys.set("restart-1", publicKey);
		const make = () =>
			new DeviceAgent({
				id: "restart-1",
				home: at("restart-1"),
				exe,
				secret,
				verifyKey: at("build.pub"),
				reportKey: privateKey,
				health: () => healthy,
			});
		const a = make();
		expect(accepted(await a.update(r1)).seq).toBe(1);
		expect(accepted(a.heartbeat()).seq).toBe(2);
		// The device restarts: a new agent on the same folder.
		const b = make();
		expect(accepted(b.heartbeat()).seq).toBe(3);
		writeFileSync(at("restart-1", "report.seq"), "three\n");
		expect(code(() => b.heartbeat())).toBe("io_error");
	});

	test("a bound device provisions with seal and runs bound", async () => {
		const id = "bound-1";
		Bun.spawnSync([exe, "keygen", at(`${id}.key`)]);
		const d = agent(
			{
				binding: {
					deviceKey: at(`${id}.key`),
					counter: at(`${id}.counter`),
					profile: "dev",
				},
			},
			id,
		);
		expect(d.provision()).toMatchObject({
			profile: "dev",
			binding: "device_key+file",
		});
		expect(accepted(await d.update(r1)).code).toBe("passed");
		// The same folder without the binding opens nothing.
		const copy = new DeviceAgent({
			id: "bound-1-copy",
			home: at(id),
			exe,
			secret,
			verifyKey: at("build.pub"),
			reportKey: pq().privateKey,
			health: () => healthy,
		});
		expect(code(() => copy.status())).toBe("auth_failed");
		expect(agent().provision()).toBeNull();
	});
});
