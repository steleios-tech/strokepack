import { describe, expect, test } from "bun:test";
import {
	copyFileSync,
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	MAX_ROOT_LIFETIME_SECONDS,
	StrokepackCli,
	type TrustRootSpec,
	trustFromLog,
	trustRootSpecText,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Key rotation and delegated roles through the real strokepack binary. A
 * device holds a trusted root: root keys (a threshold of them) approve the
 * next root, and roles limit which keys may sign manifests for which names.
 * Throwaway keys in a temp folder.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);

const code = (fn: () => unknown): string => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};

describe.skipIf(!existsSync(exe))("trust roots (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "trust-"));
	const at = (n: string) => join(dir, n);
	const secret = { keyFile: at("app.key") };
	Bun.spawnSync([exe, "keygen", secret.keyFile]);
	/** A hybrid key pair: `<n>.sign` (private) and `<n>.pub`. */
	const keypair = (n: string) => {
		Bun.spawnSync([exe, "sign-keygen", at(`${n}.sign`), at(`${n}.pub`)]);
		return { sign: at(`${n}.sign`), pub: at(`${n}.pub`) };
	};
	const [rootA, rootB, rootC] = ["root-a", "root-b", "root-c"].map(keypair);
	const planes = keypair("planes");
	const planes2 = keypair("planes2");
	const sensor = keypair("sensor");
	if (!rootA || !rootB || !rootC) throw new Error("keygen failed");

	const packer = new StrokepackCli(exe, secret);
	const signer = (k: { sign: string }) =>
		new StrokepackCli(exe, secret, { signKey: k.sign });

	/** Builds a root from `spec` and signs it with each of `by`. */
	const makeRoot = (
		name: string,
		spec: TrustRootSpec,
		by: { sign: string }[],
	) => {
		const specFile = at(`${name}.spec`);
		writeFileSync(specFile, trustRootSpecText(spec));
		packer.trustRoot(at(`${name}.spt`), specFile);
		for (const k of by) {
			signer(k).rootSign(at(`${name}.spt`), at(`${name}.spt`));
		}
		return at(`${name}.spt`);
	};
	const spec = (version: number, over: Partial<TrustRootSpec> = {}) => ({
		version,
		expiresInSeconds: 86_400,
		threshold: 2,
		rootKeys: [rootA.pub, rootB.pub],
		roles: [
			{ name: "planes", keys: [planes.pub], prefixes: ["planes/"] },
			{ name: "sensor", keys: [sensor.pub], prefixes: ["sensor/", "boot.env"] },
		],
		...over,
	});
	const v1 = makeRoot("v1", spec(1), [rootA, rootB]);

	// Packs, and manifests signed by different keys.
	const input = at("data.env");
	writeFileSync(input, "MODE=on\n".repeat(300));
	const pack = at("data.spk");
	packer.pack(input, pack, { release: 4 });
	let manifests = 0;
	const manifestBy = (key: { sign: string }, name: string) => {
		const out = at(`m-${++manifests}.spm`);
		signer(key).manifest(out, [{ name, pack }], {
			manifestVersion: manifests,
			expiresInSeconds: 3600,
		});
		return out;
	};
	let devices = 0;
	/** A fresh device holding a copy of `root` as its trusted root. */
	const device = (root = v1) => {
		const n = ++devices;
		copyFileSync(root, at(`device-${n}.spt`));
		return { trust: at(`device-${n}.spt`), state: at(`device-${n}.state`) };
	};
	const deviceCli = new StrokepackCli(exe, secret); // no verify key
	const unpack = (
		d: { trust: string; state: string },
		manifest: string,
		name: string,
	) =>
		deviceCli.unpackWithManifest(pack, 1 << 20, {
			manifest,
			name,
			state: d.state,
			trust: d.trust,
		});

	test("a role key's manifest unpacks for names its role covers", () => {
		const r = unpack(device(), manifestBy(planes, "planes/ka"), "planes/ka");
		expect(Buffer.from(r.data).equals(readFileSync(input))).toBe(true);
		expect([r.trustRootVersion, r.role, r.signature]).toEqual([
			1,
			"planes",
			"verified",
		]);
		const s = unpack(device(), manifestBy(sensor, "boot.env"), "boot.env");
		expect(s.role).toBe("sensor");
	});

	test("a role key can't sign for names outside its role", () => {
		const m = manifestBy(planes, "sensor/temp");
		expect(code(() => unpack(device(), m, "sensor/temp"))).toBe(
			"signature_failed",
		);
		const n = manifestBy(planes, "planesX");
		expect(code(() => unpack(device(), n, "planesX"))).toBe("signature_failed");
	});

	test("root keys never sign manifests", () => {
		const m = manifestBy(rootA, "planes/ka");
		expect(code(() => unpack(device(), m, "planes/ka"))).toBe(
			"signature_failed",
		);
	});

	test("rotation: a new role key replaces the old one", () => {
		const v2 = makeRoot(
			"v2",
			spec(2, {
				roles: [
					{ name: "planes", keys: [planes2.pub], prefixes: ["planes/"] },
					{ name: "sensor", keys: [sensor.pub], prefixes: ["sensor/"] },
				],
			}),
			[rootA, rootB],
		);
		const d = device();
		const old = manifestBy(planes, "planes/ka");
		expect(unpack(d, old, "planes/ka").role).toBe("planes");
		expect(deviceCli.trust(d.trust, [v2])).toEqual({
			fromVersion: 1,
			rootVersion: 2,
			changed: true,
		});
		// The revoked key no longer works; the new one does.
		expect(
			code(() => unpack(d, manifestBy(planes, "planes/ka"), "planes/ka")),
		).toBe("signature_failed");
		const r = unpack(d, manifestBy(planes2, "planes/ka"), "planes/ka");
		expect([r.trustRootVersion, r.role]).toEqual([2, "planes"]);
		// boot.env was dropped from the sensor role.
		expect(
			code(() => unpack(d, manifestBy(sensor, "boot.env"), "boot.env")),
		).toBe("signature_failed");
	});

	test("rotation: replacing a root key needs old and new thresholds", () => {
		const next = spec(2, { rootKeys: [rootA.pub, rootC.pub] });
		// Approved by the old root (a, b) and the new one (a, c).
		const good = makeRoot("v2-rotate", next, [rootA, rootB, rootC]);
		const d = device();
		expect(deviceCli.trust(d.trust, [good]).rootVersion).toBe(2);
		// Only the new keys: one of the old root's keys short.
		const newOnly = makeRoot("v2-new-only", next, [rootA, rootC]);
		const d2 = device();
		expect(code(() => deviceCli.trust(d2.trust, [newOnly]))).toBe(
			"signature_failed",
		);
		// Under the new root, the dropped key b can't approve anything.
		const thief = makeRoot("v3-thief", spec(3), [rootA, rootB]);
		expect(code(() => deviceCli.trust(d.trust, [thief]))).toBe(
			"signature_failed",
		);
	});

	test("a failed step changes nothing", () => {
		const d = device();
		const before = readFileSync(d.trust);
		const oneSig = makeRoot("v2-one-sig", spec(2), [rootA]);
		expect(code(() => deviceCli.trust(d.trust, [oneSig]))).toBe(
			"signature_failed",
		);
		expect(readFileSync(d.trust).equals(before)).toBe(true);
		// A good step followed by a bad one: still nothing written.
		const v2 = makeRoot("v2-chain", spec(2), [rootA, rootB]);
		const bad3 = makeRoot("v3-chain-bad", spec(3), [rootA]);
		expect(code(() => deviceCli.trust(d.trust, [v2, bad3]))).not.toBe("passed");
		expect(readFileSync(d.trust).equals(before)).toBe(true);
	});

	test("versions go up one at a time and never back", () => {
		const v3 = makeRoot("v3-skip", spec(3), [rootA, rootB]);
		const d = device();
		expect(code(() => deviceCli.trust(d.trust, [v3]))).toBe("rollback_refused");
		const v2 = makeRoot("v2-seq", spec(2), [rootA, rootB]);
		const v3b = makeRoot("v3-seq", spec(3), [rootA, rootB]);
		expect(deviceCli.trust(d.trust, [v2, v3b]).rootVersion).toBe(3);
		// Older roots are skipped, not installed.
		expect(deviceCli.trust(d.trust, [v1, v2])).toEqual({
			fromVersion: 3,
			rootVersion: 3,
			changed: false,
		});
	});

	test("trust installs the root it checked, not a second read of the file", () => {
		// The newer root arrives in packed form; the device must end up with the
		// canonical text encoding of the parsed, verified root. Writing from
		// memory (instead of re-reading the file) closes a check-then-use race.
		const v2 = makeRoot("v2-canonical", spec(2), [rootA, rootB]);
		const packedV2 = at("v2-canonical.packed.spt");
		packer.convert(v2, packedV2, true);
		expect(readFileSync(packedV2).equals(readFileSync(v2))).toBe(false);
		const d = device();
		expect(deviceCli.trust(d.trust, [packedV2]).rootVersion).toBe(2);
		expect(readFileSync(d.trust).equals(readFileSync(v2))).toBe(true);
	});

	test("a changed root file is refused", () => {
		const text = readFileSync(v1, "utf8");
		const strokes = [...text].flatMap((c, i) =>
			"\\|/".includes(c) ? [i] : [],
		);
		for (const k of [40, 2000, strokes.length - 50]) {
			const i = strokes[k] ?? 0;
			const c = text[i] === "|" ? "/" : "|";
			const bad = at(`tampered-${k}.spt`);
			writeFileSync(bad, text.slice(0, i) + c + text.slice(i + 1));
			const d = device(bad);
			expect(
				code(() => unpack(d, manifestBy(planes, "planes/ka"), "planes/ka")),
			).not.toBe("passed");
		}
	});

	test("an expired root is refused", async () => {
		const short = makeRoot("short", spec(1, { expiresInSeconds: 1 }), [
			rootA,
			rootB,
		]);
		await Bun.sleep(1100);
		const m = manifestBy(planes, "planes/ka");
		expect(code(() => unpack(device(short), m, "planes/ka"))).toBe(
			"manifest_expired",
		);
	});

	test("a device uses a verify key or a trusted root, not both", () => {
		const both = new StrokepackCli(exe, secret, { verifyKey: planes.pub });
		const m = manifestBy(planes, "planes/ka");
		const d = device();
		expect(
			code(() =>
				both.unpackWithManifest(pack, 1 << 20, {
					manifest: m,
					name: "planes/ka",
					state: d.state,
					trust: d.trust,
				}),
			),
		).toBe("signature_failed");
		expect(
			code(() =>
				deviceCli.unpackWithManifest(pack, 1 << 20, {
					manifest: m,
					name: "planes/ka",
					state: d.state,
				}),
			),
		).toBe("signature_failed");
	});

	test("cleanup", () => {
		rmSync(dir, { recursive: true, force: true });
	});
});

describe("trust root wrapper validation", () => {
	const ok: TrustRootSpec = {
		version: 1,
		expiresInSeconds: 60,
		threshold: 1,
		rootKeys: ["a.pub"],
		roles: [{ name: "r", keys: ["p.pub"], prefixes: ["x/", "y.env"] }],
	};

	test("renders a spec", () => {
		expect(trustRootSpecText(ok)).toBe(
			"version 1\nexpires-in 60\nthreshold 1\nroot-key a.pub\nrole r keys p.pub prefixes x/ y.env\n",
		);
	});

	test("bad specs fail before running", () => {
		const bad: [Partial<TrustRootSpec>, string][] = [
			[{ version: 0 }, "release"],
			[{ version: 1.5 }, "release"],
			[{ expiresInSeconds: 0 }, "expiresInSeconds"],
			[{ expiresInSeconds: MAX_ROOT_LIFETIME_SECONDS + 1 }, "expiresInSeconds"],
			[{ threshold: 0 }, "threshold"],
			[{ threshold: 2 }, "threshold"],
			[{ rootKeys: [] }, "root keys"],
			[
				{ rootKeys: Array.from({ length: 17 }, (_, i) => `${i}.pub`) },
				"root keys",
			],
			[{ rootKeys: ["a b.pub"] }, "invalid key path"],
			[{ rootKeys: ["a#.pub"] }, "invalid key path"],
			[{ rootKeys: ["a\n.pub"] }, "invalid key path"],
			[
				{ roles: [{ name: "../r", keys: ["p"], prefixes: ["x/"] }] },
				"invalid pack name",
			],
			[
				{ roles: [{ name: "r", keys: ["p"], prefixes: ["/abs"] }] },
				"invalid pack name",
			],
			[
				{ roles: [{ name: "r", keys: [], prefixes: ["x/"] }] },
				"keys and prefixes",
			],
			[
				{ roles: [{ name: "r", keys: ["p"], prefixes: [] }] },
				"keys and prefixes",
			],
			[
				{
					roles: [
						{ name: "r", keys: ["p"], prefixes: ["x/"] },
						{ name: "r", keys: ["q"], prefixes: ["y/"] },
					],
				},
				"twice",
			],
		];
		for (const [over, message] of bad) {
			expect(() => trustRootSpecText({ ...ok, ...over })).toThrow(message);
		}
	});

	test("trust and rootSign check their inputs", () => {
		const cli = new StrokepackCli("not-run", { keyFile: "k" });
		expect(() => cli.rootSign("a", "b")).toThrow("signing key");
		expect(() => cli.trust("dev.spt", [])).toThrow("1 to 64");
		expect(() => cli.trust("-x", ["v2"])).toThrow("invalid root path");
	});
});

describe("trustFromLog", () => {
	const line = (o: object) => `${JSON.stringify({ msg: "unpacked", ...o })}\n`;

	test("reads the trust fields, or nothing without a root", () => {
		expect(
			trustFromLog(line({ trust_root_version: 3, role: "planes" })),
		).toEqual({
			trustRootVersion: 3,
			role: "planes",
		});
		expect(trustFromLog(line({}))).toBeUndefined();
		expect(trustFromLog("")).toBeUndefined();
	});

	test("malformed fields fail closed", () => {
		for (const bad of [
			line({ trust_root_version: 0, role: "planes" }),
			line({ trust_root_version: "3", role: "planes" }),
			line({ trust_root_version: 3 }),
			line({ role: "planes" }),
			line({ trust_root_version: 3, role: "../x" }),
		]) {
			expect(() => trustFromLog(bad)).toThrow();
		}
	});
});
