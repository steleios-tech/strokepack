import { describe, expect, test } from "bun:test";
import {
	copyFileSync,
	existsSync,
	mkdtempSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ByteStrokeCodec } from "../../src/services/ByteStrokeCodec.ts";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	HASHES,
	type HashName,
	hashAtLeast,
	hashFromLog,
	StrokepackCli,
	trustRootSpecText,
	validHash,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Hash suites (SHA-256, SHA-384, SHA-512) through the real strokepack
 * binary: the suite is the version byte of every file; a device with a
 * minimum refuses weaker packs and manifests; a trust root's suite is a
 * minimum too and can't be lowered by rotation. Throwaway keys in a temp
 * folder.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);
const codec = new ByteStrokeCodec();

const code = (fn: () => unknown): string => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};

describe("hash names", () => {
	test("validHash accepts exactly the three names", () => {
		for (const h of HASHES) expect(validHash(h)).toBe(h);
		for (const bad of [
			"sha1",
			"SHA384",
			"sha-384",
			"sha3-384",
			"",
			" sha384",
			null,
			undefined,
			384,
			{},
		]) {
			expect(() => validHash(bad)).toThrow("sha256, sha384 or sha512");
		}
	});

	test("hashAtLeast is the strength order", () => {
		expect(hashAtLeast("sha512", "sha384")).toBe(true);
		expect(hashAtLeast("sha384", "sha384")).toBe(true);
		expect(hashAtLeast("sha256", "sha384")).toBe(false);
		expect(hashAtLeast("sha384", "sha512")).toBe(false);
		for (const h of HASHES) expect(hashAtLeast(h, "sha256")).toBe(true);
	});

	test("hashFromLog fails closed", () => {
		const line = (o: object) =>
			`${JSON.stringify({ msg: "unpacked", ...o })}\n`;
		expect(hashFromLog(line({ hash: "sha384" }))).toBe("sha384");
		for (const bad of [
			"",
			line({}),
			line({ hash: "sha1" }),
			line({ hash: 384 }),
			`${JSON.stringify({ msg: "packed", hash: "sha384" })}\n`,
		]) {
			expect(() => hashFromLog(bad)).toThrow("hash suite");
		}
	});

	test("a root spec carries its hash line, validated", () => {
		const spec = {
			version: 1,
			expiresInSeconds: 60,
			threshold: 1,
			rootKeys: ["a.pub"],
			roles: [{ name: "r", keys: ["b.pub"], prefixes: ["x/"] }],
		};
		expect(trustRootSpecText(spec)).not.toContain("hash");
		expect(trustRootSpecText({ ...spec, hash: "sha384" })).toContain(
			"\nhash sha384\n",
		);
		expect(() =>
			trustRootSpecText({ ...spec, hash: "sha1" as HashName }),
		).toThrow("sha256, sha384 or sha512");
	});
});

describe.skipIf(!existsSync(exe))("hash suites (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "hashes-"));
	const at = (n: string) => join(dir, n);
	const secret = { keyFile: at("app.key") };
	Bun.spawnSync([exe, "keygen", secret.keyFile]);
	const keypair = (n: string) => {
		Bun.spawnSync([
			exe,
			"sign-keygen",
			at(`${n}.sign`),
			at(`${n}.pub`),
			"--ml-dsa-87",
		]);
		return { sign: at(`${n}.sign`), pub: at(`${n}.pub`) };
	};
	const fw = keypair("fw");
	const root = keypair("root");
	const builder = new StrokepackCli(exe, secret, { signKey: fw.sign });
	const device = new StrokepackCli(exe, secret, { verifyKey: fw.pub });
	const plain = new StrokepackCli(exe, secret);
	const input = at("fw.bin");
	writeFileSync(input, "firmware line\n".repeat(400));
	const want = readFileSync(input);

	const packs = new Map<HashName, string>();
	for (const hash of HASHES) {
		const out = at(`fw-${hash}.spk`);
		builder.pack(input, out, { release: 2, hash });
		packs.set(hash, out);
	}
	const packOf = (h: HashName) => packs.get(h) ?? "";
	// a second, different pack per suite (one manifest lists a pack once)
	const other = at("other.bin");
	writeFileSync(other, "other line\n".repeat(50));
	const otherOf = (h: HashName) => {
		const out = at(`other-${h}.spk`);
		if (!existsSync(out)) builder.pack(other, out, { release: 1, hash: h });
		return out;
	};

	test("each pack's version byte names its suite, and it round trips", () => {
		for (const [i, hash] of HASHES.entries()) {
			const bytes = codec.decode(readFileSync(packOf(hash), "utf8"));
			expect(bytes[3]).toBe(i + 1);
			const got = device.unpackToBytes(packOf(hash), 1 << 20, {
				minHash: hash,
			});
			expect(got.hash).toBe(hash);
			expect(got.signature).toBe("verified");
			expect(Buffer.from(got.data).equals(want)).toBe(true);
		}
	});

	test("a minimum refuses weaker packs", () => {
		for (const made of HASHES) {
			for (const min of HASHES) {
				const result = code(() =>
					device.unpackToBytes(packOf(made), 1 << 20, { minHash: min }),
				);
				expect(result).toBe(hashAtLeast(made, min) ? "passed" : "auth_failed");
			}
		}
	});

	test("delta packs carry their suite", () => {
		const next = at("fw2.bin");
		writeFileSync(next, `${"firmware line\n".repeat(400)}one more\n`);
		const base = at("base384.spk");
		const delta = at("delta384.spk");
		plain.pack(input, base, { hash: "sha384" });
		plain.pack(next, delta, { base, hash: "sha384" });
		const got = plain.unpackToBytes(delta, 1 << 20, {
			base,
			minHash: "sha384",
		});
		expect(got.hash).toBe("sha384");
		expect(Buffer.from(got.data).equals(readFileSync(next))).toBe(true);
	});

	test("manifests take their packs' suite; one manifest never mixes them", () => {
		for (const hash of HASHES) {
			const written = builder.manifest(
				at(`m-${hash}.spm`),
				[{ name: "fw/app", pack: packOf(hash) }],
				{ manifestVersion: 1, expiresInSeconds: 3600 },
			);
			expect(written.hash).toBe(hash);
			const merkle = builder.manifest(
				at(`proofs-${hash}`),
				[
					{ name: "fw/app", pack: packOf(hash) },
					{ name: "fw/other", pack: otherOf(hash) },
				],
				{ manifestVersion: 1, expiresInSeconds: 3600, merkle: true },
			);
			expect(merkle.hash).toBe(hash);
			expect(merkle.merkleRoot?.length).toBe(
				{ sha256: 64, sha384: 96, sha512: 128 }[hash],
			);
		}
		expect(
			code(() =>
				builder.manifest(
					at("mixed.spm"),
					[
						{ name: "fw/a", pack: packOf("sha256") },
						{ name: "fw/b", pack: packOf("sha384") },
					],
					{ manifestVersion: 1, expiresInSeconds: 3600 },
				),
			),
		).toBe("auth_failed");
	});

	test("a device minimum applies to manifests and Merkle proofs", () => {
		for (const made of HASHES) {
			for (const min of HASHES) {
				for (const manifest of [
					at(`m-${made}.spm`),
					join(at(`proofs-${made}`), "fw", "app.spp"),
				]) {
					const result = code(() =>
						device.unpackWithManifest(packOf(made), 1 << 20, {
							manifest,
							name: "fw/app",
							state: at(`state-${made}-${min}-${manifest.length}`),
							minHash: min,
						}),
					);
					expect(result).toBe(
						hashAtLeast(made, min) ? "passed" : "auth_failed",
					);
				}
			}
		}
	});

	test("a SHA-384 trust root is a minimum and can't be rotated down", () => {
		const makeRoot = (name: string, version: number, hash?: HashName) => {
			const specFile = at(`${name}.spec`);
			writeFileSync(
				specFile,
				trustRootSpecText({
					version,
					expiresInSeconds: 86_400,
					threshold: 1,
					rootKeys: [root.pub],
					roles: [{ name: "fw", keys: [fw.pub], prefixes: ["fw/"] }],
					...(hash === undefined ? {} : { hash }),
				}),
			);
			plain.trustRoot(at(`${name}.spt`), specFile);
			new StrokepackCli(exe, secret, { signKey: root.sign }).rootSign(
				at(`${name}.spt`),
				at(`${name}.spt`),
			);
			return at(`${name}.spt`);
		};
		const v1 = makeRoot("r1", 1);
		const v2 = makeRoot("r2", 2, "sha384");
		const v3 = makeRoot("r3", 3, "sha256");
		const trusted = at("device.spt");
		copyFileSync(v1, trusted);
		expect(plain.trust(trusted, [v2]).changed).toBe(true);
		expect(code(() => plain.trust(trusted, [v3]))).toBe("rollback_refused");
		// under the SHA-384 root, with no minHash given
		const viaRoot = (made: HashName) =>
			code(() =>
				plain.unpackWithManifest(packOf(made), 1 << 20, {
					manifest: at(`m-${made}.spm`),
					name: "fw/app",
					state: at(`root-state-${made}`),
					trust: trusted,
				}),
			);
		expect(viaRoot("sha256")).toBe("auth_failed");
		expect(viaRoot("sha384")).toBe("passed");
		expect(viaRoot("sha512")).toBe("passed");
	});

	test("bad hash options are refused before strokepack runs", () => {
		for (const bad of ["sha1", "SHA512", "", null]) {
			expect(() =>
				builder.pack(input, at("x.spk"), { hash: bad as HashName }),
			).toThrow("sha256, sha384 or sha512");
			expect(() =>
				device.unpackToBytes(packOf("sha384"), 1 << 20, {
					minHash: bad as HashName,
				}),
			).toThrow("sha256, sha384 or sha512");
		}
		expect(existsSync(at("x.spk"))).toBe(false);
	});
});
