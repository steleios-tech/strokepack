import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ByteStrokeCodec } from "../../src/services/ByteStrokeCodec.ts";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	MAX_MANIFEST_ENTRIES,
	MAX_MANIFEST_LIFETIME_SECONDS,
	MIN_START_TIME,
	manifestFromLog,
	manifestWrittenFromLog,
	StrokepackCli,
	validPackName,
	validStartTime,
	validStatePath,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Update manifests through the real strokepack binary: one hybrid-signed
 * manifest covers a batch of unsigned packs; a device accepts a pack only if
 * the manifest verifies (signature, expiry, version) and lists the pack's
 * exact bytes under the name it installs. Throwaway keys in a temp folder.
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

describe.skipIf(!existsSync(exe))("update manifests (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "manifest-"));
	const at = (n: string) => join(dir, n);
	const key = at("app.key");
	const hybrid = { signKey: at("h.sign"), verifyKey: at("h.pub") };
	const classic = { signKey: at("c.sign"), verifyKey: at("c.pub") };
	Bun.spawnSync([exe, "keygen", key]);
	Bun.spawnSync([exe, "sign-keygen", hybrid.signKey, hybrid.verifyKey]);
	Bun.spawnSync([
		exe,
		"sign-keygen",
		classic.signKey,
		classic.verifyKey,
		"--classic",
	]);
	const secret = { keyFile: key };
	const builder = new StrokepackCli(exe, secret, { signKey: hybrid.signKey });
	const packer = new StrokepackCli(exe, secret); // packs carry no signature
	const device = new StrokepackCli(exe, secret, {
		verifyKey: hybrid.verifyKey,
	});

	const inputA = at("a.env");
	const inputB = at("b.env");
	writeFileSync(inputA, "MODE=a\n".repeat(600));
	writeFileSync(inputB, "MODE=b\n".repeat(600));
	packer.pack(inputA, at("a.spk"), { release: 7 });
	packer.pack(inputB, at("b.spk"), { release: 3, packed: true });
	const manifest = at("m.spm");
	builder.manifest(
		manifest,
		[
			{ name: "sensor/a.env", pack: at("a.spk") },
			{ name: "sensor/b.env", pack: at("b.spk") },
		],
		{ manifestVersion: 5, expiresInSeconds: 3600 },
	);
	let states = 0;
	/** A fresh device: its own, not yet written, state file. */
	const fresh = () => at(`device-${++states}.state`);
	const opts = () => ({ manifest, name: "sensor/a.env", state: fresh() });

	test("a covered pack unpacks, with the manifest reported", () => {
		const r = device.unpackWithManifest(at("a.spk"), 1 << 20, opts());
		expect(Buffer.from(r.data).equals(readFileSync(inputA))).toBe(true);
		expect([
			r.name,
			r.release,
			r.manifestVersion,
			r.signature,
			r.signatureScheme,
		]).toEqual(["sensor/a.env", 7, 5, "verified", "ed25519+ml-dsa-65"]);
		expect(r.manifestExpires).toBeGreaterThan(Date.now() / 1000);
		const b = device.unpackWithManifest(at("b.spk"), 1 << 20, {
			manifest,
			name: "sensor/b.env",
			state: fresh(),
			minRelease: 3,
			minManifestVersion: 5,
		});
		expect(Buffer.from(b.data).equals(readFileSync(inputB))).toBe(true);
	});

	test("the manifest can be packed strokes too, and is small", () => {
		const packedManifest = at("m-packed.spm");
		builder.manifest(packedManifest, [{ name: "a", pack: at("a.spk") }], {
			manifestVersion: 6,
			expiresInSeconds: 60,
			packed: true,
		});
		const r = device.unpackWithManifest(at("a.spk"), 1 << 20, {
			manifest: packedManifest,
			name: "a",
			state: fresh(),
		});
		expect(r.manifestVersion).toBe(6);
		// header 23 + entry 42 + hybrid signature 3373, at 6/5 bytes each
		expect(readFileSync(packedManifest).length).toBeLessThan(4200);
	});

	test("without the manifest, the unsigned pack is refused", () => {
		expect(code(() => device.unpackToBytes(at("a.spk"), 1 << 20))).toBe(
			"signature_failed",
		);
	});

	test("a pack under another name, or not listed, is refused", () => {
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					manifest,
					name: "sensor/b.env",
					state: fresh(),
				}),
			),
		).toBe("signature_failed");
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					manifest,
					name: "sensor/c.env",
					state: fresh(),
				}),
			),
		).toBe("signature_failed");
		packer.pack(inputA, at("a-other.spk"), { release: 7 });
		expect(
			code(() => device.unpackWithManifest(at("a-other.spk"), 1 << 20, opts())),
		).toBe("signature_failed");
	});

	test("a changed pack byte is refused", () => {
		const bytes = Buffer.from(codec.decode(readFileSync(at("a.spk"), "utf8")));
		for (const i of [6, 12, bytes.length - 1]) {
			const bad = Buffer.from(bytes);
			bad[i] = (bad[i] as number) ^ 1;
			writeFileSync(at("bad.spk"), codec.encode(bad));
			expect(
				code(() => device.unpackWithManifest(at("bad.spk"), 1 << 20, opts())),
			).toBe("signature_failed");
		}
	});

	test("a changed manifest byte is refused", () => {
		const bytes = Buffer.from(codec.decode(readFileSync(manifest, "utf8")));
		for (const i of [5, 14, 30, bytes.length - 1]) {
			const bad = Buffer.from(bytes);
			bad[i] = (bad[i] as number) ^ 1;
			writeFileSync(at("bad.spm"), codec.encode(bad));
			expect(
				code(() =>
					device.unpackWithManifest(at("a.spk"), 1 << 20, {
						...opts(),
						manifest: at("bad.spm"),
					}),
				),
			).toBe("signature_failed");
		}
		writeFileSync(
			at("long.spm"),
			codec.encode(Buffer.concat([bytes, Buffer.from([0])])),
		);
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					...opts(),
					manifest: at("long.spm"),
				}),
			),
		).not.toBe("passed");
	});

	test("older manifests and older releases are refused", () => {
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					...opts(),
					minManifestVersion: 6,
				}),
			),
		).toBe("rollback_refused");
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					...opts(),
					minRelease: 8,
				}),
			),
		).toBe("rollback_refused");
	});

	test("a hybrid device refuses an Ed25519-only manifest", () => {
		const edManifest = at("ed.spm");
		new StrokepackCli(exe, secret, { signKey: classic.signKey }).manifest(
			edManifest,
			[{ name: "sensor/a.env", pack: at("a.spk") }],
			{ manifestVersion: 9, expiresInSeconds: 60 },
		);
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					...opts(),
					manifest: edManifest,
				}),
			),
		).toBe("signature_failed");
		// A legacy Ed25519 device still accepts it.
		const legacy = new StrokepackCli(exe, secret, {
			verifyKey: classic.verifyKey,
		});
		const r = legacy.unpackWithManifest(at("a.spk"), 1 << 20, {
			...opts(),
			manifest: edManifest,
		});
		expect(r.signatureScheme).toBe("ed25519");
	});

	test("a manifest needs keys on both sides", () => {
		expect(() =>
			packer.manifest(at("x.spm"), [{ name: "a", pack: at("a.spk") }], {
				manifestVersion: 1,
				expiresInSeconds: 60,
			}),
		).toThrow("signing key");
		expect(
			code(() => packer.unpackWithManifest(at("a.spk"), 1 << 20, opts())),
		).toBe("signature_failed");
	});

	test("a pack without a release number can't be listed", () => {
		packer.pack(inputA, at("norelease.spk"));
		expect(
			code(() =>
				builder.manifest(
					at("x.spm"),
					[{ name: "a", pack: at("norelease.spk") }],
					{ manifestVersion: 1, expiresInSeconds: 60 },
				),
			),
		).toBe("auth_failed");
	});

	test("an expired manifest is refused", async () => {
		const short = at("short.spm");
		builder.manifest(short, [{ name: "sensor/a.env", pack: at("a.spk") }], {
			manifestVersion: 10,
			expiresInSeconds: 1,
		});
		await Bun.sleep(2100);
		expect(
			code(() =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					...opts(),
					manifest: short,
				}),
			),
		).toBe("manifest_expired");
	});

	test("the device remembers the last manifest version it accepted", () => {
		const state = fresh();
		const newer = at("m7.spm");
		builder.manifest(newer, [{ name: "sensor/a.env", pack: at("a.spk") }], {
			manifestVersion: 7,
			expiresInSeconds: 600,
		});
		const unpack = (m: string) =>
			device.unpackWithManifest(at("a.spk"), 1 << 20, {
				manifest: m,
				name: "sensor/a.env",
				state,
			});
		expect(unpack(newer).manifestVersion).toBe(7);
		expect(existsSync(state)).toBe(true);
		// The older version-5 manifest is refused from now on, with no flag.
		expect(code(() => unpack(manifest))).toBe("rollback_refused");
		// The same version still installs (a retry after a failed write).
		expect(unpack(newer).manifestVersion).toBe(7);
	});

	test("a damaged state file is refused, not treated as a fresh device", () => {
		const state = fresh();
		const unpack = () =>
			device.unpackWithManifest(at("a.spk"), 1 << 20, {
				manifest,
				name: "sensor/a.env",
				state,
			});
		unpack();
		const bytes = readFileSync(state);
		for (const bad of [
			Buffer.from("garbage"),
			Buffer.alloc(0),
			Buffer.concat([bytes, Buffer.from([0])]),
			Buffer.from(bytes.map((b, i) => (i === 5 ? b ^ 1 : b))),
		]) {
			writeFileSync(state, bad);
			expect(code(unpack)).not.toBe("passed");
		}
	});

	test("a start time is a floor: it can expire a manifest, never revive one", () => {
		const today = Math.floor(Date.now() / 1000);
		const unpack = (startTime: number | string) =>
			device.unpackWithManifest(at("a.spk"), 1 << 20, {
				...opts(),
				startTime,
			});
		expect(unpack(MIN_START_TIME).manifestVersion).toBe(5);
		// A start time after the manifest's expiry: refused as expired.
		expect(code(() => unpack(today + 7200))).toBe("manifest_expired");
		expect(code(() => unpack("2099-01-01"))).toBe("manifest_expired");
	});

	describe("Merkle form", () => {
		// Five packs (not a power of two, so the tree is uneven).
		const names = ["m/0", "m/1", "m/2", "m/3", "m/4"];
		const packs = names.map((n, i) => {
			const input = at(`merkle-${i}.env`);
			writeFileSync(input, `M=${i}\n`.repeat(200 + i));
			const out = at(`merkle-${i}.spk`);
			packer.pack(input, out, { release: 10 + i });
			return { name: n, pack: out, input };
		});
		const proofs = at("proofs");
		const written = builder.manifest(proofs, packs, {
			manifestVersion: 9,
			expiresInSeconds: 3600,
			merkle: true,
		});
		const proofOf = (n: string) => join(proofs, `${n}.spp`);
		const unpack = (
			i: number,
			proof = proofOf(names[i] ?? ""),
			state = fresh(),
		) =>
			device.unpackWithManifest(packs[i]?.pack ?? "", 1 << 20, {
				manifest: proof,
				name: names[i] ?? "",
				state,
			});

		test("strokepack reports the Merkle form", () => {
			expect([written.form, written.entries, written.manifestVersion]).toEqual([
				"merkle",
				5,
				9,
			]);
		});

		test("every pack unpacks with its own proof", () => {
			names.forEach((_, i) => {
				const r = unpack(i);
				const want = readFileSync(packs[i]?.input ?? "");
				expect(Buffer.from(r.data).equals(want)).toBe(true);
				expect([r.release, r.manifestVersion, r.signature]).toEqual([
					10 + i,
					9,
					"verified",
				]);
			});
		});

		test("the signed root matches an independent RFC 6962 computation", () => {
			// The packs use the default suite, SHA-384, so the tree does too.
			const sha = (...parts: Uint8Array[]) => {
				const h = createHash("sha384");
				for (const p of parts) h.update(p);
				return new Uint8Array(h.digest());
			};
			const entry = (name: string, release: number, packFile: string) => {
				const pack = codec.decode(readFileSync(packFile, "utf8"));
				const rel = new Uint8Array(8);
				new DataView(rel.buffer).setBigUint64(0, BigInt(release));
				const n = new TextEncoder().encode(name);
				return new Uint8Array([n.length, ...n, ...rel, ...sha(pack)]);
			};
			const leaves = packs.map((p, i) =>
				sha(Uint8Array.of(0), entry(p.name, 10 + i, p.pack)),
			);
			const mth = (l: Uint8Array[]): Uint8Array => {
				if (l.length === 1) return l[0] as Uint8Array;
				let k = 1;
				while (k * 2 < l.length) k *= 2;
				return sha(Uint8Array.of(1), mth(l.slice(0, k)), mth(l.slice(k)));
			};
			expect(Buffer.from(mth(leaves)).toString("hex")).toBe(
				written.merkleRoot ?? "",
			);
		});

		test("each device's proof is small and about the same size", () => {
			const sizes = names.map((n) => readFileSync(proofOf(n)).length);
			expect(Math.min(...sizes)).toBe(written.proofBytesMin ?? 0);
			expect(Math.max(...sizes)).toBe(written.proofBytesMax ?? 0);
			// header + root block + hybrid signature 3373 + entry + 3 siblings
			// (48-byte SHA-384 hashes), at about 7 characters a byte in text
			// form (6 strokes + separator)
			expect(Math.max(...sizes)).toBeLessThan(7 * 3700);
			expect(Math.max(...sizes) - Math.min(...sizes)).toBeLessThan(
				7 * (2 * 48 + 8),
			); // leaf 4 has 1 sibling, the rest 3;
		});

		test("a proof only covers its own pack and name", () => {
			const other = () =>
				device.unpackWithManifest(packs[1]?.pack ?? "", 1 << 20, {
					manifest: proofOf("m/0"),
					name: "m/0",
					state: fresh(),
				});
			expect(code(other)).toBe("signature_failed");
			const wrongName = () =>
				device.unpackWithManifest(packs[0]?.pack ?? "", 1 << 20, {
					manifest: proofOf("m/0"),
					name: "m/1",
					state: fresh(),
				});
			expect(code(wrongName)).not.toBe("passed");
		});

		test("a changed stroke anywhere in a proof is refused", () => {
			const text = readFileSync(proofOf("m/2"), "utf8");
			const strokes = [...text].flatMap((c, i) =>
				"\\|/".includes(c) ? [i] : [],
			);
			// one stroke in the root block, the signature, the entry and the path
			for (const at_ of [10, 300, strokes.length - 400, strokes.length - 3]) {
				const i = strokes[at_] ?? 0;
				const c = text[i] === "|" ? "/" : "|";
				const bad = at(`tampered-${at_}.spp`);
				writeFileSync(bad, text.slice(0, i) + c + text.slice(i + 1));
				expect(code(() => unpack(2, bad))).not.toBe("passed");
			}
		});

		test("the device keeps the version: an older list manifest is refused next", () => {
			const state = fresh();
			expect(unpack(0, proofOf("m/0"), state).manifestVersion).toBe(9);
			// `manifest` (version 5) lists sensor/a.env; this device is now at 9.
			const older = () =>
				device.unpackWithManifest(at("a.spk"), 1 << 20, {
					manifest,
					name: "sensor/a.env",
					state,
				});
			expect(code(older)).toBe("rollback_refused");
		});
	});

	test("cleanup", () => {
		rmSync(dir, { recursive: true, force: true });
	});
});

describe("manifest wrapper validation", () => {
	const cli = new StrokepackCli(
		"strokepack-not-run",
		{ keyFile: "k" },
		{
			signKey: "s",
		},
	);
	const ok = { manifestVersion: 1, expiresInSeconds: 60 };
	const one = [{ name: "a", pack: "a.spk" }];

	test("pack names", () => {
		for (const good of ["a", "sensor/a.env", "A-Z_0.9", "x".repeat(64)]) {
			expect(validPackName(good)).toBe(good);
		}
		for (const bad of [
			"",
			"/abs",
			".hidden",
			"a/../b",
			"a//b",
			"sp ace",
			"a=b",
			"é",
			"x".repeat(65),
		]) {
			expect(() => validPackName(bad)).toThrow("invalid pack name");
		}
	});

	test("entries, version and lifetime are checked before running", () => {
		expect(() => cli.manifest("m", [], ok)).toThrow("1 to");
		const many = Array.from({ length: MAX_MANIFEST_ENTRIES + 1 }, (_, i) => ({
			name: `p${i}`,
			pack: "x",
		}));
		expect(() => cli.manifest("m", many, ok)).toThrow("1 to");
		expect(() =>
			cli.manifest("m", [...one, { name: "a", pack: "b.spk" }], ok),
		).toThrow("twice");
		expect(() => cli.manifest("m", [{ name: "a", pack: "" }], ok)).toThrow(
			"empty",
		);
		for (const manifestVersion of [0, -1, 1.5, Number.NaN]) {
			expect(() => cli.manifest("m", one, { ...ok, manifestVersion })).toThrow(
				"release",
			);
		}
		for (const expiresInSeconds of [
			0,
			-1,
			2.5,
			MAX_MANIFEST_LIFETIME_SECONDS + 1,
		]) {
			expect(() => cli.manifest("m", one, { ...ok, expiresInSeconds })).toThrow(
				"expiresInSeconds",
			);
		}
	});

	test("unpack names, state paths and start times are checked before running", () => {
		const device = new StrokepackCli("x", { keyFile: "k" }, { verifyKey: "v" });
		const base = { manifest: "m", name: "a", state: "d.state" };
		expect(() =>
			device.unpackWithManifest("a", 1, { ...base, name: "../a" }),
		).toThrow("invalid pack name");
		for (const state of ["", "-x", "a\0b"]) {
			expect(() =>
				device.unpackWithManifest("a", 1, { ...base, state }),
			).toThrow("invalid device state path");
		}
		for (const startTime of [
			0,
			MIN_START_TIME - 1,
			1.5,
			Number.NaN,
			2 ** 60,
			"",
			"2025-12-31",
			"2026-1-1",
			"tomorrow",
			"1780000000",
		]) {
			expect(() =>
				device.unpackWithManifest("a", 1, { ...base, startTime }),
			).toThrow("invalid start time");
		}
	});

	test("start times and state paths", () => {
		expect(validStartTime(MIN_START_TIME)).toBe(String(MIN_START_TIME));
		expect(validStartTime("2026-12-12")).toBe("2026-12-12");
		expect(validStatePath("/var/lib/device.state")).toBe(
			"/var/lib/device.state",
		);
	});
});

describe("manifestFromLog", () => {
	const line = (o: object) =>
		`${JSON.stringify({ msg: "unpacked", authenticated_by: "manifest", name: "a", manifest_version: 2, manifest_expires: 1800000000, ...o })}\n`;

	test("reads the manifest fields", () => {
		expect(manifestFromLog(`noise\n${line({})}`)).toEqual({
			name: "a",
			manifestVersion: 2,
			manifestExpires: 1800000000,
		});
	});

	test("missing, wrong or unsafe values fail closed", () => {
		for (const bad of [
			"",
			line({ authenticated_by: "pack" }),
			line({ authenticated_by: undefined }),
			line({ name: 1 }),
			line({ manifest_version: 0 }),
			line({ manifest_version: 1.5 }),
			line({ manifest_version: "2" }),
			line({ manifest_expires: -1 }),
			line({ manifest_expires: 2 ** 60 }),
			`${JSON.stringify({ msg: "packed", authenticated_by: "manifest", name: "a", manifest_version: 1, manifest_expires: 1 })}\n`,
		]) {
			expect(() => manifestFromLog(bad)).toThrow("manifest-covered");
		}
	});
});

describe("manifestWrittenFromLog", () => {
	const line = (o: object) =>
		`${JSON.stringify({ msg: "manifest written", hash: "sha256", entries: 3, manifest_version: 4, expires: 1800000000, ...o })}\n`;
	const merkle = {
		manifest_form: "merkle",
		merkle_root: "ab".repeat(32),
		proof_out_bytes_min: 13000,
		proof_out_bytes_max: 13100,
	};

	test("reads list and Merkle reports", () => {
		expect(manifestWrittenFromLog(line({}))).toEqual({
			form: "list",
			hash: "sha256",
			entries: 3,
			manifestVersion: 4,
			expires: 1800000000,
		});
		expect(manifestWrittenFromLog(`noise\n${line(merkle)}`)).toEqual({
			form: "merkle",
			hash: "sha256",
			entries: 3,
			manifestVersion: 4,
			expires: 1800000000,
			merkleRoot: "ab".repeat(32),
			proofBytesMin: 13000,
			proofBytesMax: 13100,
		});
		// the root's length follows the suite
		for (const [hash, bytes] of [
			["sha384", 48],
			["sha512", 64],
		] as const) {
			const got = manifestWrittenFromLog(
				line({ ...merkle, hash, merkle_root: "cd".repeat(bytes) }),
			);
			expect(got.hash).toBe(hash);
			expect(got.merkleRoot).toBe("cd".repeat(bytes));
		}
	});

	test("missing, wrong or unsafe values fail closed", () => {
		for (const bad of [
			"",
			line({ entries: 0 }),
			line({ manifest_version: "4" }),
			line({ expires: 2 ** 60 }),
			line({ manifest_form: "tree" }),
			line({ ...merkle, merkle_root: "AB".repeat(32) }),
			line({ ...merkle, merkle_root: "ab".repeat(31) }),
			line({ ...merkle, merkle_root: undefined }),
			line({ hash: undefined }),
			line({ hash: "sha1" }),
			line({ hash: "SHA384" }),
			line({ ...merkle, hash: "sha384" }),
			line({ ...merkle, hash: "sha512", merkle_root: "ab".repeat(48) }),
			line({ ...merkle, merkle_root: "ab".repeat(48) }),
			line({ ...merkle, proof_out_bytes_min: 0 }),
			line({ ...merkle, proof_out_bytes_max: 1.5 }),
			`${JSON.stringify({ msg: "unpacked", entries: 3, manifest_version: 4, expires: 1 })}\n`,
		]) {
			expect(() => manifestWrittenFromLog(bad)).toThrow("written manifest");
		}
	});
});
