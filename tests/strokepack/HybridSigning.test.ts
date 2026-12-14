import { describe, expect, test } from "bun:test";
import {
	createPrivateKey,
	createPublicKey,
	verify as verifySignature,
} from "node:crypto";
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
	type SignatureScheme,
	StrokepackCli,
	schemeAccepted,
	signatureSchemesFromLog,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Hybrid Ed25519 + ML-DSA-65 and ML-DSA-87 pack signatures, checked end to end through the
 * real strokepack binary, and against independent implementations: Bun's own
 * crypto derives the same public keys from the seeds and verifies the
 * Ed25519 half; Node's OpenSSL verifies the ML-DSA half with its FIPS 204
 * context string.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);
/**
 * A real Node.js whose OpenSSL has ML-DSA (3.5 or later), for an independent
 * check of the signatures. Bun's own `node` stand-in (on the PATH under
 * `bun run`) does not count. With STROKEPACK_REQUIRE_OPENSSL_CHECK=1 (set in
 * CI) a missing one fails instead of skipping.
 */
function openSslNode(): string | null {
	const found = Bun.which("node");
	if (found === null) return null;
	const probe = Bun.spawnSync(
		[
			found,
			"-e",
			"if (process.versions.bun) process.exit(3); require('node:crypto').generateKeyPairSync('ml-dsa-87');",
		],
		{ stdout: "ignore", stderr: "ignore" },
	);
	return probe.exitCode === 0 ? found : null;
}
const node = openSslNode();
if (node === null && process.env.STROKEPACK_REQUIRE_OPENSSL_CHECK === "1") {
	throw new Error(
		"STROKEPACK_REQUIRE_OPENSSL_CHECK=1 but no Node.js with ML-DSA (OpenSSL 3.5+) is on the PATH",
	);
}
const ED25519_SIG = 64;
const ML_DSA_SIG = 3309;
const ML_DSA_87_SIG = 4627;
/** DER prefixes: SubjectPublicKeyInfo and seed-only PKCS#8 for each level. */
const SPKI_65 = "308207b2300b0609608648016503040312038207a100";
const SPKI_87 = "30820a32300b060960864801650304031303820a2100";
const PKCS8_SEED_65 = "3034020100300b060960864801650304031204228020";
const PKCS8_SEED_87 = "3034020100300b060960864801650304031304228020";
const CONTEXT = "strokepack/pack/v1";

const fromHex = (h: string) => Buffer.from(h, "hex");
const code = (fn: () => unknown): string => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};
/** "label <hex>" lines of a hybrid key file. */
const fields = (path: string) => {
	const lines = readFileSync(path, "utf8").trimEnd().split("\n");
	return {
		header: lines[0],
		ed: fromHex((lines[1] ?? "").replace(/^ed25519 /, "")),
		pq: fromHex((lines[2] ?? "").replace(/^ml-dsa-(65|87) /, "")),
		label: (lines[2] ?? "").split(" ")[0],
		count: lines.length,
	};
};

/** ML-DSA verify in a separate Node process (OpenSSL), with a context. */
function nodeVerifiesMlDsa(
	publicKey: Buffer,
	message: Buffer,
	signature: Buffer,
	context: string,
	spkiPrefix = SPKI_65,
): boolean {
	const script = `
const c = require("node:crypto");
const [pk, m, s, ctx, pre] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const spki = Buffer.concat([Buffer.from(pre, "hex"), Buffer.from(pk, "base64")]);
const key = c.createPublicKey({ key: spki, format: "der", type: "spki" });
process.stdout.write(String(c.verify(null, Buffer.from(m, "base64"), { key, context: Buffer.from(ctx) }, Buffer.from(s, "base64"))));`;
	const r = Bun.spawnSync([node as string, "-e", script], {
		stdin: Buffer.from(
			JSON.stringify([
				publicKey.toString("base64"),
				message.toString("base64"),
				signature.toString("base64"),
				context,
				spkiPrefix,
			]),
		),
	});
	return r.stdout.toString() === "true";
}

describe.skipIf(!existsSync(exe))("hybrid Ed25519 + ML-DSA-65 signing", () => {
	const dir = mkdtempSync(join(tmpdir(), "hybrid-sign-"));
	const key = join(dir, "app.key");
	const signKey = join(dir, "build.sign");
	const verifyKey = join(dir, "build.pub");
	const classicSign = join(dir, "classic.sign");
	const classicPub = join(dir, "classic.pub");
	const input = join(dir, "app.js");
	const packed = join(dir, "app.spk");
	Bun.spawnSync([exe, "keygen", key]);
	const gen = Bun.spawnSync([exe, "sign-keygen", signKey, verifyKey]);
	Bun.spawnSync([exe, "sign-keygen", classicSign, classicPub, "--classic"]);
	writeFileSync(input, "console.log('release 4');\n".repeat(40));
	new StrokepackCli(exe, { keyFile: key }, { signKey }).pack(input, packed, {
		release: 4,
	});
	const bytes = Buffer.from(
		new ByteStrokeCodec().decode(readFileSync(packed, "utf8")),
	);
	const sigStart = bytes.length - ED25519_SIG - ML_DSA_SIG;
	const message = bytes.subarray(0, sigStart);
	const edSig = bytes.subarray(sigStart, sigStart + ED25519_SIG);
	const pqSig = bytes.subarray(sigStart + ED25519_SIG);

	test("sign-keygen makes hybrid keys by default, classic on request", () => {
		expect(gen.stderr.toString()).toContain('"scheme":"ed25519+ml-dsa-65"');
		const priv = fields(signKey);
		const pub = fields(verifyKey);
		expect([priv.header, priv.count, priv.ed.length, priv.pq.length]).toEqual([
			"strokepack sign-key v1",
			3,
			32,
			32,
		]);
		expect([pub.header, pub.count, pub.ed.length, pub.pq.length]).toEqual([
			"strokepack verify-key v1",
			3,
			32,
			1952,
		]);
		expect(readFileSync(classicPub, "utf8")).toMatch(/^[0-9a-f]{64}\n$/);
	});

	test("Bun derives the same public keys from the private seeds", () => {
		const priv = fields(signKey);
		const pub = fields(verifyKey);
		// PKCS#8 with the seed only (RFC 8410 / draft-ietf-lamps-dilithium).
		const ed = createPrivateKey({
			key: Buffer.concat([
				fromHex("302e020100300506032b657004220420"),
				priv.ed,
			]),
			format: "der",
			type: "pkcs8",
		});
		const pq = createPrivateKey({
			key: Buffer.concat([fromHex(PKCS8_SEED_65), priv.pq]),
			format: "der",
			type: "pkcs8",
		});
		const raw = (k: typeof ed, n: number) =>
			Buffer.from(
				createPublicKey(k).export({ format: "der", type: "spki" }),
			).subarray(-n);
		expect(raw(ed, 32).equals(pub.ed)).toBe(true);
		expect(raw(pq, 1952).equals(pub.pq)).toBe(true);
	});

	test("pack carries both signatures, flagged in the signed header", () => {
		// Version 2: SHA-384, the default (base) suite.
		expect(bytes.subarray(0, 4).toString("latin1")).toBe("SPK\x02");
		expect((bytes[4] as number) & 0x60).toBe(0x60); // SIGNED | HYBRID
	});

	test("Bun verifies the Ed25519 half over the whole pack", () => {
		const pub = createPublicKey({
			key: Buffer.concat([
				fromHex("302a300506032b6570032100"),
				fields(verifyKey).ed,
			]),
			format: "der",
			type: "spki",
		});
		expect(verifySignature(null, message, pub, edSig)).toBe(true);
		const changed = Buffer.from(message);
		changed[20] = (changed[20] as number) ^ 1;
		expect(verifySignature(null, changed, pub, edSig)).toBe(false);
	});

	test.skipIf(node === null)(
		"OpenSSL (Node) verifies the ML-DSA half, bound to its context",
		() => {
			const pk = fields(verifyKey).pq;
			expect(nodeVerifiesMlDsa(pk, message, pqSig, CONTEXT)).toBe(true);
			expect(nodeVerifiesMlDsa(pk, message, pqSig, "other")).toBe(false);
			expect(nodeVerifiesMlDsa(pk, message, pqSig, "")).toBe(false);
			const changed = Buffer.from(message);
			changed[20] = (changed[20] as number) ^ 1;
			expect(nodeVerifiesMlDsa(pk, changed, pqSig, CONTEXT)).toBe(false);
		},
	);

	test("a hybrid device verifies and reports the scheme", () => {
		const r = new StrokepackCli(
			exe,
			{ keyFile: key },
			{ verifyKey },
		).unpackToBytes(packed, 1 << 20);
		expect([r.signature, r.signatureScheme, r.release]).toEqual([
			"verified",
			"ed25519+ml-dsa-65",
			4,
		]);
	});

	test("a hybrid device refuses classic-only packs (no downgrade)", () => {
		const classic = join(dir, "classic.spk");
		new StrokepackCli(exe, { keyFile: key }, { signKey: classicSign }).pack(
			input,
			classic,
			{ release: 5 },
		);
		const device = new StrokepackCli(exe, { keyFile: key }, { verifyKey });
		expect(code(() => device.unpackToBytes(classic, 1 << 20))).toBe(
			"signature_failed",
		);
		// The classic pair itself still works for fleets not yet migrated.
		const old = new StrokepackCli(
			exe,
			{ keyFile: key },
			{ verifyKey: classicPub },
		).unpackToBytes(classic, 1 << 20);
		expect([old.signature, old.signatureScheme]).toEqual([
			"verified",
			"ed25519",
		]);
	});

	test("cutting off the ML-DSA half is refused", () => {
		// Remove the ML-DSA signature and clear the HYBRID flag: the flag is
		// under the Ed25519 signature, so this fails for every device.
		const cut = Buffer.from(bytes.subarray(0, sigStart + ED25519_SIG));
		cut[4] = (cut[4] as number) & ~0x40;
		const path = join(dir, "cut.spk");
		writeFileSync(path, new ByteStrokeCodec().encode(cut));
		const device = new StrokepackCli(exe, { keyFile: key }, { verifyKey });
		expect(code(() => device.unpackToBytes(path, 1 << 20))).toBe(
			"signature_failed",
		);
	});

	test("a changed ML-DSA byte is refused even though Ed25519 is intact", () => {
		const bad = Buffer.from(bytes);
		bad[bad.length - 100] = (bad[bad.length - 100] as number) ^ 1;
		const path = join(dir, "bad-pq.spk");
		writeFileSync(path, new ByteStrokeCodec().encode(bad));
		const device = new StrokepackCli(exe, { keyFile: key }, { verifyKey });
		expect(code(() => device.unpackToBytes(path, 1 << 20))).toBe(
			"signature_failed",
		);
	});

	test("cleanup", () => {
		rmSync(dir, { recursive: true, force: true });
	});
});

describe("signatureSchemesFromLog", () => {
	const line = (o: object) => `${JSON.stringify({ msg: "unpacked", ...o })}\n`;
	test("reads both schemes", () => {
		expect(
			signatureSchemesFromLog(
				line({
					signature_scheme: "ed25519+ml-dsa-65",
					verify_key_scheme: "ed25519",
				}),
			),
		).toEqual({ pack: "ed25519+ml-dsa-65", key: "ed25519" });
		expect(
			signatureSchemesFromLog(
				`noise\n${line({ signature_scheme: "none", verify_key_scheme: "none" })}`,
			),
		).toEqual({ pack: "none", key: "none" });
	});
	test("missing or unknown values fail closed", () => {
		for (const bad of [
			"",
			line({}),
			line({ signature_scheme: "ed25519" }),
			line({ signature_scheme: "rsa", verify_key_scheme: "none" }),
			line({ signature_scheme: "ed25519", verify_key_scheme: 1 }),
			`${JSON.stringify({ msg: "packed", signature_scheme: "ed25519", verify_key_scheme: "none" })}\n`,
		]) {
			expect(() => signatureSchemesFromLog(bad)).toThrow("signature schemes");
		}
	});
});

describe.skipIf(!existsSync(exe))("hybrid Ed25519 + ML-DSA-87 signing", () => {
	const dir = mkdtempSync(join(tmpdir(), "hybrid87-sign-"));
	const key = join(dir, "app.key");
	const signKey = join(dir, "build87.sign");
	const verifyKey = join(dir, "build87.pub");
	const sign65 = join(dir, "build65.sign");
	const verify65 = join(dir, "build65.pub");
	const input = join(dir, "app.js");
	const packed = join(dir, "app87.spk");
	const packed65 = join(dir, "app65.spk");
	Bun.spawnSync([exe, "keygen", key]);
	const gen = Bun.spawnSync([
		exe,
		"sign-keygen",
		signKey,
		verifyKey,
		"--ml-dsa-87",
	]);
	Bun.spawnSync([exe, "sign-keygen", sign65, verify65]);
	writeFileSync(input, "console.log('release 6');\n".repeat(40));
	new StrokepackCli(exe, { keyFile: key }, { signKey }).pack(input, packed, {
		release: 6,
	});
	new StrokepackCli(exe, { keyFile: key }, { signKey: sign65 }).pack(
		input,
		packed65,
		{ release: 6 },
	);
	const bytes = Buffer.from(
		new ByteStrokeCodec().decode(readFileSync(packed, "utf8")),
	);
	const sigStart = bytes.length - ED25519_SIG - ML_DSA_87_SIG;
	const message = bytes.subarray(0, sigStart);
	const pqSig = bytes.subarray(sigStart + ED25519_SIG);
	const device = (verify: string) =>
		new StrokepackCli(exe, { keyFile: key }, { verifyKey: verify });

	test("sign-keygen --ml-dsa-87 makes ML-DSA-87 key files", () => {
		expect(gen.stderr.toString()).toContain('"scheme":"ed25519+ml-dsa-87"');
		const priv = fields(signKey);
		const pub = fields(verifyKey);
		expect([priv.label, priv.pq.length, pub.label, pub.pq.length]).toEqual([
			"ml-dsa-87",
			32,
			"ml-dsa-87",
			2592,
		]);
	});

	test("Bun derives the same ML-DSA-87 public key from the seed", () => {
		const pq = createPrivateKey({
			key: Buffer.concat([fromHex(PKCS8_SEED_87), fields(signKey).pq]),
			format: "der",
			type: "pkcs8",
		});
		const raw = Buffer.from(
			createPublicKey(pq).export({ format: "der", type: "spki" }),
		);
		expect(raw.subarray(0, SPKI_87.length / 2).toString("hex")).toBe(SPKI_87);
		expect(raw.subarray(-2592).equals(fields(verifyKey).pq)).toBe(true);
	});

	test("the pack header flags SIGNED | HYBRID | ML-DSA-87", () => {
		expect((bytes[4] as number) & 0xe0).toBe(0xe0);
	});

	test.skipIf(node === null)(
		"OpenSSL (Node) verifies the ML-DSA-87 half, bound to its context",
		() => {
			const pk = fields(verifyKey).pq;
			const v = (m: Buffer, ctx: string) =>
				nodeVerifiesMlDsa(pk, m, pqSig, ctx, SPKI_87);
			expect(v(message, CONTEXT)).toBe(true);
			expect(v(message, "other")).toBe(false);
			const changed = Buffer.from(message);
			changed[20] = (changed[20] as number) ^ 1;
			expect(v(changed, CONTEXT)).toBe(false);
		},
	);

	test("an ML-DSA-87 device verifies and reports the scheme", () => {
		const r = device(verifyKey).unpackToBytes(packed, 1 << 20);
		expect([r.signature, r.signatureScheme, r.release]).toEqual([
			"verified",
			"ed25519+ml-dsa-87",
			6,
		]);
	});

	test("levels never stand in for each other", () => {
		// ML-DSA-87 device, ML-DSA-65 pack: a downgrade.
		expect(code(() => device(verifyKey).unpackToBytes(packed65, 1 << 20))).toBe(
			"signature_failed",
		);
		// ML-DSA-65 device, ML-DSA-87 pack: its ML-DSA half can't be checked.
		expect(code(() => device(verify65).unpackToBytes(packed, 1 << 20))).toBe(
			"signature_failed",
		);
	});

	test("clearing the ML-DSA-87 flag is refused", () => {
		const cleared = Buffer.from(bytes);
		cleared[4] = (cleared[4] as number) & ~0x80;
		const path = join(dir, "cleared.spk");
		writeFileSync(path, new ByteStrokeCodec().encode(cleared));
		for (const v of [verifyKey, verify65]) {
			expect(code(() => device(v).unpackToBytes(path, 1 << 20))).not.toBe(
				"passed",
			);
		}
	});

	test("cleanup", () => {
		rmSync(dir, { recursive: true, force: true });
	});
});

describe("schemeAccepted", () => {
	const all: SignatureScheme[] = [
		"ed25519",
		"ed25519+ml-dsa-65",
		"ed25519+ml-dsa-87",
		"ml-dsa-87",
		"none",
	];
	test("a post-quantum key takes only its own scheme", () => {
		for (const key of all)
			for (const signed of all) {
				const pq = key !== "ed25519" && key !== "none";
				const want = pq
					? signed === key
					: key === "ed25519"
						? signed !== "ml-dsa-87"
						: true;
				expect(schemeAccepted(key, signed)).toBe(want);
			}
	});
	test("pure ML-DSA-87 keys take only pure signatures", () => {
		expect(schemeAccepted("ml-dsa-87", "ml-dsa-87")).toBe(true);
		expect(schemeAccepted("ml-dsa-87", "ed25519+ml-dsa-87")).toBe(false);
		expect(schemeAccepted("ml-dsa-87", "ed25519")).toBe(false);
		expect(schemeAccepted("ml-dsa-87", "none")).toBe(false);
		expect(schemeAccepted("ed25519+ml-dsa-87", "ml-dsa-87")).toBe(false);
		expect(schemeAccepted("ed25519", "ml-dsa-87")).toBe(false);
	});
	test("reads pure ML-DSA-87 from the log", () => {
		const line = `${JSON.stringify({ msg: "unpacked", signature_scheme: "ml-dsa-87", verify_key_scheme: "ml-dsa-87" })}\n`;
		expect(signatureSchemesFromLog(line)).toEqual({
			pack: "ml-dsa-87",
			key: "ml-dsa-87",
		});
	});
	test("reads ML-DSA-87 from the log", () => {
		const line = `${JSON.stringify({ msg: "unpacked", signature_scheme: "ed25519+ml-dsa-87", verify_key_scheme: "ed25519+ml-dsa-87" })}\n`;
		expect(signatureSchemesFromLog(line)).toEqual({
			pack: "ed25519+ml-dsa-87",
			key: "ed25519+ml-dsa-87",
		});
	});
});

describe.skipIf(!existsSync(exe))("pure ML-DSA-87 signing (no Ed25519)", () => {
	const dir = mkdtempSync(join(tmpdir(), "pure87-sign-"));
	const key = join(dir, "app.key");
	const signKey = join(dir, "pure.sign");
	const verifyKey = join(dir, "pure.pub");
	const sign87 = join(dir, "hy87.sign");
	const verify87 = join(dir, "hy87.pub");
	const input = join(dir, "app.js");
	const packed = join(dir, "pure.spk");
	const packed87 = join(dir, "hy87.spk");
	Bun.spawnSync([exe, "keygen", key]);
	const gen = Bun.spawnSync([
		exe,
		"sign-keygen",
		signKey,
		verifyKey,
		"--pure-ml-dsa-87",
	]);
	Bun.spawnSync([exe, "sign-keygen", sign87, verify87, "--ml-dsa-87"]);
	writeFileSync(input, "console.log('release 7');\n".repeat(40));
	new StrokepackCli(exe, { keyFile: key }, { signKey }).pack(input, packed, {
		release: 7,
	});
	new StrokepackCli(exe, { keyFile: key }, { signKey: sign87 }).pack(
		input,
		packed87,
		{ release: 7 },
	);
	const bytes = Buffer.from(
		new ByteStrokeCodec().decode(readFileSync(packed, "utf8")),
	);
	const sigStart = bytes.length - ML_DSA_87_SIG;
	const message = bytes.subarray(0, sigStart);
	const sig = bytes.subarray(sigStart);
	const pub = () => {
		const lines = readFileSync(verifyKey, "utf8").trimEnd().split("\n");
		return {
			header: lines[0],
			pq: fromHex((lines[1] ?? "").replace(/^ml-dsa-87 /, "")),
			count: lines.length,
		};
	};
	const device = (verify: string) =>
		new StrokepackCli(exe, { keyFile: key }, { verifyKey: verify });

	test("sign-keygen --pure-ml-dsa-87 writes a two-line key file", () => {
		expect(gen.stderr.toString()).toContain('"scheme":"ml-dsa-87"');
		const p = pub();
		expect([p.header, p.count, p.pq.length]).toEqual([
			"strokepack pq-verify-key v1",
			2,
			2592,
		]);
		expect(readFileSync(verifyKey, "utf8")).not.toContain("ed25519");
	});

	test("the pack header flags SIGNED | ML-DSA-87, without HYBRID", () => {
		expect((bytes[4] as number) & 0xe0).toBe(0xa0);
	});

	test.skipIf(node === null)(
		"OpenSSL (Node) verifies the whole signature, bound to its context",
		() => {
			const v = (m: Buffer, ctx: string) =>
				nodeVerifiesMlDsa(pub().pq, m, sig, ctx, SPKI_87);
			expect(v(message, CONTEXT)).toBe(true);
			expect(v(message, "strokepack/manifest/v1")).toBe(false);
			const changed = Buffer.from(message);
			changed[4] = (changed[4] as number) | 0x40; // claim hybrid
			expect(v(changed, CONTEXT)).toBe(false);
		},
	);

	test("a pure device verifies and reports the scheme", () => {
		const r = device(verifyKey).unpackToBytes(packed, 1 << 20);
		expect([r.signature, r.signatureScheme, r.release]).toEqual([
			"verified",
			"ml-dsa-87",
			7,
		]);
	});

	test("pure and hybrid never stand in for each other", () => {
		expect(code(() => device(verifyKey).unpackToBytes(packed87, 1 << 20))).toBe(
			"signature_failed",
		);
		expect(code(() => device(verify87).unpackToBytes(packed, 1 << 20))).toBe(
			"signature_failed",
		);
	});

	test("cleanup", () => {
		rmSync(dir, { recursive: true, force: true });
	});
});
