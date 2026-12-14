import { afterAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import type { Digest } from "../agent/Digest.ts";
import { checkDownload, digestFile } from "../agent/Download.ts";

const dir = mkdtempSync(join(tmpdir(), "download-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const file = (name: string, text: string) => {
	const p = join(dir, name);
	writeFileSync(p, text);
	return p;
};
const hex = (alg: string, text: string) =>
	createHash(alg).update(text).digest("hex");
const sha = (text: string): Digest => ({
	alg: "sha384",
	hex: hex("sha384", text),
});
const codeOf = (fn: () => void) => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};

describe("digestFile", () => {
	test("hashes the file's bytes with SHA-384 by default", () => {
		expect(digestFile(file("a.spk", "|/ ||/"))).toEqual(sha("|/ ||/"));
		expect(digestFile(file("empty.spk", ""))).toEqual(sha(""));
	});

	test("SHA-512 on request; nothing weaker", () => {
		expect(digestFile(file("b.spk", "x"), "sha512")).toEqual({
			alg: "sha512",
			hex: hex("sha512", "x"),
		});
		expect(() =>
			digestFile(file("c.spk", "x"), "sha256" as "sha384"),
		).toThrow();
	});
});

describe("checkDownload", () => {
	const pack = file("pack.spk", "|/ ".repeat(500));
	const good = sha("|/ ".repeat(500));

	test("an intact download passes", () => {
		expect(codeOf(() => checkDownload(pack, good))).toBe("passed");
	});

	test("one flipped stroke is download_corrupt, not signature_failed", () => {
		// The demo's damaged download: one stroke changed mid-file. Whether
		// it lands in the ciphertext or the signature, it is caught here.
		const s = "|/ ".repeat(500);
		const i = s.length / 2;
		const flipped = s[i] === "/" ? "|" : "/";
		const bad = file("bad.spk", `${s.slice(0, i)}${flipped}${s.slice(i + 1)}`);
		expect(bad).not.toBe(pack);
		expect(codeOf(() => checkDownload(bad, good))).toBe("download_corrupt");
	});

	test("truncated or extended copies are download_corrupt", () => {
		const s = "|/ ".repeat(500);
		for (const t of [s.slice(0, -1), `${s} `, ""]) {
			expect(codeOf(() => checkDownload(file("t.spk", t), good))).toBe(
				"download_corrupt",
			);
		}
	});

	test("a SHA-512 offer passes", () => {
		const d: Digest = { alg: "sha512", hex: hex("sha512", "|/ ".repeat(500)) };
		expect(codeOf(() => checkDownload(pack, d))).toBe("passed");
		// A device that requires SHA-512 refuses a SHA-384 offer.
		expect(codeOf(() => checkDownload(pack, good, "sha512"))).toBe("internal");
		expect(codeOf(() => checkDownload(pack, d, "sha512"))).toBe("passed");
	});

	test("a malformed, weak or mislabelled offered hash fails closed", () => {
		const s256 = hex("sha256", "|/ ".repeat(500));
		for (const bad of [
			{ ...good, hex: "" },
			{ ...good, hex: good.hex.slice(1) },
			{ ...good, hex: `${good.hex}0` },
			{ ...good, hex: good.hex.toUpperCase() },
			{ ...good, hex: `${good.hex.slice(0, 95)}g` },
			// SHA-256 is refused even when it is right.
			{ alg: "sha256", hex: s256 },
			// A SHA-384 value labelled SHA-512 (or the reverse).
			{ alg: "sha512", hex: good.hex },
			{ alg: "sha384", hex: hex("sha512", "x") },
			{ ...good, extra: 1 },
			{ hex: good.hex },
			null,
			good.hex,
		]) {
			expect(codeOf(() => checkDownload(pack, bad as Digest))).toBe("internal");
		}
	});

	test("a missing pack is io_error", () => {
		expect(codeOf(() => checkDownload(join(dir, "gone.spk"), good))).toBe(
			"io_error",
		);
	});
});
