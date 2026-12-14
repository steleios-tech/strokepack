import { afterAll, describe, expect, test } from "bun:test";
import {
	existsSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	renameSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EXIT, UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	MAX_SLOT_ATTEMPTS,
	type SlotStatus,
	StrokepackCli,
	slotStatusFromJson,
	validAttempts,
} from "../../src/strokepack/Strokepack.ts";

/**
 * A/B install through the TypeScript wrapper and the real strokepack binary:
 * provision, trial, commit, fallback when the starts run out, abort, and
 * the refusals (below the floor, replay, tampering), each of which must leave
 * the device's files exactly as they were. Throwaway keys in a temp folder.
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

const app = (r: number) =>
	new TextEncoder().encode(
		`#!/bin/sh\necho release ${r}\n${"x".repeat(100 * r)}\n`,
	);

describe("validAttempts", () => {
	test.each([1, 2, 3, MAX_SLOT_ATTEMPTS])("%p is accepted", (n) => {
		expect(validAttempts(n)).toBe(n);
	});
	test.each([0, -1, 11, 255, 1.5, Number.NaN, Infinity, "3", null, undefined])(
		"%p is refused",
		(n) => {
			expect(() => validAttempts(n)).toThrow();
		},
	);
});

describe("slotStatusFromJson", () => {
	const hash = "0".repeat(96);
	const empty = {
		status: "empty",
		release: 0,
		manifest_version: 0,
		pack_sha384: hash,
	};
	const installed = (release: number) => ({
		status: "installed",
		release,
		manifest_version: release,
		pack_sha384: "ab".repeat(48),
	});
	const record = (over: Record<string, unknown> = {}) =>
		JSON.stringify({
			format: 1,
			generation: 4,
			committed: "a",
			floor: 1,
			trial: { slot: "b", attempts_left: 2, attempts_used: 1 },
			slots: { a: installed(1), b: installed(2) },
			...over,
		});

	test("reads a valid record", () => {
		const s: SlotStatus = slotStatusFromJson(record());
		expect(s).toEqual({
			generation: 4,
			committed: "a",
			floor: 1,
			trial: { slot: "b", attemptsLeft: 2, attemptsUsed: 1 },
			slots: {
				a: {
					status: "installed",
					release: 1,
					manifestVersion: 1,
					packSha384: "ab".repeat(48),
				},
				b: {
					status: "installed",
					release: 2,
					manifestVersion: 2,
					packSha384: "ab".repeat(48),
				},
			},
		});
	});

	test("reads a fresh device", () => {
		const s = slotStatusFromJson(
			record({
				generation: 0,
				committed: null,
				floor: 0,
				trial: null,
				slots: { a: empty, b: empty },
			}),
		);
		expect(s.committed).toBeNull();
		expect(s.trial).toBeNull();
	});

	test.each([
		["not JSON", "{"],
		["an array", "[]"],
		["null", "null"],
		["format 2", record({ format: 2 })],
		["an extra field", record({ extra: 1 })],
		["a missing field", JSON.stringify({ format: 1 })],
		["slot c", record({ committed: "c" })],
		["a negative floor", record({ floor: -1 })],
		["a string floor", record({ floor: "1" })],
		["a fractional generation", record({ generation: 1.5 })],
		["a floor without a committed slot", record({ committed: null })],
		["a committed slot without a floor", record({ floor: 0 })],
		[
			"a trial on the committed slot",
			record({ trial: { slot: "a", attempts_left: 1, attempts_used: 0 } }),
		],
		[
			"too many attempts",
			record({ trial: { slot: "b", attempts_left: 11, attempts_used: 0 } }),
		],
		[
			"an extra trial field",
			record({
				trial: { slot: "b", attempts_left: 1, attempts_used: 0, x: 1 },
			}),
		],
		[
			"an unknown status",
			record({
				slots: { a: installed(1), b: { ...installed(2), status: "ok" } },
			}),
		],
		[
			"a short hash",
			record({
				slots: { a: installed(1), b: { ...installed(2), pack_sha384: "ab" } },
			}),
		],
		[
			"an upper-case hash",
			record({
				slots: {
					a: installed(1),
					b: { ...installed(2), pack_sha384: "AB".repeat(48) },
				},
			}),
		],
		[
			"the plain data hash",
			record({
				slots: { a: installed(1), b: { ...installed(2), plain_sha384: hash } },
			}),
		],
		["a third slot", record({ slots: { a: empty, b: empty, c: empty } })],
	])("refuses %s", (_, text) => {
		expect(() => slotStatusFromJson(text)).toThrow();
	});
});

describe.skipIf(!existsSync(exe))("A/B install (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "slots-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const at = (n: string) => join(dir, n);
	const secret = { keyFile: at("app.key") };
	Bun.spawnSync([exe, "keygen", secret.keyFile]);
	Bun.spawnSync([exe, "keygen", at("other.key")]);
	Bun.spawnSync([exe, "sign-keygen", at("pub.sign"), at("pub.pub")]);

	const builder = new StrokepackCli(exe, secret, { signKey: at("pub.sign") });
	const device = new StrokepackCli(exe, secret, { verifyKey: at("pub.pub") });
	const slots = at("slots");
	const state = at("device.state");
	for (let r = 1; r <= 4; r++) {
		writeFileSync(at(`app${r}.bin`), app(r));
		builder.pack(at(`app${r}.bin`), at(`app${r}.spk`), { release: r });
	}
	const manifest = (version: number, pack: string) => {
		const file = at(`m${version}.spm`);
		builder.manifest(file, [{ name: "app", pack: at(pack) }], {
			manifestVersion: version,
			expiresInSeconds: 3600,
		});
		return file;
	};
	const install = (pack: string, m: string, attempts?: number) =>
		device.slotInstall(at(pack), {
			slots,
			manifest: m,
			name: "app",
			state,
			...(attempts === undefined ? {} : { attempts }),
		});
	const start = () => device.slotStart(slots, 1 << 20);
	const text = (b: Uint8Array) => new TextDecoder().decode(b);

	/** Every device file, byte for byte (the lock file is always empty). */
	const snapshot = () => {
		const out: Record<string, string> = {};
		const walk = (d: string) => {
			if (!existsSync(d)) return;
			for (const n of readdirSync(d)) {
				const p = join(d, n);
				if (statSync(p).isDirectory()) walk(p);
				else if (n !== "slots.lock") {
					out[p] = Buffer.from(readFileSync(p)).toString("hex");
				}
			}
		};
		walk(slots);
		if (existsSync(state)) out[state] = readFileSync(state).toString("hex");
		return out;
	};
	const refusedUnchanged = (fn: () => unknown, expected: string) => {
		const before = snapshot();
		expect(code(fn)).toBe(expected);
		expect(snapshot()).toEqual(before);
	};

	test("a fresh device has nothing to run", () => {
		const s = device.slotStatus(slots);
		expect(s.committed).toBeNull();
		expect(s.generation).toBe(0);
		expect(code(start)).toBe("no_valid_slot");
		expect(EXIT.no_valid_slot).toBe(19);
	});

	test("provision: install, start, commit release 1", () => {
		const m1 = manifest(1, "app1.spk");
		const inst = install("app1.spk", m1);
		expect(inst).toMatchObject({ slot: "a", release: 1, attempts: 3 });
		// Commit before any start is refused, and changes nothing.
		refusedUnchanged(() => device.slotCommit(slots), "auth_failed");
		const s = start();
		expect(s).toMatchObject({ slot: "a", trial: true, release: 1 });
		expect(text(s.data)).toBe(text(app(1)));
		expect(device.slotCommit(slots)).toEqual({ slot: "a", floor: 1 });
	});

	test("release 2 runs as a trial in slot b and is committed", () => {
		expect(install("app2.spk", manifest(2, "app2.spk"), 2).slot).toBe("b");
		expect(device.slotStatus(slots).trial).toEqual({
			slot: "b",
			attemptsLeft: 2,
			attemptsUsed: 0,
		});
		expect(text(start().data)).toBe(text(app(2)));
		expect(device.slotCommit(slots)).toEqual({ slot: "b", floor: 2 });
	});

	test("a trial that uses up its starts falls back by itself", () => {
		install("app3.spk", manifest(3, "app3.spk"), 2);
		expect(start()).toMatchObject({ slot: "a", trial: true, release: 3 });
		expect(start()).toMatchObject({ slot: "a", trial: true, release: 3 });
		expect(start()).toMatchObject({ slot: "b", trial: false, release: 2 });
		const s = device.slotStatus(slots);
		expect(s.trial).toBeNull();
		expect(s.slots.a.status).toBe("failed");
		expect(s.floor).toBe(2);
	});

	test("abort after a failed health check", () => {
		install("app4.spk", manifest(4, "app4.spk"));
		expect(start().release).toBe(4);
		expect(device.slotAbort(slots)).toEqual({ slot: "a", floor: 2 });
		expect(start()).toMatchObject({ slot: "b", trial: false, release: 2 });
		refusedUnchanged(() => device.slotAbort(slots), "auth_failed");
		refusedUnchanged(() => device.slotCommit(slots), "auth_failed");
	});

	test("refusals change nothing", () => {
		// A newer manifest listing a release below the floor.
		refusedUnchanged(
			() => install("app1.spk", manifest(5, "app1.spk")),
			"rollback_refused",
		);
		// A replayed older manifest.
		refusedUnchanged(
			() => install("app2.spk", at("m2.spm")),
			"rollback_refused",
		);
		// A pack the manifest doesn't list.
		refusedUnchanged(
			() => install("app3.spk", at("m4.spm")),
			"signature_failed",
		);
		// The wrong key: the record doesn't verify.
		const thief = new StrokepackCli(exe, { keyFile: at("other.key") });
		refusedUnchanged(() => thief.slotStatus(slots), "auth_failed");
		refusedUnchanged(() => thief.slotStart(slots, 1 << 20), "auth_failed");
		// A passphrase can't hold slots; checked before strokepack runs.
		const pass = new StrokepackCli(exe, {
			passphrase: "correct horse battery",
		});
		refusedUnchanged(() => pass.slotStatus(slots), "key_missing");
		// A verify key and a trusted root together, or neither.
		refusedUnchanged(
			() =>
				new StrokepackCli(exe, secret).slotInstall(at("app4.spk"), {
					slots,
					manifest: at("m4.spm"),
					name: "app",
					state,
				}),
			"signature_failed",
		);
		// Bad arguments never reach strokepack.
		for (const bad of ["", "-x", "a\0b"]) {
			expect(() => device.slotStatus(bad)).toThrow();
		}
		expect(() =>
			device.slotInstall(at("app4.spk"), {
				slots,
				manifest: at("m4.spm"),
				name: "app",
				state,
				attempts: 11,
			}),
		).toThrow();
	});

	test("a changed trial pack falls back; a changed committed pack runs nothing", () => {
		install("app3.spk", manifest(6, "app3.spk"));
		const trialPack = join(slots, "a", "pack.bin");
		const b = readFileSync(trialPack);
		b[b.length - 5] = (b[b.length - 5] ?? 0) ^ 1;
		writeFileSync(trialPack, b);
		expect(start()).toMatchObject({ slot: "b", trial: false, release: 2 });
		expect(device.slotStatus(slots).slots.a.status).toBe("failed");

		const committedPack = join(slots, "b", "pack.bin");
		const good = readFileSync(committedPack);
		const bad = Buffer.from(good);
		bad[10] = (bad[10] ?? 0) ^ 1;
		writeFileSync(committedPack, bad);
		expect(code(start)).toBe("no_valid_slot");
		writeFileSync(committedPack, good);
		expect(start().release).toBe(2);
	});

	test("a changed record or a deleted record is refused", () => {
		const record = join(slots, "slots.record");
		const good = readFileSync(record);
		const bad = Buffer.from(good);
		bad[20] = (bad[20] ?? 0) ^ 1;
		writeFileSync(record, bad);
		refusedUnchanged(start, "auth_failed");
		refusedUnchanged(() => device.slotStatus(slots), "auth_failed");
		renameSync(record, at("record.bak"));
		refusedUnchanged(start, "auth_failed");
		renameSync(at("record.bak"), record);
		writeFileSync(record, good);
		expect(start().release).toBe(2);
	});

	test("the device recovers with a normal update", () => {
		install("app4.spk", manifest(7, "app4.spk"), 1);
		expect(start()).toMatchObject({ trial: true, release: 4 });
		expect(device.slotCommit(slots)).toEqual({ slot: "a", floor: 4 });
		expect(start()).toMatchObject({ slot: "a", trial: false, release: 4 });
	});
});

/**
 * strokepack enforces the hash suite and the signature scheme itself; the
 * wrapper checks its report as well. A fake strokepack that prints a forged
 * "slot installed" line (and exits 0) must be refused, as it is for
 * unpackWithManifest.
 */
describe("slotInstall checks strokepack's report", () => {
	const dir = mkdtempSync(join(tmpdir(), "slots-report-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const win = process.platform === "win32";
	const fake = join(dir, win ? "fake.cmd" : "fake");
	writeFileSync(
		fake,
		win
			? '@echo off\r\ntype "%~dp0log.txt" 1>&2\r\n'
			: '#!/bin/sh\ncat "$(dirname "$0")/log.txt" >&2\n',
		{ mode: 0o755 },
	);
	const line = (over: Record<string, unknown>) =>
		JSON.stringify({
			msg: "slot installed",
			slot: "b",
			attempts: 3,
			committed: "a",
			floor: 1,
			generation: 4,
			hash: "sha384",
			release: 2,
			signature: "verified",
			signature_scheme: "ml-dsa-87",
			verify_key_scheme: "ml-dsa-87",
			name: "app",
			manifest_version: 2,
			binding: "none",
			profile: "dev",
			...over,
		});
	const install = (over: Record<string, unknown>, minHash?: "sha256") => {
		writeFileSync(join(dir, "log.txt"), `${line(over)}\n`);
		const cli = new StrokepackCli(
			fake,
			{ keyFile: join(dir, "pack.key") },
			{ verifyKey: join(dir, "verify.pub") },
		);
		return code(() =>
			cli.slotInstall(join(dir, "app.spk"), {
				slots: join(dir, "slots"),
				manifest: join(dir, "m.spm"),
				name: "app",
				state: join(dir, "state"),
				...(minHash === undefined ? {} : { minHash }),
			}),
		);
	};

	test("an honest report passes", () => {
		expect(install({})).toBe("passed");
	});

	test("a SHA-256 report under the default floor is refused", () => {
		expect(install({ hash: "sha256" })).toBe("auth_failed");
	});

	test("a SHA-256 report is accepted when minHash lowers the floor", () => {
		expect(install({ hash: "sha256" }, "sha256")).toBe("passed");
	});

	test.each([
		[{ hash: undefined }],
		[{ hash: "md5" }],
		[{ signature_scheme: undefined }],
		[{ verify_key_scheme: "rsa" }],
	])("a missing or unknown field fails closed: %p", (over) => {
		expect(install(over)).toStartWith("untyped:");
	});

	test.each([
		["ed25519", "ml-dsa-87"],
		["ed25519+ml-dsa-65", "ml-dsa-87"],
		["ml-dsa-87", "ed25519+ml-dsa-87"],
		["none", "ed25519+ml-dsa-65"],
	])("a %p signature under a %p key is refused", (signed, key) => {
		expect(install({ signature_scheme: signed, verify_key_scheme: key })).toBe(
			"signature_failed",
		);
	});

	test("an unverified signature or another name is refused", () => {
		expect(install({ signature: "unchecked" })).toBe("signature_failed");
		expect(install({ name: "other" })).toBe("signature_failed");
	});

	test("a wrong binding report is refused", () => {
		expect(install({ binding: "device_key" })).toBe("auth_failed");
	});
});
