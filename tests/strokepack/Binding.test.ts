import { afterAll, describe, expect, test } from "bun:test";
import {
	cpSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	bindingMode,
	type DeviceBinding,
	StrokepackCli,
	validBinding,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Device binding through the TypeScript wrapper and the real strokepack
 * binary: a device key per device, a counter file, `seal()`, and the
 * refusals (another device's files, an older copy of a device's own files,
 * a run without the binding). Throwaway keys in a temp folder.
 */
const repo = join(import.meta.dir, "..", "..");
const exe = StrokepackCli.defaultExe(repo);
const absolute = process.platform === "win32" ? "C:\\h\\c.cmd" : "/h/c";

const code = (fn: () => unknown): string => {
	try {
		fn();
		return "passed";
	} catch (e) {
		return e instanceof UpdateError ? e.code : `untyped: ${e}`;
	}
};

describe("validBinding", () => {
	test.each<[string, DeviceBinding]>([
		["a device key", { deviceKey: "dev.key" }],
		["a counter file", { deviceKey: "dev.key", counter: "dev.counter" }],
		["a counter helper", { deviceKey: "dev.key", counterHelper: absolute }],
		["a hardware key", { deviceKeyHelper: absolute }],
		[
			"a hardware key and a counter file",
			{ deviceKeyHelper: absolute, counter: "dev.counter" },
		],
		[
			"profile dev with a counter file",
			{ deviceKey: "k", counter: "c", profile: "dev" },
		],
		[
			"profile keyfile: a key file and a counter helper",
			{ deviceKey: "k", counterHelper: absolute, profile: "keyfile" },
		],
		[
			"profile keyfile met by hardware",
			{
				deviceKeyHelper: absolute,
				counterHelper: absolute,
				profile: "keyfile",
			},
		],
		[
			"profile hardware: both helpers",
			{
				deviceKeyHelper: absolute,
				counterHelper: absolute,
				profile: "hardware",
			},
		],
	])("accepts %s", (_, b) => {
		expect(validBinding(b)).toEqual(b);
	});

	test.each<[string, unknown]>([
		["null", null],
		["a string", "dev.key"],
		["no device key", {}],
		["only a counter", { counter: "c" }],
		["both key kinds", { deviceKey: "k", deviceKeyHelper: absolute }],
		["a relative hardware key helper", { deviceKeyHelper: "key.sh" }],
		["an empty hardware key helper", { deviceKeyHelper: "" }],
		["an empty device key", { deviceKey: "" }],
		["a device key like an option", { deviceKey: "--counter" }],
		["a NUL in the device key", { deviceKey: "a\0b" }],
		["a null device key", { deviceKey: null }],
		["an empty counter", { deviceKey: "k", counter: "" }],
		["a counter like an option", { deviceKey: "k", counter: "-c" }],
		[
			"both counter kinds",
			{ deviceKey: "k", counter: "c", counterHelper: absolute },
		],
		["a relative helper", { deviceKey: "k", counterHelper: "helper.sh" }],
		["a dot-relative helper", { deviceKey: "k", counterHelper: "./h" }],
		["an unknown option", { deviceKey: "k", counterFile: "c" }],
		["an unknown profile", { deviceKey: "k", profile: "prod" }],
		["a profile in capitals", { deviceKey: "k", profile: "Hardware" }],
		["a null profile", { deviceKey: "k", profile: null }],
		[
			"profile keyfile with a counter file",
			{ deviceKey: "k", counter: "c", profile: "keyfile" },
		],
		[
			"profile keyfile without a counter",
			{ deviceKey: "k", profile: "keyfile" },
		],
		[
			"profile hardware with a key file",
			{ deviceKey: "k", counterHelper: absolute, profile: "hardware" },
		],
		[
			"profile hardware without a counter helper",
			{ deviceKeyHelper: absolute, counter: "c", profile: "hardware" },
		],
	])("refuses %s", (_, b) => {
		expect(() => validBinding(b)).toThrow();
	});

	test("the constructor checks the binding", () => {
		expect(
			() =>
				new StrokepackCli(exe, { keyFile: "k" }, {}, {
					deviceKey: "",
				} as DeviceBinding),
		).toThrow();
	});

	test("bindingMode names what strokepack reports", () => {
		expect(bindingMode(undefined)).toBe("none");
		expect(bindingMode({ deviceKey: "k" })).toBe("device_key");
		expect(bindingMode({ deviceKey: "k", counter: "c" })).toBe(
			"device_key+file",
		);
		expect(bindingMode({ deviceKey: "k", counterHelper: absolute })).toBe(
			"device_key+helper",
		);
		expect(bindingMode({ deviceKeyHelper: absolute })).toBe("hardware_key");
		expect(bindingMode({ deviceKeyHelper: absolute, counter: "c" })).toBe(
			"hardware_key+file",
		);
		expect(
			bindingMode({ deviceKeyHelper: absolute, counterHelper: absolute }),
		).toBe("hardware_key+helper");
	});
});

describe.skipIf(!existsSync(exe))("device binding (strokepack)", () => {
	const dir = mkdtempSync(join(tmpdir(), "binding-"));
	afterAll(() => rmSync(dir, { recursive: true, force: true }));
	const at = (n: string) => join(dir, n);
	const secret = { keyFile: at("app.key") };
	Bun.spawnSync([exe, "keygen", secret.keyFile]);
	Bun.spawnSync([exe, "sign-keygen", at("pub.sign"), at("pub.pub")]);
	const builder = new StrokepackCli(exe, secret, { signKey: at("pub.sign") });
	for (let r = 1; r <= 3; r++) {
		writeFileSync(at(`app${r}.bin`), `release ${r}\n${"z".repeat(80 * r)}\n`);
		builder.pack(at(`app${r}.bin`), at(`app${r}.spk`), { release: r });
		builder.manifest(
			at(`m${r}.spm`),
			[{ name: "app", pack: at(`app${r}.spk`) }],
			{
				manifestVersion: r,
				expiresInSeconds: 3600,
			},
		);
	}

	/** One device: its folder, key and counter, and a bound wrapper. */
	const device = (n: number) => {
		const home = at(`dev${n}`);
		mkdirSync(home, { recursive: true });
		const key = join(home, "device.key");
		if (!existsSync(key)) Bun.spawnSync([exe, "keygen", key]);
		const binding = { deviceKey: key, counter: join(home, "device.counter") };
		const cli = new StrokepackCli(
			exe,
			secret,
			{ verifyKey: at("pub.pub") },
			binding,
		);
		const slots = join(home, "slots");
		const state = join(home, "device.state");
		const update = (r: number) => {
			const i = cli.slotInstall(at(`app${r}.spk`), {
				slots,
				manifest: at(`m${r}.spm`),
				name: "app",
				state,
			});
			expect(i.release).toBe(r);
			const s = cli.slotStart(slots, 1 << 20);
			expect(s.trial).toBe(true);
			cli.slotCommit(slots);
			expect(cli.slotStatus(slots).floor).toBe(r);
		};
		/** The update files (not the key or counter), to copy around. */
		const files = () => ({
			state: readFileSync(state),
			slots: (() => {
				const copy = join(dir, `snap-${n}-${Math.random()}`);
				cpSync(slots, copy, { recursive: true });
				return copy;
			})(),
		});
		const restore = (f: { state: Buffer; slots: string }) => {
			writeFileSync(state, f.state);
			rmSync(slots, { recursive: true, force: true });
			cpSync(f.slots, slots, { recursive: true });
		};
		return { n, home, cli, binding, slots, state, update, files, restore };
	};
	const fleet = [0, 1, 2].map(device);

	test("seal provisions every device, then updates run bound", () => {
		for (const d of fleet) {
			const r = d.cli.seal({ state: d.state, slots: d.slots });
			expect(r).toEqual({
				binding: "device_key+file",
				profile: "dev",
				counterCreated: true,
				counterResealed: false,
				state: { result: "created", generation: 1 },
				slots: { result: "created", generation: 1 },
			});
			const again = d.cli.seal({ state: d.state });
			expect(again.counterCreated).toBe(false);
			d.update(1);
			d.update(2);
			expect(d.cli.slotVerify(d.slots).clean).toBe(true);
		}
	});

	test("unpackWithManifest runs bound and checks the reported binding", () => {
		const d = fleet[2] as ReturnType<typeof device>;
		const u = d.cli.unpackWithManifest(at("app3.spk"), 1 << 20, {
			manifest: at("m3.spm"),
			name: "app",
			state: d.state,
		});
		expect(u.release).toBe(3);
		const again = d.cli.seal({ state: d.state });
		expect(again.state?.result).toBe("already sealed");
	});

	test("another device's files are refused, and nothing changes", () => {
		const [d0, d1] = fleet as [
			ReturnType<typeof device>,
			ReturnType<typeof device>,
		];
		const own = d1.files();
		d1.restore(d0.files());
		const before = readFileSync(d1.state);
		expect(code(() => d1.cli.slotStatus(d1.slots))).toBe("auth_failed");
		expect(
			code(() =>
				d1.cli.slotInstall(at("app3.spk"), {
					slots: d1.slots,
					manifest: at("m3.spm"),
					name: "app",
					state: d1.state,
				}),
			),
		).toBe("auth_failed");
		expect(readFileSync(d1.state)).toEqual(before);
		d1.restore(own);
		expect(d1.cli.slotVerify(d1.slots).clean).toBe(true);
	});

	test("an older copy of a device's own files is refused", () => {
		const d = fleet[0] as ReturnType<typeof device>;
		const old = d.files();
		d.update(3);
		const now = d.files();
		d.restore(old);
		expect(code(() => d.cli.slotStatus(d.slots))).toBe("rollback_refused");
		expect(code(() => d.cli.slotStart(d.slots, 1 << 20))).toBe(
			"rollback_refused",
		);
		d.restore(now);
		expect(d.cli.slotStatus(d.slots).floor).toBe(3);
	});

	test("a run without the binding is refused; an inherited key is ignored", () => {
		const d = fleet[1] as ReturnType<typeof device>;
		const unbound = new StrokepackCli(exe, secret, {
			verifyKey: at("pub.pub"),
		});
		const saved = process.env.STROKEPACK_DEVICE_KEY;
		process.env.STROKEPACK_DEVICE_KEY = d.binding.deviceKey;
		try {
			expect(code(() => unbound.slotStatus(d.slots))).toBe("auth_failed");
			expect(
				code(() =>
					unbound.unpackWithManifest(at("app3.spk"), 1 << 20, {
						manifest: at("m3.spm"),
						name: "app",
						state: d.state,
					}),
				),
			).toBe("auth_failed");
		} finally {
			if (saved === undefined) delete process.env.STROKEPACK_DEVICE_KEY;
			else process.env.STROKEPACK_DEVICE_KEY = saved;
		}
	});

	test("seal needs a binding, something to seal, and a key file for slots", () => {
		const unbound = new StrokepackCli(exe, secret);
		expect(code(() => unbound.seal({ state: at("x.state") }))).toBe(
			"key_missing",
		);
		const d = fleet[0] as ReturnType<typeof device>;
		expect(() => d.cli.seal({})).toThrow("state file, a slots folder");
		const pass = new StrokepackCli(
			exe,
			{ passphrase: "correct horse battery" },
			{},
			d.binding,
		);
		expect(code(() => pass.seal({ slots: d.slots }))).toBe("key_missing");
		// The device key must not be the pack key.
		const same = new StrokepackCli(
			exe,
			secret,
			{},
			{ deviceKey: secret.keyFile },
		);
		expect(code(() => same.seal({ state: at("y.state") }))).toBe("key_missing");
	});

	test("a key-file device moves to a hardware key with seal", () => {
		const d = fleet[2] as ReturnType<typeof device>;
		const helper = writeHardwareHelper(d.home, 0x42);
		const hw = new StrokepackCli(
			exe,
			secret,
			{ verifyKey: at("pub.pub") },
			{ deviceKeyHelper: helper, counter: d.binding.counter },
		);
		expect(() => d.cli.seal({ state: d.state, fromDeviceKey: "k" })).toThrow(
			"hardware",
		);
		const r = hw.seal({
			state: d.state,
			slots: d.slots,
			fromDeviceKey: d.binding.deviceKey,
		});
		expect(r.binding).toBe("hardware_key+file");
		expect(r.state?.result).toBe("resealed");
		expect(r.slots?.result).toBe("resealed");
		expect(r.counterResealed).toBe(true);
		// The hardware key runs the device; the old key file opens nothing.
		expect(hw.slotVerify(d.slots).clean).toBe(true);
		expect(code(() => d.cli.slotStatus(d.slots))).toBe("auth_failed");
	}, 60_000); // each stand-in hardware call starts PowerShell on Windows

	test("a keyfile-profile device refuses weaker runs and the image floor holds", () => {
		const home = at("kf");
		mkdirSync(home, { recursive: true });
		const key = join(home, "device.key");
		Bun.spawnSync([exe, "keygen", key]);
		const counterHelper = writeCounterHelper(home);
		const slots = join(home, "slots");
		const state = join(home, "device.state");
		const verify = { verifyKey: at("pub.pub") };
		const strict = new StrokepackCli(exe, secret, verify, {
			deviceKey: key,
			counterHelper,
			profile: "keyfile",
		});
		const r = strict.seal({ state, slots });
		expect(r.profile).toBe("keyfile");
		expect(r.state?.result).toBe("created");
		// Later runs need not repeat the profile: the files carry it.
		const plain = new StrokepackCli(exe, secret, verify, {
			deviceKey: key,
			counterHelper,
		});
		const i = plain.slotInstall(at("app1.spk"), {
			slots,
			manifest: at("m1.spm"),
			name: "app",
			state,
		});
		expect(i.release).toBe(1);
		// The same key with a counter file: refused, files untouched.
		const before = readFileSync(state);
		const weak = new StrokepackCli(exe, secret, verify, {
			deviceKey: key,
			counter: join(home, "device.counter"),
		});
		expect(code(() => weak.slotStatus(slots))).toBe("key_missing");
		expect(readFileSync(state)).toEqual(before);
		// The device image's floor reaches strokepack through the wrapper.
		const saved = process.env.STROKEPACK_PROFILE;
		process.env.STROKEPACK_PROFILE = "hardware";
		try {
			expect(code(() => plain.slotStatus(slots))).toBe("key_missing");
		} finally {
			if (saved === undefined) delete process.env.STROKEPACK_PROFILE;
			else process.env.STROKEPACK_PROFILE = saved;
		}
		expect(plain.slotStatus(slots).generation).toBeGreaterThan(0);
	}, 60_000);
});

/**
 * A stand-in for a hardware counter in `dir`, keeping its values in files
 * next to it. Returns its absolute path.
 */
function writeCounterHelper(dir: string): string {
	if (process.platform === "win32") {
		const p = join(dir, "counter.cmd");
		writeFileSync(
			p,
			'@echo off\r\nsetlocal\r\nset "f=%~dp0counter-%2.txt"\r\nif not exist "%f%" (>"%f%" echo 0)\r\nset /p v=<"%f%"\r\nif not "%1"=="advance" goto out\r\nif %3 LEQ %v% goto out\r\n>"%f%" echo %3\r\nset v=%3\r\n:out\r\necho %v%\r\n',
		);
		return p;
	}
	const p = join(dir, "counter.sh");
	writeFileSync(
		p,
		'#!/bin/sh\nf="$(dirname "$0")/counter-$2.txt"\n[ -f "$f" ] || echo 0 > "$f"\nv=$(cat "$f")\nif [ "$1" = advance ] && [ "$3" -gt "$v" ]; then echo "$3" > "$f"; v=$3; fi\necho "$v"\n',
		{ mode: 0o700 },
	);
	return p;
}

/**
 * A stand-in for a hardware key in `dir`: a helper holding a key of 32
 * `fill` bytes that prints the HMAC-SHA-384 of its stdin (OpenSSL on Unix,
 * .NET through PowerShell on Windows). Returns its absolute path.
 */
function writeHardwareHelper(dir: string, fill: number): string {
	const hex = fill.toString(16).padStart(2, "0");
	if (process.platform === "win32") {
		const bytes = Array(32).fill(`0x${hex}`).join(",");
		writeFileSync(
			join(dir, "hwkey.ps1"),
			[
				"param([string]$op, [string]$purpose)",
				"if ($op -ne 'hmac-sha384') { exit 2 }",
				"$ms = New-Object System.IO.MemoryStream",
				"[Console]::OpenStandardInput().CopyTo($ms)",
				`$h = New-Object System.Security.Cryptography.HMACSHA384 -ArgumentList (,[byte[]](${bytes}))`,
				"$t = $h.ComputeHash($ms.ToArray())",
				"[Console]::Out.Write((($t | ForEach-Object { $_.ToString('x2') }) -join '') + \"`n\")",
				"",
			].join("\n"),
		);
		const p = join(dir, "hwkey.cmd");
		writeFileSync(
			p,
			'@powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0hwkey.ps1" %*\r\n',
		);
		return p;
	}
	const p = join(dir, "hwkey.sh");
	writeFileSync(
		p,
		`#!/bin/sh\n[ "$1" = hmac-sha384 ] || exit 2\nopenssl dgst -sha384 -mac HMAC -macopt hexkey:${hex.repeat(32)} -r | cut -d' ' -f1\n`,
		{ mode: 0o700 },
	);
	return p;
}
