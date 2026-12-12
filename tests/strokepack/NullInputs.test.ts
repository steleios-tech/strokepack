import { describe, expect, test } from "bun:test";
import {
	manifestFromLog,
	manifestWrittenFromLog,
	releaseFromLog,
	StrokepackCli,
	signatureFromLog,
	signatureSchemesFromLog,
	trustFromLog,
	trustRootSpecText,
	validMinimum,
	validPackName,
	validPath,
	validRelease,
	validStartTime,
	validStatePath,
} from "../../src/strokepack/Strokepack.ts";

/**
 * Null, undefined and empty inputs to the strokepack wrapper. TypeScript's
 * types forbid them, but JavaScript callers (and JSON) can still pass them:
 * each must fail with a validation error before strokepack runs, never reach
 * it as the text "null", and never be read as "nothing to check".
 */
const NULL = null as unknown as string;
const UNDEFINED = undefined as unknown as string;
const nullish = [NULL, UNDEFINED, ""];

/** The binary is never run: every call here must fail before spawning. */
const cli = new StrokepackCli(
	"strokepack-must-not-run",
	{ keyFile: "k" },
	{ signKey: "s.sign", verifyKey: "v.pub" },
);
const trustCli = new StrokepackCli("strokepack-must-not-run", {
	keyFile: "k",
});
/** Throws a validation error, not "executable not found" (it ran). */
const refusedBeforeRunning = (fn: () => unknown) => {
	let message = "passed";
	try {
		fn();
	} catch (e) {
		message = (e as Error).message;
	}
	expect(message).not.toBe("passed");
	expect(message).not.toContain("not found");
	expect(message).not.toContain("strokepack-must-not-run");
	expect(message).not.toMatch(/is not an object|undefined is not/);
};

describe("validators refuse null, undefined and empty", () => {
	test("paths", () => {
		for (const bad of nullish) {
			expect(() => validPath(bad)).toThrow("empty or missing");
			expect(() => validStatePath(bad)).toThrow("invalid device state path");
		}
		for (const bad of ["a\0b", "-", "--force", "-x"]) {
			expect(() => validPath(bad)).toThrow("invalid path");
		}
		expect(() => validPath(0 as unknown as string)).toThrow("empty or missing");
		expect(validPath("a.spk")).toBe("a.spk");
	});

	test("optional minimums: undefined and 0 are none, null is refused", () => {
		expect(validMinimum(undefined, "m")).toBe(0);
		expect(validMinimum(0, "m")).toBe(0);
		expect(validMinimum(7, "m")).toBe(7);
		for (const bad of [null, Number.NaN, -1, 1.5, "3", Infinity]) {
			expect(() => validMinimum(bad, "m")).toThrow("whole number");
		}
	});

	test("pack names, releases and start times", () => {
		for (const bad of nullish) {
			expect(() => validPackName(bad)).toThrow("invalid pack name");
			expect(() => validStartTime(bad)).toThrow("invalid start time");
		}
		expect(() => validPackName("\0")).toThrow("invalid pack name");
		expect(() => validPackName("null")).not.toThrow(); // the word is a name
		for (const bad of [null, undefined, Number.NaN, 0, -1, 1.5]) {
			expect(() => validRelease(bad as unknown as number)).toThrow();
		}
	});

	test("trust root specs", () => {
		const ok = {
			version: 1,
			expiresInSeconds: 60,
			threshold: 1,
			rootKeys: ["a.pub"],
			roles: [{ name: "r", keys: ["p.pub"], prefixes: ["x/"] }],
		};
		const role = ok.roles[0];
		for (const bad of [
			null,
			undefined,
			{ ...ok, rootKeys: null },
			{ ...ok, roles: null },
			{ ...ok, rootKeys: [NULL] },
			{ ...ok, rootKeys: [""] },
			{ ...ok, roles: [null] },
			{ ...ok, roles: [{ ...role, name: NULL }] },
			{ ...ok, roles: [{ ...role, keys: null }] },
			{ ...ok, roles: [{ ...role, keys: [NULL] }] },
			{ ...ok, roles: [{ ...role, prefixes: null }] },
			{ ...ok, roles: [{ ...role, prefixes: [NULL] }] },
			{ ...ok, version: null },
			{ ...ok, threshold: null },
			{ ...ok, expiresInSeconds: null },
		]) {
			expect(() => trustRootSpecText(bad as never)).toThrow();
			refusedBeforeRunning(() => trustRootSpecText(bad as never));
		}
	});
});

describe("log parsers fail closed on null", () => {
	test("non-text logs", () => {
		for (const bad of [NULL, UNDEFINED]) {
			expect(() => manifestFromLog(bad)).toThrow("not text");
			expect(() => manifestWrittenFromLog(bad)).toThrow("not text");
			expect(() => trustFromLog(bad)).toThrow("not text");
			expect(() => signatureFromLog(bad)).toThrow("not text");
			expect(() => signatureSchemesFromLog(bad)).toThrow("not text");
			expect(() => releaseFromLog(bad)).toThrow("not text");
		}
	});

	test("empty logs and JSON null are not reports", () => {
		for (const log of ["", "\n", "null\n", "[]\n", "{}\n"]) {
			expect(() => manifestFromLog(log)).toThrow();
			expect(() => manifestWrittenFromLog(log)).toThrow();
			expect(() => releaseFromLog(log)).toThrow();
			expect(trustFromLog(log)).toBeUndefined(); // no unpacked line
		}
		const unpacked = (o: object) =>
			`${JSON.stringify({ msg: "unpacked", ...o })}\n`;
		for (const nullFields of [
			{ name: null, manifest_version: null, manifest_expires: null },
			{ authenticated_by: null },
		]) {
			expect(() =>
				manifestFromLog(
					unpacked({ authenticated_by: "manifest", ...nullFields }),
				),
			).toThrow();
		}
		expect(() => releaseFromLog(unpacked({ release: null }))).toThrow();
		expect(() =>
			trustFromLog(unpacked({ trust_root_version: null, role: null })),
		).toThrow("malformed");
		expect(() =>
			trustFromLog(unpacked({ trust_root_version: 1, role: null })),
		).toThrow("malformed");
		expect(() =>
			manifestWrittenFromLog(
				`${JSON.stringify({ msg: "manifest written", entries: null, manifest_version: null, expires: null })}\n`,
			),
		).toThrow("written manifest");
	});
});

describe("wrapper methods refuse null before running strokepack", () => {
	const okManifest = { manifestVersion: 1, expiresInSeconds: 60 };
	const okUnpack = { manifest: "m.spm", name: "a", state: "d.state" };

	test("pack, convert and unpack", () => {
		for (const bad of nullish) {
			refusedBeforeRunning(() => cli.pack(bad, "out"));
			refusedBeforeRunning(() => cli.pack("in", bad));

			refusedBeforeRunning(() => cli.convert(bad, "out", false));
			refusedBeforeRunning(() => cli.convert("in", bad, false));
			refusedBeforeRunning(() => cli.unpackToBytes(bad, 1));
		}
		// Optional fields: undefined means "not given", but null and "" are
		// refused, never read as "no base".
		for (const bad of [NULL, ""]) {
			refusedBeforeRunning(() => cli.pack("in", "out", { base: bad }));
			refusedBeforeRunning(() => cli.unpackToBytes("in", 1, { base: bad }));
		}
		refusedBeforeRunning(() =>
			cli.pack("in", "out", { release: null as unknown as number }),
		);
	});

	test("manifests", () => {
		for (const bad of nullish) {
			refusedBeforeRunning(() =>
				cli.manifest(bad, [{ name: "a", pack: "a.spk" }], okManifest),
			);
			refusedBeforeRunning(() =>
				cli.manifest("m", [{ name: bad, pack: "a.spk" }], okManifest),
			);
			refusedBeforeRunning(() =>
				cli.manifest("m", [{ name: "a", pack: bad }], okManifest),
			);
		}
		for (const entries of [null, undefined, [], [null]]) {
			refusedBeforeRunning(() =>
				cli.manifest("m", entries as never, okManifest),
			);
		}
		for (const over of [
			{ manifestVersion: null },
			{ expiresInSeconds: null },
			{ manifestVersion: undefined },
		]) {
			refusedBeforeRunning(() =>
				cli.manifest("m", [{ name: "a", pack: "a.spk" }], {
					...okManifest,
					...over,
				} as never),
			);
		}
	});

	test("unpacking with a manifest", () => {
		for (const bad of nullish) {
			refusedBeforeRunning(() => cli.unpackWithManifest(bad, 1, okUnpack));
			for (const field of ["manifest", "name", "state"] as const) {
				refusedBeforeRunning(() =>
					cli.unpackWithManifest("a.spk", 1, { ...okUnpack, [field]: bad }),
				);
			}
		}
		// A null trust root is not "no trust root": it is refused.
		for (const bad of [NULL, ""]) {
			refusedBeforeRunning(() =>
				trustCli.unpackWithManifest("a.spk", 1, { ...okUnpack, trust: bad }),
			);
		}
		refusedBeforeRunning(() =>
			cli.unpackWithManifest("a.spk", 1, {
				...okUnpack,
				startTime: null as unknown as string,
			}),
		);
		refusedBeforeRunning(() =>
			cli.unpackWithManifest("a.spk", 1, null as never),
		);
		// A null minimum is refused, never read as "no rollback check".
		for (const field of ["minRelease", "minManifestVersion"] as const) {
			for (const bad of [null, Number.NaN, -1, 1.5, "3"]) {
				refusedBeforeRunning(() =>
					cli.unpackWithManifest("a.spk", 1, {
						...okUnpack,
						[field]: bad as unknown as number,
					}),
				);
			}
		}
		for (const bad of [null, Number.NaN, -1, "3"]) {
			refusedBeforeRunning(() =>
				cli.unpackToBytes("a.spk", 1, { minRelease: bad as unknown as number }),
			);
		}
	});

	test("trust roots", () => {
		for (const bad of nullish) {
			refusedBeforeRunning(() => cli.trustRoot(bad, "spec"));
			refusedBeforeRunning(() => cli.trustRoot("out", bad));
			refusedBeforeRunning(() => cli.rootSign(bad, "out"));
			refusedBeforeRunning(() => cli.rootSign("in", bad));
			refusedBeforeRunning(() => cli.trust(bad, ["v2.spt"]));
			refusedBeforeRunning(() => cli.trust("dev.spt", [bad]));
			refusedBeforeRunning(() => cli.trust("dev.spt", ["v2.spt", bad]));
		}
		for (const newer of [null, undefined, []]) {
			refusedBeforeRunning(() => cli.trust("dev.spt", newer as never));
		}
	});
});
