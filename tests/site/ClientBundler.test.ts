import { afterEach, describe, expect, test } from "bun:test";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ClientBundler, packageVersion } from "../../site/src/ClientBundler";

const roots: string[] = [];
const scratch = () => {
	const root = mkdtempSync(join(tmpdir(), "bundler-"));
	roots.push(root);
	const entry = join(root, "entry.js");
	writeFileSync(
		entry,
		"const answer = [1, 2, 3].map((n) => n * 2);\nconsole.info(answer);\n",
	);
	const license = join(root, "LICENSE");
	writeFileSync(license, "MIT");
	return { root, entry, license, out: join(root, "dist") };
};
afterEach(() => {
	for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true });
});

describe("ClientBundler", () => {
	const bundler = new ClientBundler();

	test("writes one minified module with the banner and copies licenses", async () => {
		const s = scratch();
		const bytes = await bundler.bundle(s.out, {
			entry: s.entry,
			out: "assets/app.js",
			licenses: [[s.license, "assets/LICENSE.txt"]],
			banner: "/*! notice */",
			maxBytes: 10_000,
		});
		const code = readFileSync(join(s.out, "assets", "app.js"), "utf8");
		expect(bytes).toBe(new TextEncoder().encode(code).length);
		expect(code.startsWith("/*! notice */")).toBe(true);
		expect(readFileSync(join(s.out, "assets", "LICENSE.txt"), "utf8")).toBe(
			"MIT",
		);
	});

	test("a missing entry fails", async () => {
		const s = scratch();
		await expect(
			bundler.bundle(s.out, {
				entry: join(s.root, "nope.js"),
				out: "a.js",
				licenses: [],
				banner: "",
				maxBytes: 1000,
			}),
		).rejects.toThrow("bundle entry missing");
	});

	test("a bundle over the size cap fails and writes nothing", async () => {
		const s = scratch();
		await expect(
			bundler.bundle(s.out, {
				entry: s.entry,
				out: "a.js",
				licenses: [],
				banner: "",
				maxBytes: 5,
			}),
		).rejects.toThrow("over the 5 limit");
		expect(existsSync(join(s.out, "a.js"))).toBe(false);
	});

	test.each([0, -1, 1.5, Number.NaN])(
		"maxBytes %p is refused",
		async (maxBytes) => {
			const s = scratch();
			await expect(
				bundler.bundle(s.out, {
					entry: s.entry,
					out: "a.js",
					licenses: [],
					banner: "",
					maxBytes,
				}),
			).rejects.toThrow("maxBytes");
		},
	);

	test("a missing license file fails", async () => {
		const s = scratch();
		await expect(
			bundler.bundle(s.out, {
				entry: s.entry,
				out: "a.js",
				licenses: [[join(s.root, "missing"), "L.txt"]],
				banner: "",
				maxBytes: 10_000,
			}),
		).rejects.toThrow("license file missing");
	});

	test.each(["../escape.js", "", "a/../../x.js", "."])(
		"output path %p outside the site folder is refused",
		async (out) => {
			const s = scratch();
			await expect(
				bundler.bundle(s.out, {
					entry: s.entry,
					out,
					licenses: [],
					banner: "",
					maxBytes: 10_000,
				}),
			).rejects.toThrow(/output path/);
			expect(existsSync(join(s.root, "escape.js"))).toBe(false);
		},
	);

	test("an absolute output path is refused", async () => {
		const s = scratch();
		await expect(
			bundler.bundle(s.out, {
				entry: s.entry,
				out: join(s.root, "abs.js"),
				licenses: [],
				banner: "",
				maxBytes: 10_000,
			}),
		).rejects.toThrow("must be relative");
	});

	test("a license destination outside the site folder is refused before anything is written", async () => {
		const s = scratch();
		await expect(
			bundler.bundle(s.out, {
				entry: s.entry,
				out: "a.js",
				licenses: [[s.license, "../LICENSE.copy"]],
				banner: "",
				maxBytes: 10_000,
			}),
		).rejects.toThrow("escapes");
		expect(existsSync(join(s.out, "a.js"))).toBe(false);
		expect(existsSync(join(s.root, "LICENSE.copy"))).toBe(false);
	});
});

describe("packageVersion", () => {
	test("reads an installed version", () => {
		const root = mkdtempSync(join(tmpdir(), "pkgver-"));
		roots.push(root);
		mkdirSync(join(root, "node_modules", "@s", "p"), { recursive: true });
		writeFileSync(
			join(root, "node_modules", "@s", "p", "package.json"),
			'{"version":"1.2.3"}',
		);
		expect(packageVersion(root, "@s/p")).toBe("1.2.3");
	});

	test("a package without a string version fails", () => {
		const root = mkdtempSync(join(tmpdir(), "pkgver-"));
		roots.push(root);
		mkdirSync(join(root, "node_modules", "p"), { recursive: true });
		writeFileSync(
			join(root, "node_modules", "p", "package.json"),
			'{"version":3}',
		);
		expect(() => packageVersion(root, "p")).toThrow("no version");
	});

	test.each(["../etc", "a/../../b", "", "UPPER", "/abs", "@s/../x"])(
		"name %p is refused",
		(name) => {
			expect(() => packageVersion("/nowhere", name)).toThrow(
				"invalid package name",
			);
		},
	);
});
