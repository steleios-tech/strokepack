import {
	copyFileSync,
	existsSync,
	mkdirSync,
	readFileSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

/** Resolves a relative output path inside outDir; refuses absolute paths and ".." escapes. */
function inside(outDir: string, rel: string): string {
	if (rel === "" || isAbsolute(rel))
		throw new Error(`output path must be relative: ${rel}`);
	const full = resolve(outDir, rel);
	const back = relative(resolve(outDir), full);
	if (back === "" || back.startsWith("..") || isAbsolute(back))
		throw new Error(`output path escapes the site folder: ${rel}`);
	return full;
}

export interface ClientBundle {
	/** Entry script, absolute path. */
	entry: string;
	/** Output path relative to the site's output folder. */
	out: string;
	/** Third-party license files to ship next to the bundle: [from (absolute), to (relative)]. */
	licenses: [string, string][];
	/** Comment kept at the top of the minified file (license notice). */
	banner: string;
	/** Refuse bundles bigger than this, in bytes. */
	maxBytes: number;
}

/**
 * Bundles browser scripts with Bun's own bundler: tree-shaken, minified, one
 * same-origin ES module per entry, so the CSP can stay script-src 'self'.
 */
export class ClientBundler {
	async bundle(outDir: string, b: ClientBundle): Promise<number> {
		if (!existsSync(b.entry))
			throw new Error(`bundle entry missing: ${b.entry}`);
		if (!Number.isInteger(b.maxBytes) || b.maxBytes <= 0)
			throw new Error("maxBytes must be a positive integer");
		const target = inside(outDir, b.out);
		const licenses = b.licenses.map(
			([from, to]) => [from, inside(outDir, to)] as const,
		);
		const result = await Bun.build({
			entrypoints: [b.entry],
			target: "browser",
			format: "esm",
			minify: true,
			sourcemap: "none",
			banner: b.banner,
		});
		if (!result.success) {
			throw new Error(
				`bundle failed: ${result.logs.map((l) => String(l)).join("; ")}`,
			);
		}
		const [artifact] = result.outputs;
		if (!artifact || result.outputs.length !== 1)
			throw new Error("bundle must produce exactly one file");
		const code = await artifact.text();
		const bytes = new TextEncoder().encode(code).length;
		if (bytes > b.maxBytes)
			throw new Error(`bundle is ${bytes} bytes, over the ${b.maxBytes} limit`);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target, code);
		for (const [from, dest] of licenses) {
			if (!existsSync(from) || !statSync(from).isFile())
				throw new Error(`license file missing: ${from}`);
			mkdirSync(dirname(dest), { recursive: true });
			copyFileSync(from, dest);
		}
		return bytes;
	}
}

/** The installed version of a package, read from its package.json. */
export function packageVersion(repoRoot: string, name: string): string {
	// Only plain or scoped npm names: no path segments that could leave node_modules.
	if (!/^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name))
		throw new Error(`invalid package name: ${name}`);
	const pkg = JSON.parse(
		readFileSync(join(repoRoot, "node_modules", name, "package.json"), "utf8"),
	) as { version?: unknown };
	if (typeof pkg.version !== "string")
		throw new Error(`no version for ${name}`);
	return pkg.version;
}
