import { rm } from "node:fs/promises";
import { join } from "node:path";

/**
 * Builds the npm package into `dist/`: plain JavaScript for Node.js and Bun,
 * with no dependencies. Run it with: bun run tools/sfi-v3/typescript/build.ts
 */
const here = import.meta.dir;
const root = join(here, "../../..");
const out = join(here, "dist");

async function bundle(entry: string, name: string, banner?: string) {
	const result = await Bun.build({
		entrypoints: [join(root, entry)],
		outdir: out,
		naming: name,
		target: "node",
		format: "esm",
		...(banner ? { banner } : {}),
	});
	if (!result.success) throw new AggregateError(result.logs, "build failed");
}

await rm(out, { recursive: true, force: true });
await bundle("src/sfi/index.ts", "index.js");
await bundle("src/cli/index.ts", "sfi.js", "#!/usr/bin/env node");

// Only the public file's types: it exposes nothing from the other files.
const types = join(out, "types");
const tsc = Bun.spawnSync(
	[
		process.execPath,
		join(root, "node_modules/typescript/bin/tsc"),
		...["--project", join(here, "tsconfig.json"), "--outDir", types],
	],
	{ stdout: "inherit", stderr: "inherit" },
);
if (tsc.exitCode !== 0) throw new Error("type declarations failed");
const declarations = await Bun.file(join(types, "sfi/index.d.ts")).text();
if (/\bimport\b|\bfrom "/.test(declarations)) {
	throw new Error("the public types must not depend on internal files");
}
await Bun.write(join(out, "index.d.ts"), declarations);
await rm(types, { recursive: true });
