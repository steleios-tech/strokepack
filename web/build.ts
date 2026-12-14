import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

/** Builds web/dist: app.js (bundled TS), styles.css (Tailwind) and index.html. */
const root = import.meta.dir;
const dist = join(root, "dist");

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

const bundle = await Bun.build({
	entrypoints: [join(root, "src", "main.ts")],
	outdir: dist,
	naming: "app.js",
	target: "browser",
	minify: true,
});
if (!bundle.success) {
	for (const log of bundle.logs) console.error(log);
	process.exit(1);
}

const tailwind = Bun.spawnSync(
	[
		"bunx",
		"@tailwindcss/cli",
		"-i",
		join(root, "src", "styles.css"),
		"-o",
		join(dist, "styles.css"),
		"--minify",
	],
	{ stdout: "inherit", stderr: "inherit" },
);
if (tailwind.exitCode !== 0) process.exit(tailwind.exitCode ?? 1);

// Content hashes (SHA-384, the base hash) in the asset URLs: a new build is
// never hidden by a cached old one.
const hashOf = async (file: string) =>
	new Bun.CryptoHasher("sha384")
		.update(await readFile(join(dist, file)))
		.digest("hex")
		.slice(0, 12);
const html = (await readFile(join(root, "index.html"), "utf8"))
	.replace('src="app.js"', `src="app.js?v=${await hashOf("app.js")}"`)
	.replace(
		'href="styles.css"',
		`href="styles.css?v=${await hashOf("styles.css")}"`,
	);
if (!html.includes("app.js?v=") || !html.includes("styles.css?v=")) {
	throw new Error("index.html asset links not found");
}
await writeFile(join(dist, "index.html"), html);
