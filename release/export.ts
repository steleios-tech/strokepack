import { join } from "node:path";
import { RELEASE } from "./manifest.ts";
import {
	ReleaseError,
	ReleaseExporter,
	readDenyList,
} from "./src/ReleaseExporter.ts";

/**
 * Builds the open-source tree: bun run release/export.ts <new-folder-outside-repo>
 * Add names or emails that must never ship to release/deny.local.txt (one per
 * line); that file is git-ignored and never exported.
 */
const log = (level: string, msg: string, extra: Record<string, unknown> = {}) =>
	console.log(
		JSON.stringify({
			time: new Date().toISOString(),
			level,
			module: "release.export",
			msg,
			...extra,
		}),
	);

const outDir = process.argv[2];
if (
	typeof outDir !== "string" ||
	outDir.trim() === "" ||
	outDir.startsWith("-")
) {
	log("error", "usage: bun run release/export.ts <new-folder-outside-repo>");
	process.exit(2);
}
const root = join(import.meta.dir, "..");
try {
	const deny = readDenyList(join(import.meta.dir, "deny.local.txt"));
	const report = new ReleaseExporter(RELEASE, deny).export(root, outDir);
	log("info", "release exported", {
		files: report.files.length,
		bytes: report.bytes,
		deny_terms: deny.length,
	});
} catch (e) {
	if (e instanceof ReleaseError) {
		log("error", "release refused", { findings: e.findings });
	} else {
		log("error", "export failed", {
			error: e instanceof Error ? e.message : String(e),
		});
	}
	process.exit(1);
}
