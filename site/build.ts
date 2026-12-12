import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	HERO,
	IOT_POINTS,
	LIMITS,
	NUMBERS,
	QUICKSTART,
	STEPS,
	STRENGTHS,
	USE_CASES_TEASER,
} from "./content/home.ts";
import {
	DOCS,
	FEEDBACK,
	FOOTER,
	NAV,
	PAGES,
	SEO,
	SITE,
} from "./site.config.ts";
import { ClientBundler, packageVersion } from "./src/ClientBundler.ts";
import { PrismCodeRenderer } from "./src/CodeBlock.ts";
import { HOSTED_HEADERS, renderHeadersFile } from "./src/HostHeaders.ts";
import { BuildError, SiteBuilder } from "./src/SiteBuilder.ts";

/** Builds the static site into site/dist. Usage: bun run site/build.ts */
const log = (level: string, msg: string, extra: Record<string, unknown> = {}) =>
	console.log(
		JSON.stringify({
			time: new Date().toISOString(),
			level,
			module: "site.build",
			msg,
			...extra,
		}),
	);

const repoRoot = join(import.meta.dir, "..");
const outDir = join(import.meta.dir, "dist");
try {
	const report = new SiteBuilder(new PrismCodeRenderer()).build({
		repoRoot,
		outDir,
		assetsDir: join(import.meta.dir, "assets"),
		staticDir: join(import.meta.dir, "static"),
		site: SITE,
		docs: DOCS,
		pages: PAGES,
		nav: NAV,
		footer: FOOTER,
		seo: SEO,
		feedback: FEEDBACK,
		home: {
			hero: HERO,
			strengths: STRENGTHS,
			quickstart: QUICKSTART,
			steps: STEPS,
			iot: IOT_POINTS,
			numbers: NUMBERS,
			useCases: USE_CASES_TEASER,
			limits: LIMITS,
		},
	});
	// The hero animation: our scene plus the parts of Three.js it uses.
	const three = packageVersion(repoRoot, "three");
	const sphereBytes = await new ClientBundler().bundle(outDir, {
		entry: join(import.meta.dir, "client", "sphere.js"),
		out: "assets/sphere.js",
		banner: `/*! strokepack hero (Apache-2.0). Includes three.js ${three}, Copyright 2010-2026 three.js authors, MIT License: see three-LICENSE.txt */`,
		licenses: [
			[
				join(repoRoot, "node_modules", "three", "LICENSE"),
				"assets/three-LICENSE.txt",
			],
		],
		maxBytes: 600 * 1024,
	});
	// Security headers for hosts that read a _headers file (Cloudflare Pages).
	writeFileSync(join(outDir, "_headers"), renderHeadersFile(HOSTED_HEADERS));
	log("info", "site built", {
		pages: report.pages,
		unlinked: report.unlinked.length,
		sphere_js_bytes: sphereBytes,
		three,
	});
	for (const u of report.unlinked)
		log("debug", "link to a non-page file rendered as text", { link: u });
} catch (e) {
	if (e instanceof BuildError) {
		log("error", "site build failed", { problems: e.problems });
	} else {
		log("error", "site build crashed", {
			error: e instanceof Error ? e.message : String(e),
		});
	}
	process.exit(1);
}
