import { join } from "node:path";
import { ValidationError } from "../domain/validation.ts";
import { parseWordListConfig } from "../infra/wordlistConfig.ts";
import { LanguageSphereService } from "../services/LanguageSphereService.ts";
import { PathFinder } from "../services/PathFinder.ts";
import { WordEmbeddingService } from "../services/WordEmbeddingService.ts";
import { WordGraph } from "../services/WordGraph.ts";
import { parseWordList, verifySha256 } from "../services/WordListParser.ts";

// Usage: bun run path <from> <to> [maxExpansions]
//        bun run neighbors <word> [limit]
const CONFIG_DIR = join(import.meta.dir, "../../config");
const [mode, a = "", b = "", c] = process.argv.slice(2);
const deg = (rad: number) => `${((rad * 180) / Math.PI).toFixed(2)}°`;
const USAGE =
	"usage: bun run path <from> <to> [maxExpansions]\n" +
	"       bun run neighbors <word> [limit]\n" +
	"       both need the word list in data/ (see docs/library-tools.md)\n";
if (
	(mode !== "path" && mode !== "neighbors") ||
	a === "" ||
	a === "--help" ||
	a === "-h" ||
	(mode === "path" && b === "")
) {
	process.stderr.write(USAGE);
	process.exit(2);
}

try {
	const config = parseWordListConfig(
		await Bun.file(join(CONFIG_DIR, "wordlist.json")).json(),
	);
	const file = Bun.file(config.filePath);
	if (!(await file.exists())) {
		throw new ValidationError("word list not found in data/");
	}
	const bytes = await file.bytes();
	verifySha256(bytes, config.sha256);
	const { words } = parseWordList(
		new TextDecoder("utf-8", { fatal: true }).decode(bytes),
	);
	const planes = new LanguageSphereService().build(
		await Bun.file(join(CONFIG_DIR, "languages.json")).json(),
	);
	const graph = new WordGraph(
		words,
		new WordEmbeddingService(planes, config.language),
	);
	const finder = new PathFinder(graph);

	if (mode === "path") {
		const r = finder.find(a, b, b && c ? Number(c) : undefined);
		process.stdout.write(`${r.path.join(" → ")}\n\n`);
		for (const s of r.steps) {
			process.stdout.write(`  ${s.from} → ${s.to}\t${deg(s.angle)}\n`);
		}
		process.stdout.write(
			`\n${r.steps.length} steps, path ${deg(r.totalAngle)}, direct ${deg(r.directAngle)}, ${r.expanded} words expanded (of ${graph.size})\n`,
		);
	} else if (mode === "neighbors") {
		for (const n of finder.nearest(a, b ? Number(b) : 20)) {
			process.stdout.write(`${deg(n.angle)}\t${n.word}\n`);
		}
	} else {
		throw new ValidationError(
			"usage: path <from> <to> | neighbors <word> [limit]",
		);
	}
} catch (error) {
	process.stderr.write(
		`${error instanceof Error ? error.message : String(error)}\n`,
	);
	process.exitCode = 1;
}
