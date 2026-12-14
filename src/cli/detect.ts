import { join } from "node:path";
import { ValidationError } from "../domain/validation.ts";
import { LanguageSphereService } from "../services/LanguageSphereService.ts";
import { VectorDecoder } from "../services/VectorDecoder.ts";
import { WordEmbeddingService } from "../services/WordEmbeddingService.ts";

// Usage: bun run detect <word> <language>   embed, then read the language back
//        bun run detect --vector <file.json> read a 936-number JSON array
const MAX_VECTOR_FILE_BYTES = 1_000_000;
const args = process.argv.slice(2);
if (args.length === 0 || args[0] === "--help" || args[0] === "-h") {
	process.stderr.write(
		"usage: bun run detect <word> <language>\n" +
			"       bun run detect --vector <file.json>   (a 936-number JSON array)\n",
	);
	process.exit(2);
}
try {
	const planes = new LanguageSphereService().build(
		await Bun.file(join(import.meta.dir, "../../config/languages.json")).json(),
	);
	let vector: unknown;
	if (args[0] === "--vector") {
		const path = args[1] ?? "";
		if (!path.endsWith(".json")) {
			throw new ValidationError("--vector needs a .json file");
		}
		const file = Bun.file(path);
		if (!(await file.exists()) || file.size > MAX_VECTOR_FILE_BYTES) {
			throw new ValidationError("vector file is missing or larger than 1 MB");
		}
		vector = await file.json();
	} else {
		const [word = "", language = ""] = args;
		vector = new WordEmbeddingService(planes, language).embed(word).embedding;
		process.stdout.write(
			`embedded ${JSON.stringify(word)} on the ${language} plane\n`,
		);
	}
	const decoded = new VectorDecoder(planes).decode(vector);
	process.stdout.write(
		`text: ${decoded.text}\nlanguage: ${decoded.language ?? "(none: no letters)"}\n`,
	);
	for (const s of decoded.slots) {
		const deg = ((s.planeAngle * 180) / Math.PI).toFixed(1);
		process.stdout.write(
			`  ${s.char}\t${s.strokes}\tplane ${s.plane} (${s.kind}, slope ${deg}°)\n`,
		);
	}
} catch (error) {
	process.stderr.write(
		`${error instanceof Error ? error.message : String(error)}\n`,
	);
	process.exitCode = 1;
}
