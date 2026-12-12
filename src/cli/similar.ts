import { join } from "node:path";
import { connect } from "../infra/db.ts";
import { Logger } from "../infra/logger.ts";
import { PgWordRepository } from "../repositories/WordRepository.ts";
import { WordSeedService } from "../services/WordSeedService.ts";

// Usage: bun run similar <word> [limit] [language]
const [word = "", limitArg = "10", language = "en"] = process.argv.slice(2);
const logger = new Logger("cli.similar");
let sql: ReturnType<typeof connect> | undefined;
try {
	sql = connect();
	const results = await new WordSeedService(
		new PgWordRepository(sql),
		logger.child("word-search"),
	).similar(
		await Bun.file(join(import.meta.dir, "../../config/languages.json")).json(),
		language,
		word,
		Number(limitArg),
	);
	for (const r of results) {
		process.stdout.write(`${r.distance.toFixed(4)}  ${r.text}\n`);
	}
} catch (error) {
	logger.error("similar failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
} finally {
	await sql?.close();
}
