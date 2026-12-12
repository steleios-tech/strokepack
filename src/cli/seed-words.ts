import { join } from "node:path";
import { connect } from "../infra/db.ts";
import { Logger } from "../infra/logger.ts";
import { parseWordListConfig } from "../infra/wordlistConfig.ts";
import { PgWordRepository } from "../repositories/WordRepository.ts";
import { parseWordList, verifySha256 } from "../services/WordListParser.ts";
import { WordSeedService } from "../services/WordSeedService.ts";

const CONFIG_DIR = join(import.meta.dir, "../../config");
const logger = new Logger("cli.seed-words");
let sql: ReturnType<typeof connect> | undefined;
try {
	const config = parseWordListConfig(
		await Bun.file(join(CONFIG_DIR, "wordlist.json")).json(),
	);
	const file = Bun.file(config.filePath);
	if (!(await file.exists())) {
		throw new Error(
			"word list not found in data/; download it from the source URL in config/wordlist.json",
		);
	}
	const bytes = await file.bytes();
	verifySha256(bytes, config.sha256);
	const list = parseWordList(
		new TextDecoder("utf-8", { fatal: true }).decode(bytes),
	);
	logger.info("word list loaded", {
		words: list.words.length,
		skippedTooLong: list.skippedTooLong,
		duplicates: list.duplicates,
	});

	sql = connect();
	await new WordSeedService(
		new PgWordRepository(sql),
		logger.child("word-seed"),
	).seed({
		languageConfig: await Bun.file(join(CONFIG_DIR, "languages.json")).json(),
		languageCode: config.language,
		words: list.words,
		batchSize: 1_000,
	});
} catch (error) {
	logger.error("word seed failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
} finally {
	await sql?.close();
}
