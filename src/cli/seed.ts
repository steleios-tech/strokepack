import { join } from "node:path";
import { connect } from "../infra/db.ts";
import { Logger } from "../infra/logger.ts";
import { PgLanguageSphereRepository } from "../repositories/LanguageSphereRepository.ts";
import { SeedService } from "../services/SeedService.ts";

const logger = new Logger("cli.seed");
const prune = process.argv.includes("--prune");
let sql: ReturnType<typeof connect> | undefined;
try {
	const config: unknown = await Bun.file(
		join(import.meta.dir, "../../config/languages.json"),
	).json();
	sql = connect();
	const service = new SeedService(
		new PgLanguageSphereRepository(sql),
		logger.child("seed"),
	);
	await service.seed(config, { prune });
} catch (error) {
	logger.error("seed failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
} finally {
	await sql?.close();
}
