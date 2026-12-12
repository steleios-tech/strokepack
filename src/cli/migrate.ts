import { join } from "node:path";
import { connect } from "../infra/db.ts";
import { Logger } from "../infra/logger.ts";
import { Migrator } from "../infra/Migrator.ts";

const logger = new Logger("cli.migrate");
let sql: ReturnType<typeof connect> | undefined;
try {
	sql = connect();
	await new Migrator(
		sql,
		join(import.meta.dir, "../../migrations"),
		logger.child("migrator"),
	).run();
} catch (error) {
	logger.error("migration failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
} finally {
	await sql?.close();
}
