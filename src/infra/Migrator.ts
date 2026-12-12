import { readdir } from "node:fs/promises";
import { join } from "node:path";
import type { SQL } from "bun";
import type { Logger } from "./logger.ts";

const MIGRATION_FILE = /^\d{3}_[a-z0-9_]+\.sql$/;

/** Returns migration files not yet applied, in order. Rejects unexpected file names. */
export function pendingMigrations(
	files: readonly string[],
	applied: ReadonlySet<string>,
): string[] {
	const sql = files.filter((f) => f.endsWith(".sql"));
	const invalid = sql.filter((f) => !MIGRATION_FILE.test(f));
	if (invalid.length > 0) {
		throw new Error(`invalid migration file names: ${invalid.join(", ")}`);
	}
	return [...sql].sort().filter((f) => !applied.has(f));
}

/** Applies SQL migrations from a directory, each in its own transaction. */
export class Migrator {
	constructor(
		private readonly sql: SQL,
		private readonly directory: string,
		private readonly logger: Logger,
	) {}

	async run(): Promise<string[]> {
		await this.sql`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name       text PRIMARY KEY,
        applied_at timestamptz NOT NULL DEFAULT now()
      )`;
		const rows: { name: string }[] = await this
			.sql`SELECT name FROM schema_migrations`;
		const pending = pendingMigrations(
			await readdir(this.directory),
			new Set(rows.map((r) => r.name)),
		);

		for (const name of pending) {
			const script = await Bun.file(join(this.directory, name)).text();
			await this.sql.begin(async (tx) => {
				await tx.unsafe(script);
				await tx`INSERT INTO schema_migrations (name) VALUES (${name})`;
			});
			this.logger.info("migration applied", { migration: name });
		}
		if (pending.length === 0) {
			this.logger.info("no pending migrations");
		}
		return pending;
	}
}
