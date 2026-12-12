import { Database } from "bun:sqlite";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const MIGRATION = /^(\d{3})_[a-z0-9_]+\.sql$/;

/**
 * Opens the SQLite database with safe settings and applies the numbered
 * migrations in order, each in its own transaction, recording each one so it
 * never runs twice. A gap in the numbering or a changed applied migration is
 * refused rather than guessed at.
 */
export function openDatabase(path: string, migrationsDir: string): Database {
	const db = new Database(path, { create: true, strict: true });
	db.exec("PRAGMA journal_mode = WAL");
	db.exec("PRAGMA foreign_keys = ON");
	db.exec("PRAGMA busy_timeout = 5000");
	db.exec("PRAGMA synchronous = NORMAL");
	migrate(db, migrationsDir);
	return db;
}

export function migrate(db: Database, migrationsDir: string): number {
	db.exec(
		"CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL)",
	);
	const files = readdirSync(migrationsDir)
		.filter((f) => f.endsWith(".sql"))
		.sort();
	const applied = new Map(
		db
			.query<{ version: number; sha256: string }, []>(
				"SELECT version, sha256 FROM schema_migrations",
			)
			.all()
			.map((r) => [r.version, r.sha256]),
	);
	let ran = 0;
	files.forEach((file, i) => {
		const m = MIGRATION.exec(file);
		if (!m) throw new Error(`bad migration file name: ${file}`);
		const version = Number(m[1]);
		if (version !== i + 1)
			throw new Error(
				`migrations must be numbered 001, 002, ... without gaps: ${file}`,
			);
		const sql = readFileSync(join(migrationsDir, file), "utf8");
		const sha = new Bun.CryptoHasher("sha256").update(sql).digest("hex");
		const done = applied.get(version);
		if (done !== undefined) {
			if (done !== sha)
				throw new Error(`applied migration ${file} has been changed`);
			return;
		}
		db.transaction(() => {
			db.exec(sql);
			db.query(
				"INSERT INTO schema_migrations (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
			).run(version, file, sha, new Date().toISOString());
		})();
		ran++;
	});
	return ran;
}
