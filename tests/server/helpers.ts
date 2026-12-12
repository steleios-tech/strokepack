import { Database } from "bun:sqlite";
import { join } from "node:path";
import { migrate } from "../../server/src/db/Db.ts";

export const MIGRATIONS = join(
	import.meta.dir,
	"..",
	"..",
	"server",
	"migrations",
);

/** A fresh in-memory database with every migration applied. */
export function memoryDb(): Database {
	const db = new Database(":memory:", { strict: true });
	migrate(db, MIGRATIONS);
	return db;
}

export const SECRET = new Uint8Array(32).fill(7);
