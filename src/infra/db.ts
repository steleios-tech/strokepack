import { SQL } from "bun";
import { validateDatabaseUrl } from "../domain/validation.ts";

/** Opens a connection pool from DATABASE_URL (Bun loads it from .env). */
export function connect(): SQL {
	return new SQL(validateDatabaseUrl(process.env.DATABASE_URL));
}
