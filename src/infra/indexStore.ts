import { open, rename, rm } from "node:fs/promises";
import { ValidationError } from "../domain/validation.ts";
import {
	IndexCipher,
	MAX_KEY_FILE_BYTES,
	parseKeyFile,
} from "../services/donut/IndexCipher.ts";
import { MAX_FILE_BYTES } from "../services/donut/SealedIndex.ts";

/** Names the key file. The key itself is never taken from the command line. */
export const KEY_VARIABLE = "INDEX_KEY_FILE";

async function readLimited(
	path: string,
	limit: number,
	what: string,
): Promise<Uint8Array> {
	const file = Bun.file(path);
	if (!(await file.exists())) throw new ValidationError(`${what} not found`);
	if (file.size > limit) throw new ValidationError(`${what} is too large`);
	return file.bytes();
}

export async function cipherFromEnv(
	env: Record<string, string | undefined> = process.env,
): Promise<IndexCipher> {
	const path = env[KEY_VARIABLE];
	if (!path) {
		throw new ValidationError(
			`set ${KEY_VARIABLE} to a key file (64 hex characters)`,
		);
	}
	const key = parseKeyFile(
		await readLimited(path, MAX_KEY_FILE_BYTES, "key file"),
	);
	const cipher = new IndexCipher(key);
	key.fill(0);
	return cipher;
}

function checkPath(path: string): string {
	if (!path.endsWith(".sfi") || path.includes("\0")) {
		throw new ValidationError("index files must end in .sfi");
	}
	return path;
}

export function readIndexFile(path: string): Promise<Uint8Array> {
	return readLimited(checkPath(path), MAX_FILE_BYTES, "index file");
}

/**
 * Writes to a new file beside the target, flushes it to disk and renames it
 * into place, so a crash leaves the old file or the new one, never half.
 */
export async function writeIndexFile(
	path: string,
	bytes: Uint8Array,
): Promise<void> {
	const temporary = `${checkPath(path)}.tmp-${crypto.randomUUID()}`;
	try {
		const file = await open(temporary, "wx", 0o600);
		try {
			await file.writeFile(bytes);
			await file.sync();
		} finally {
			await file.close();
		}
		await rename(temporary, path);
	} catch (error) {
		await rm(temporary, { force: true });
		throw error;
	}
}
