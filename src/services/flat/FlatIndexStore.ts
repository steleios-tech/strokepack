import { rename, rm } from "node:fs/promises";
import { ValidationError } from "../../domain/validation.ts";
import { DEFAULT_SUITE, type SuiteName } from "./CipherSuites.ts";
import type { FlatWordIndex } from "./FlatWordIndex.ts";
import { SealedIndexFile } from "./SealedIndexFile.ts";
import {
	MAX_KEY_FILE_BYTES,
	parseKeyFile,
	SurfaceCipher,
} from "./SurfaceCipher.ts";

/** Largest sealed index read into memory. */
export const MAX_INDEX_FILE_BYTES = 512 * 1024 * 1024;

/**
 * Reads the key from a file named by an environment variable (never argv).
 * The suite only matters for sealing; opening uses the file's own suite.
 */
export async function cipherFromEnv(
	variable = "FLAT_INDEX_KEY_FILE",
	env: Record<string, string | undefined> = process.env,
	suite: SuiteName = DEFAULT_SUITE,
): Promise<SurfaceCipher> {
	const path = env[variable];
	if (!path) {
		throw new ValidationError(
			`set ${variable} to a key file (64 hex characters)`,
		);
	}
	const file = Bun.file(path);
	if (!(await file.exists())) {
		throw new ValidationError(`${variable}: key file not found`);
	}
	if (file.size > MAX_KEY_FILE_BYTES) {
		throw new ValidationError("key file must hold 64 hex characters");
	}
	return new SurfaceCipher(parseKeyFile(await file.bytes()), suite);
}

const checkPath = (path: string): string => {
	if (!/\.sfi$/.test(path) || path.includes("\0")) {
		throw new ValidationError("index files must end in .sfi");
	}
	return path;
};

/** Seals and writes atomically: a crash never leaves half a file. */
export async function writeSealed(
	path: string,
	index: FlatWordIndex,
	language: string,
	cipher: SurfaceCipher,
): Promise<number> {
	const bytes = new SealedIndexFile(cipher).seal(index, language);
	const tmp = `${checkPath(path)}.tmp-${crypto.randomUUID()}`;
	try {
		await Bun.write(tmp, bytes);
		await rename(tmp, path);
	} catch (e) {
		await rm(tmp, { force: true });
		throw e;
	}
	return bytes.length;
}

export async function readSealedBytes(path: string): Promise<Uint8Array> {
	const file = Bun.file(checkPath(path));
	if (!(await file.exists())) throw new ValidationError("index file not found");
	if (file.size > MAX_INDEX_FILE_BYTES) {
		throw new ValidationError("index file is too large");
	}
	return file.bytes();
}
