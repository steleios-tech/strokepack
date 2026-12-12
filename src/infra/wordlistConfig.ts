import { basename, join } from "node:path";
import { ValidationError } from "../domain/validation.ts";

export const DATA_DIR = join(import.meta.dir, "../../data");

export interface WordListConfig {
	readonly language: string;
	readonly filePath: string;
	readonly sha256: string;
}

/** Validates config/wordlist.json; the file must be a plain name inside data/. */
export function parseWordListConfig(
	input: unknown,
	dataDir = DATA_DIR,
): WordListConfig {
	if (typeof input !== "object" || input === null || Array.isArray(input)) {
		throw new ValidationError("wordlist config must be an object");
	}
	const { language, file, sha256 } = input as Record<string, unknown>;
	if (typeof language !== "string" || !/^[a-z]{2,3}$/.test(language)) {
		throw new ValidationError(
			"wordlist language must be 2-3 lowercase letters",
		);
	}
	if (
		typeof file !== "string" ||
		!/^[A-Za-z0-9_.-]{1,100}$/.test(file) ||
		file !== basename(file) ||
		file.startsWith(".")
	) {
		throw new ValidationError(
			"wordlist file must be a plain file name inside data/",
		);
	}
	if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) {
		throw new ValidationError(
			"wordlist sha256 must be 64 lowercase hex characters",
		);
	}
	return { language, filePath: join(dataDir, file), sha256 };
}
