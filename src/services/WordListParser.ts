import { ValidationError } from "../domain/validation.ts";
import { MAX_WORD_LENGTH } from "./WordEmbeddingService.ts";

export const MAX_WORDS = 1_000_000;
const LIST_WORD = /^[a-z]+$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface ParsedWordList {
	readonly words: string[];
	readonly skippedTooLong: number;
	readonly duplicates: number;
}

/** Fails closed if the file's SHA-256 differs from the pinned value. */
export function verifySha256(bytes: Uint8Array, expected: string): void {
	if (!SHA256_HEX.test(expected)) {
		throw new ValidationError(
			"expected sha256 must be 64 lowercase hex characters",
		);
	}
	const actual = new Bun.CryptoHasher("sha256").update(bytes).digest("hex");
	if (actual !== expected) {
		throw new ValidationError(
			"word list checksum does not match the pinned sha256",
		);
	}
}

/**
 * Parses one lowercase a-z word per line (LF or CRLF). Any other line is an
 * error (the whole list is rejected); words over MAX_WORD_LENGTH are skipped
 * and counted; duplicates are dropped.
 */
export function parseWordList(text: string): ParsedWordList {
	const seen = new Set<string>();
	let skippedTooLong = 0;
	let duplicates = 0;
	const lines = text.split(/\r?\n/);
	lines.forEach((line, index) => {
		if (line === "" && index === lines.length - 1) return; // trailing newline
		if (!LIST_WORD.test(line)) {
			throw new ValidationError(
				`line ${index + 1} is not a lowercase a-z word`,
			);
		}
		if (line.length > MAX_WORD_LENGTH) {
			skippedTooLong++;
		} else if (seen.has(line)) {
			duplicates++;
		} else {
			seen.add(line);
		}
	});
	if (seen.size === 0) {
		throw new ValidationError("word list has no usable words");
	}
	if (seen.size > MAX_WORDS) {
		throw new ValidationError(`word list has more than ${MAX_WORDS} words`);
	}
	return { words: [...seen], skippedTooLong, duplicates };
}
