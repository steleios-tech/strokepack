import { ValidationError } from "../domain/validation.ts";
import {
	DonutWordIndex,
	MAX_INDEX_WORDS,
	MAX_RESULTS as RESULT_LIMIT,
} from "../services/donut/DonutWordIndex.ts";
import {
	IndexCipher,
	parseKeyFile as parseKey,
	SUITES,
} from "../services/donut/IndexCipher.ts";
import {
	MAX_FILE_BYTES as SEALED_LIMIT,
	SealedIndex,
} from "../services/donut/SealedIndex.ts";
import { TableCoordinates } from "../services/donut/TableCoordinates.ts";
import { MAX_WORD_LENGTH as LENGTH_LIMIT } from "../services/WordEmbeddingService.ts";

/**
 * The public API of the npm package `strokepack-sfi`. Its type declarations
 * are made from this file alone, so nothing here may expose an internal type.
 */

/** Most results one search can return. */
export const MAX_RESULTS: number = RESULT_LIMIT;
/** Most words in one index. */
export const MAX_WORDS: number = MAX_INDEX_WORDS;
/** Longest word and query, in characters. */
export const MAX_WORD_LENGTH: number = LENGTH_LIMIT;
/** Check a file's size against this before reading it into memory. */
export const MAX_FILE_BYTES: number = SEALED_LIMIT;

/** Every refusal in this package. It never contains the key. */
export const SfiError: new (message?: string) => Error = ValidationError;

/** The hash of the keys and the tag. Both use AES-256. */
export type Suite = "sha384" | "sha512";

export interface Entry {
	readonly word: string;
	/** A language code such as "en". */
	readonly language: string;
}

export interface Match extends Entry {
	/** 1 for the same writing, lower the less alike. */
	readonly cosine: number;
}

export interface TypedMatch extends Entry {
	/** Letters missing, extra or wrong, or two neighbours swapped. */
	readonly mistakes: number;
}

export interface SealedInfo {
	/** For example "aes-256-ctr-sha384". */
	readonly suite: string;
	readonly words: number;
	readonly trits: number;
	readonly bytes: number;
}

const coordinates = new TableCoordinates();
const inner = new WeakMap<WordIndex, DonutWordIndex>();
const MADE = Symbol("made by build or openIndex");

function innerOf(index: WordIndex): DonutWordIndex {
	const found = inner.get(index);
	if (!found) throw new ValidationError("not a word index");
	return found;
}

function bytesOf(data: Uint8Array, what: string): Uint8Array {
	if (!(data instanceof Uint8Array)) {
		throw new ValidationError(`${what} must be a Uint8Array`);
	}
	return data;
}

/** A searchable set of words, made by `WordIndex.build` or `openIndex`. */
export class WordIndex {
	/** @internal */
	constructor(made: symbol, index: DonutWordIndex) {
		if (made !== MADE) {
			throw new ValidationError("use WordIndex.build or openIndex");
		}
		inner.set(this, index);
	}

	/** Builds an index from words, each with its language code. */
	static build(
		words: Iterable<readonly [word: string, language: string]>,
	): WordIndex {
		const index = DonutWordIndex.build(coordinates, entriesOf(words));
		return new WordIndex(MADE, index.hilbertOrdered());
	}

	/** How many words the index holds. */
	get size(): number {
		return innerOf(this).size;
	}

	/** The words written most like this one, best first. */
	search(word: string, language = "en", limit = 10): Match[] {
		return innerOf(this).search({ word, language }, limit);
	}

	/** The words a person most likely meant when typing this one, best first. */
	searchTyped(word: string, language = "en", limit = 10): TypedMatch[] {
		return innerOf(this).searchTyped({ word, language }, limit);
	}
}

function* entriesOf(
	words: Iterable<readonly [word: string, language: string]>,
): Generator<Entry> {
	if (typeof words?.[Symbol.iterator] !== "function") {
		throw new ValidationError("words must be a list of [word, language]");
	}
	for (const pair of words) {
		if (!Array.isArray(pair) || pair.length !== 2) {
			throw new ValidationError("each word must be [word, language]");
		}
		yield { word: pair[0], language: pair[1] };
	}
}

/** Reads a key file's bytes: 64 hex characters, then at most one line ending. */
export function parseKeyFile(bytes: Uint8Array): Uint8Array {
	return parseKey(bytesOf(bytes, "key file"));
}

/** Encrypts an index. Every call uses a new random nonce. */
export function sealIndex(
	index: WordIndex,
	key: Uint8Array,
	suite: Suite = "sha384",
): Uint8Array {
	const chosen = SUITES.find((s) => s.hash === suite);
	if (!chosen) throw new ValidationError("suite must be sha384 or sha512");
	return sealed(key).seal(innerOf(index), chosen);
}

/** Checks a file with the key and, only if it is genuine, decrypts it. */
export function openIndex(file: Uint8Array, key: Uint8Array): WordIndex {
	return new WordIndex(MADE, sealed(key).open(bytesOf(file, "index file")));
}

/** What anyone can read without the key. Nothing here is verified. */
export function info(file: Uint8Array): SealedInfo {
	const found = SealedIndex.info(bytesOf(file, "index file"));
	return { ...found, suite: found.suite.name };
}

function sealed(key: Uint8Array): SealedIndex {
	return new SealedIndex(new IndexCipher(bytesOf(key, "key")), coordinates);
}
