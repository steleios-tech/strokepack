import { ValidationError } from "../../domain/validation.ts";
import { STROKE_COUNT } from "../TernaryStrokeEncoder.ts";
import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import { type SuiteName, suiteById } from "./CipherSuites.ts";
import { FlatWordIndex, MAX_INDEX_WORDS } from "./FlatWordIndex.ts";
import { MAX_ALPHABET, PlaneAlphabet } from "./PlaneAlphabet.ts";
import { NONCE_BYTES, SurfaceCipher } from "./SurfaceCipher.ts";
import {
	packedBytes,
	packTrits,
	TritReader,
	TritWriter,
	unpackTrits,
} from "./Trits.ts";

/**
 * A sealed flat index: the whole index as one encrypted stroke stream.
 *
 *   "SFI" | version 2 | cipher suite (1) | lang length (1) | lang (2-3 ASCII)
 *   | words u32 BE | trits u32 BE | nonce (12)
 *   | ciphertext: `trits` strokes packed 5 per byte
 *   | tag: HMAC of the suite (SHA-256 32, SHA-384 48 or SHA-512 64 bytes)
 *
 * Plain stroke stream (every field is strokes, all of it encrypted):
 *   alphabet size - 1 (5 trits) | each alphabet code point (13 trits)
 *   | per word: length - 1 (3 trits) | each character's position (5 trits)
 *
 * Only the suite, the language, the word count and the total length are visible; the
 * alphabet, every word and every word length are encrypted. The tag covers
 * the header too, so none of it can be changed.
 */
const MAGIC = [0x53, 0x46, 0x49]; // "SFI"
const VERSION = 2;
/** Fixed bytes before the language: magic, version, suite, lang length. */
const FIXED = 6;
const LANG = /^[a-z]{2,3}$/;
const ALPHABET_SIZE_TRITS = 5;
const LENGTH_TRITS = 3; // 3^3 = 27 >= 24 lengths
const POSITION_TRITS = 5;
/** Upper bound on the stroke stream, checked before any allocation. */
export const MAX_TRITS =
	ALPHABET_SIZE_TRITS +
	MAX_ALPHABET * STROKE_COUNT +
	MAX_INDEX_WORDS * (LENGTH_TRITS + MAX_WORD_LENGTH * POSITION_TRITS);

export interface SealedInfo {
	readonly cipher: SuiteName;
	readonly language: string;
	readonly words: number;
	readonly trits: number;
	readonly bytes: number;
}

const DAMAGED = "wrong key or damaged index file";

export class SealedIndexFile {
	constructor(private readonly cipher: SurfaceCipher) {}

	/** Index -> encrypted file bytes. A fresh random nonce every time. */
	seal(
		index: FlatWordIndex,
		language: string,
		nonce: Uint8Array = SurfaceCipher.newNonce(),
	): Uint8Array {
		if (!LANG.test(language)) {
			throw new ValidationError("language must be 2-3 lowercase letters");
		}
		const plain = streamOf(index);
		const ct = packTrits(this.cipher.encrypt(plain, nonce));
		const header = headerOf(
			this.cipher.suite.id,
			language,
			index.size,
			plain.length,
			nonce,
		);
		const body = concat(header, ct);
		return concat(body, this.cipher.tag(body));
	}

	/** Reads only the visible header (no key needed, nothing decrypted). */
	static info(file: Uint8Array): SealedInfo {
		const h = parseHeader(file);
		return {
			cipher: h.suite,
			language: h.language,
			words: h.words,
			trits: h.trits,
			bytes: file.length,
		};
	}

	/**
	 * File bytes -> index, decrypted into memory only, with the suite the
	 * file names (the same key opens either suite). The tag is checked
	 * before any decryption; one error message for every failure after the
	 * header, so it is no oracle.
	 */
	open(file: Uint8Array): {
		index: FlatWordIndex;
		language: string;
		cipher: SuiteName;
	} {
		const h = parseHeader(file);
		const cipher = this.cipher.withSuite(h.suite);
		const body = file.subarray(0, file.length - h.tagBytes);
		if (!cipher.verify(body, file.subarray(file.length - h.tagBytes))) {
			throw new ValidationError(DAMAGED);
		}
		const ct = file.subarray(h.headerBytes, file.length - h.tagBytes);
		const plain = cipher.decrypt(unpackTrits(ct, h.trits), h.nonce);
		return {
			index: indexOf(plain, h.words),
			language: h.language,
			cipher: h.suite,
		};
	}

	/** The first `count` ciphertext strokes, e.g. to show what is stored. */
	static surface(file: Uint8Array, count: number): Uint8Array {
		const h = parseHeader(file);
		const ct = file.subarray(h.headerBytes, file.length - h.tagBytes);
		return unpackTrits(ct, h.trits).subarray(0, Math.min(count, h.trits));
	}
}

function streamOf(index: FlatWordIndex): Uint8Array {
	const w = new TritWriter();
	const { alphabet } = index;
	w.write(alphabet.size - 1, ALPHABET_SIZE_TRITS);
	for (const cp of alphabet.codePoints) w.write(cp, STROKE_COUNT);
	for (let i = 0; i < index.size; i++) {
		const p = index.positions(i);
		w.write(p.length - 1, LENGTH_TRITS);
		for (const x of p) w.write(x, POSITION_TRITS);
	}
	return w.toTrits();
}

function indexOf(plain: Uint8Array, words: number): FlatWordIndex {
	// Decrypted, authenticated data is still checked in full: a bug or a
	// leaked key must not turn into out-of-range reads.
	const r = new TritReader(plain);
	const size = r.read(ALPHABET_SIZE_TRITS) + 1;
	const cps: number[] = [];
	for (let i = 0; i < size; i++) cps.push(r.read(STROKE_COUNT));
	// Reading follows the spec's plane rule (L, M or N), like every other
	// reader; writing (FlatWordIndex.build) keeps the stricter sphere rule.
	const alphabet = new PlaneAlphabet(cps, "spec");
	const list: Uint8Array[] = [];
	for (let i = 0; i < words; i++) {
		const len = r.read(LENGTH_TRITS) + 1;
		if (len > MAX_WORD_LENGTH) {
			throw new ValidationError(`word ${i} is longer than ${MAX_WORD_LENGTH}`);
		}
		const p = new Uint8Array(len);
		for (let k = 0; k < len; k++) p[k] = r.read(POSITION_TRITS);
		list.push(p);
	}
	if (r.remaining !== 0) {
		throw new ValidationError("index stream has trailing strokes");
	}
	return FlatWordIndex.fromPositions(alphabet, list);
}

function headerOf(
	suite: number,
	language: string,
	words: number,
	trits: number,
	nonce: Uint8Array,
): Uint8Array {
	if (nonce.length !== NONCE_BYTES) {
		throw new ValidationError(`nonce must be ${NONCE_BYTES} bytes`);
	}
	const h = new Uint8Array(FIXED + language.length + 8 + NONCE_BYTES);
	const v = new DataView(h.buffer);
	h.set(MAGIC, 0);
	h[3] = VERSION;
	h[4] = suite;
	h[5] = language.length;
	h.set(new TextEncoder().encode(language), FIXED);
	let at = FIXED + language.length;
	v.setUint32(at, words);
	v.setUint32(at + 4, trits);
	at += 8;
	h.set(nonce, at);
	return h;
}

function parseHeader(file: Uint8Array) {
	const bad = (m: string): never => {
		throw new ValidationError(`not a sealed index: ${m}`);
	};
	if (file.length < FIXED) bad("too short");
	if (MAGIC.some((b, i) => file[i] !== b)) bad("wrong magic");
	if (file[3] !== VERSION) bad(`unknown version ${file[3]}`);
	let suite: SuiteName = "chacha20";
	let tagBytes = 0;
	try {
		const s = suiteById(file[4] as number);
		suite = s.name;
		tagBytes = s.tagBytes;
	} catch {
		bad(`unknown cipher suite ${file[4]}`);
	}
	const langLen = file[5] as number;
	const headerBytes = FIXED + langLen + 8 + NONCE_BYTES;
	if (file.length < headerBytes + tagBytes) bad("too short");
	// fatal, and the byte order mark kept: the bytes are checked as they
	// are, as every other reader does.
	let language = "";
	try {
		language = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true,
		}).decode(file.subarray(FIXED, FIXED + langLen));
	} catch {
		bad("bad language");
	}
	if (!LANG.test(language)) bad("bad language");
	const v = new DataView(file.buffer, file.byteOffset, file.byteLength);
	const at = FIXED + langLen;
	const words = v.getUint32(at);
	const trits = v.getUint32(at + 4);
	if (words < 1 || words > MAX_INDEX_WORDS) bad("bad word count");
	if (trits > MAX_TRITS) bad("stroke stream too long");
	if (file.length !== headerBytes + packedBytes(trits) + tagBytes) {
		bad("length does not match the header");
	}
	const nonce = file.slice(at + 8, at + 8 + NONCE_BYTES);
	return { suite, tagBytes, language, words, trits, nonce, headerBytes };
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
	const out = new Uint8Array(a.length + b.length);
	out.set(a, 0);
	out.set(b, a.length);
	return out;
}
