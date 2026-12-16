import {
	createCipheriv,
	createHmac,
	hkdfSync,
	randomBytes,
	timingSafeEqual,
} from "node:crypto";
import { ValidationError } from "../../domain/validation.ts";
import { BYTE_STATES, TRITS_PER_BYTE, UNPACK } from "../flat/Trits.ts";

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
/** Largest key file read: 64 hex characters and a line ending, with room. */
export const MAX_KEY_FILE_BYTES = 128;

/**
 * Not the label of format version 2, so one key file can serve both
 * versions without any derived key or keystream being shared.
 */
const KDF_LABEL = "strokepack/index/v3";
const CHUNK = 64 * 1024;

export interface Suite {
	/** Stored in the file and covered by the tag. Ids 1 and 2 belong to format 2. */
	readonly id: number;
	readonly name: string;
	readonly hash: "sha384" | "sha512";
	/** The full HMAC output, never truncated. */
	readonly tagBytes: number;
}
export const SHA384: Suite = {
	id: 3,
	name: "aes-256-ctr-sha384",
	hash: "sha384",
	tagBytes: 48,
};
export const SHA512: Suite = {
	id: 4,
	name: "aes-256-ctr-sha512",
	hash: "sha512",
	tagBytes: 64,
};
export const SUITES: readonly Suite[] = [SHA384, SHA512];

interface SuiteKeys {
	readonly enc: Uint8Array;
	readonly mac: Uint8Array;
}

/**
 * Parses a key file: exactly 64 ASCII hex characters, then at most one line
 * ending. The raw bytes are checked, so a byte order mark or a lookalike
 * letter is refused, not normalised. Same files as strokepack 0.1.0.
 */
export function parseKeyFile(bytes: Uint8Array): Uint8Array {
	const text = Buffer.from(bytes).toString("latin1");
	const match = /^([0-9a-fA-F]{64})(?:\r?\n)?$/.exec(text);
	if (bytes.length > MAX_KEY_FILE_BYTES || !match) {
		throw new ValidationError("key file must hold 64 hex characters");
	}
	return Uint8Array.from(Buffer.from(match[1] as string, "hex"));
}

/**
 * Encrypts a stroke stream to a stroke stream of the same length. Secrecy
 * is AES-256-CTR and integrity is HMAC over header and ciphertext
 * (encrypt-then-MAC). HKDF gives each suite its own two keys, so no key is
 * used with two hashes or for two purposes. The geometry of the sphere or
 * donut adds no secrecy and none is claimed.
 */
export class IndexCipher {
	private readonly keys: ReadonlyMap<Suite, SuiteKeys>;

	constructor(masterKey: Uint8Array) {
		if (masterKey.length !== KEY_BYTES) {
			throw new ValidationError(`key must be ${KEY_BYTES} bytes`);
		}
		const derive = (suite: Suite, use: string, length: number) =>
			new Uint8Array(
				hkdfSync(
					suite.hash,
					masterKey,
					new Uint8Array(0),
					`${KDF_LABEL}/${use}/${suite.name}`,
					length,
				),
			);
		this.keys = new Map(
			SUITES.map((suite) => [
				suite,
				{
					enc: derive(suite, "enc", KEY_BYTES),
					mac: derive(suite, "mac", suite.tagBytes),
				},
			]),
		);
	}

	static newNonce(): Uint8Array {
		return Uint8Array.from(randomBytes(NONCE_BYTES));
	}

	/** Each stroke plus a secret stroke, mod 3. */
	encrypt(suite: Suite, trits: Uint8Array, nonce: Uint8Array): Uint8Array {
		const out = this.keystream(suite, nonce, trits.length);
		for (let i = 0; i < out.length; i++) {
			out[i] = ((trits[i] as number) + (out[i] as number)) % 3;
		}
		return out;
	}

	/** Undoes `encrypt`. Only call it after `verify` has succeeded. */
	decrypt(suite: Suite, trits: Uint8Array, nonce: Uint8Array): Uint8Array {
		const out = this.keystream(suite, nonce, trits.length);
		for (let i = 0; i < out.length; i++) {
			out[i] = ((trits[i] as number) + 3 - (out[i] as number)) % 3;
		}
		return out;
	}

	tag(suite: Suite, data: Uint8Array): Uint8Array {
		return Uint8Array.from(
			createHmac(suite.hash, this.keysOf(suite).mac).update(data).digest(),
		);
	}

	/** Checks a tag in constant time. */
	verify(suite: Suite, data: Uint8Array, tag: Uint8Array): boolean {
		return (
			tag.length === suite.tagBytes &&
			timingSafeEqual(this.tag(suite, data), tag)
		);
	}

	private keysOf(suite: Suite): SuiteKeys {
		const keys = this.keys.get(suite);
		if (!keys) throw new ValidationError("unknown cipher suite");
		return keys;
	}

	/**
	 * `count` secret strokes. AES output bytes of 243 and above are skipped,
	 * so the five strokes read from each other byte are exactly uniform.
	 */
	private keystream(
		suite: Suite,
		nonce: Uint8Array,
		count: number,
	): Uint8Array {
		if (nonce.length !== NONCE_BYTES) {
			throw new ValidationError(`nonce must be ${NONCE_BYTES} bytes`);
		}
		const counterBlock = Buffer.alloc(16); // the last 4 bytes count from 0
		counterBlock.set(nonce);
		const aes = createCipheriv(
			"aes-256-ctr",
			this.keysOf(suite).enc,
			counterBlock,
		);
		const zeros = Buffer.alloc(CHUNK);
		const out = new Uint8Array(count);
		let n = 0;
		while (n < count) {
			const bytes = aes.update(zeros);
			for (let i = 0; i < bytes.length && n < count; i++) {
				const byte = bytes[i] as number;
				if (byte >= BYTE_STATES) continue;
				const from = byte * TRITS_PER_BYTE;
				// Writes past the end of a typed array are dropped.
				for (let k = 0; k < TRITS_PER_BYTE; k++) {
					out[n + k] = UNPACK[from + k] as number;
				}
				n += TRITS_PER_BYTE;
			}
		}
		return out;
	}
}
