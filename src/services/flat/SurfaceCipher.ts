import {
	createHmac,
	hkdfSync,
	randomBytes,
	timingSafeEqual,
} from "node:crypto";
import { ValidationError } from "../../domain/validation.ts";
import {
	type CipherSuite,
	DEFAULT_SUITE,
	type SuiteHash,
	type SuiteName,
	suiteByName,
} from "./CipherSuites.ts";
import { BYTE_STATES, TRITS_PER_BYTE } from "./Trits.ts";

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
/** The longest tag of any suite (HMAC-SHA512). */
export const MAX_TAG_BYTES = 64;
/** Largest key file read: 64 hex characters plus a line ending, with room. */
export const MAX_KEY_FILE_BYTES = 128;
/** Keystream chunk generated at a time. */
const CHUNK = 64 * 1024;

/**
 * Parses a key file: exactly 64 hex characters, then optionally one line
 * ending. Same format as strokepack's key files, so one key can serve both:
 * the two never use it directly, each derives its own sub-keys (HKDF with
 * different labels), so they cannot interfere.
 */
export function parseKeyFile(text: Uint8Array): Uint8Array {
	const bad = () => new ValidationError("key file must hold 64 hex characters");
	if (text.length > MAX_KEY_FILE_BYTES) throw bad();
	// The bytes are checked as they are: no text decoding first, which
	// would drop a byte order mark or replace invalid UTF-8, so every
	// reader, in every language, accepts exactly the same files.
	let n = text.length;
	if (n >= 2 && text[n - 2] === 0x0d && text[n - 1] === 0x0a) n -= 2;
	else if (n >= 1 && text[n - 1] === 0x0a) n -= 1;
	if (n !== 64) throw bad();
	const digit = (b: number) =>
		b >= 0x30 && b <= 0x39
			? b - 0x30
			: b >= 0x61 && b <= 0x66
				? b - 0x57
				: b >= 0x41 && b <= 0x46
					? b - 0x37
					: -1;
	const key = new Uint8Array(32);
	for (let i = 0; i < 32; i++) {
		const hi = digit(text[2 * i] as number);
		const lo = digit(text[2 * i + 1] as number);
		if (hi < 0 || lo < 0) {
			key.fill(0);
			throw bad();
		}
		key[i] = (hi << 4) | lo;
	}
	return key;
}

/**
 * Encryption that stays on the surface: a stroke stream encrypts to another
 * stroke stream of the same length (each stroke shifted by a secret stroke,
 * mod 3), so ciphertext is still strokes on the plane and packs into the
 * same bytes. Everything runs in this process with the runtime's own
 * crypto: no external tool or service ever sees a key or a word.
 *
 * The secrecy is standard cryptography, not geometry:
 *  - keystream: a standard stream cipher (CipherSuites: ChaCha20 by
 *    default, or AES-256-CTR), read as base-3 digits by rejection sampling
 *    (bytes >= 243 are skipped), so every secret stroke is exactly uniform:
 *    a one-time pad in base 3 for as long as a nonce is never reused;
 *  - integrity: HMAC over the header and the ciphertext (encrypt-then-MAC)
 *    with the suite's hash (SHA-256, SHA-384 or SHA-512), checked in
 *    constant time before anything is decrypted;
 *  - keys: separate encryption and MAC keys from HKDF with the suite's hash,
 *    so the master key is never used directly; the encryption key always
 *    depends on the suite, so no two suites share a key.
 * Geometric twists keep distances and are not used for secrecy (formal/
 * Twists.lean: key_recovered).
 */
export const KDF_LABEL = "lang-sphere/surface-cipher/v2";

/**
 * HKDF (no salt) of the master key under one label: SHA-256 and 32 bytes
 * unless the suite says otherwise.
 */
export function subKey(
	masterKey: Uint8Array,
	label: string,
	hash: SuiteHash = "sha256",
	length: number = KEY_BYTES,
): Uint8Array {
	return new Uint8Array(
		hkdfSync(
			hash,
			masterKey,
			new Uint8Array(0),
			`${KDF_LABEL}/${label}`,
			length,
		),
	);
}

/** The MAC key of a suite: as long as its tag (32, 48 or 64 bytes). */
export function macKeyOf(
	masterKey: Uint8Array,
	suite: CipherSuite,
): Uint8Array {
	return subKey(masterKey, suite.macLabel, suite.hash, suite.tagBytes);
}

/** The encryption key of a suite: always 32 bytes (AES-256 or ChaCha20). */
export function encKeyOf(
	masterKey: Uint8Array,
	suite: CipherSuite,
): Uint8Array {
	return subKey(masterKey, `enc/${suite.name}`, suite.hash, KEY_BYTES);
}

export class SurfaceCipher {
	readonly suite: CipherSuite;
	private readonly masterKey: Uint8Array;
	private readonly encKey: Uint8Array;
	private readonly macKey: Uint8Array;

	constructor(masterKey: Uint8Array, suite: SuiteName = DEFAULT_SUITE) {
		if (masterKey.length !== KEY_BYTES) {
			throw new ValidationError(`key must be ${KEY_BYTES} bytes`);
		}
		this.suite = suiteByName(suite);
		this.masterKey = Uint8Array.from(masterKey);
		this.encKey = encKeyOf(masterKey, this.suite);
		this.macKey = macKeyOf(masterKey, this.suite);
	}

	/** The same key with another suite (e.g. the one a file was sealed with). */
	withSuite(suite: SuiteName): SurfaceCipher {
		return suite === this.suite.name
			? this
			: new SurfaceCipher(this.masterKey, suite);
	}

	static newNonce(): Uint8Array {
		return Uint8Array.from(randomBytes(NONCE_BYTES));
	}

	/** `count` secret trits for this nonce, each uniform over 0-2. */
	keystream(nonce: Uint8Array, count: number): Uint8Array {
		if (nonce.length !== NONCE_BYTES) {
			throw new ValidationError(`nonce must be ${NONCE_BYTES} bytes`);
		}
		const source = this.suite.open(this.encKey, nonce);
		const out = new Uint8Array(count);
		let n = 0;
		while (n < count) {
			const block = source.next(Math.min(CHUNK, count - n + 16));
			for (let j = 0; j < block.length && n < count; j++) {
				let b = block[j] as number;
				if (b >= BYTE_STATES) continue; // reject: keeps the trits uniform
				for (let k = TRITS_PER_BYTE - 1; k >= 0 && n < count; k--) {
					out[n + k] = b % 3;
					b = Math.floor(b / 3);
				}
				// When fewer than 5 trits are left, the last ones fall past the
				// end of the typed array and are dropped.
				n = Math.min(count, n + TRITS_PER_BYTE);
			}
		}
		return out;
	}

	/** Stroke-wise (p + k) mod 3: the ciphertext is again a stroke stream. */
	encrypt(trits: Uint8Array, nonce: Uint8Array): Uint8Array {
		const k = this.keystream(nonce, trits.length);
		const out = new Uint8Array(trits.length);
		for (let i = 0; i < trits.length; i++) {
			out[i] = ((trits[i] as number) + (k[i] as number)) % 3;
		}
		return out;
	}

	/** Stroke-wise (c - k) mod 3. Only call after `verify` succeeded. */
	decrypt(trits: Uint8Array, nonce: Uint8Array): Uint8Array {
		const k = this.keystream(nonce, trits.length);
		const out = new Uint8Array(trits.length);
		for (let i = 0; i < trits.length; i++) {
			out[i] = ((trits[i] as number) + 3 - (k[i] as number)) % 3;
		}
		return out;
	}

	tag(data: Uint8Array): Uint8Array {
		return Uint8Array.from(
			createHmac(this.suite.hash, this.macKey).update(data).digest(),
		);
	}

	/** Constant-time tag check. */
	verify(data: Uint8Array, tag: Uint8Array): boolean {
		if (tag.length !== this.suite.tagBytes) return false;
		return timingSafeEqual(this.tag(data), tag);
	}
}
