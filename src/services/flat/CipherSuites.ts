import { createCipheriv } from "node:crypto";
import { ValidationError } from "../../domain/validation.ts";
import { ChaCha20 } from "./ChaCha20.ts";

/**
 * The stream ciphers a sealed index can use. Each one turns a 32-byte key and
 * a 12-byte nonce into keystream bytes; SurfaceCipher reads those bytes as
 * strokes. The suite id is stored in the file header (and covered by the
 * tag), so a reader picks the right cipher from the file itself.
 *
 *  - chacha20: RFC 8439, block counter from 0. Fast and constant-time in
 *    plain software, so it suits IoT devices and phones without AES
 *    hardware. Not a CNSA 2.0 algorithm.
 *  - aes-256-ctr: NIST SP 800-38A, counter = nonce || 32-bit block counter
 *    from 0. The fastest choice on CPUs with AES instructions (AES-NI, ARMv8).
 *  - aes-256-ctr-sha384 (default), aes-256-ctr-sha512: the same AES-256-CTR
 *    keystream, with HKDF and HMAC on SHA-384 or SHA-512 (48- or 64-byte
 *    tag): every primitive in the CNSA 2.0 suite.
 *
 * The default is only what a writer uses when it isn't told: every suite
 * stays available, and the choice is the user's (`--cipher`, `suite`).
 *
 * Suites 1 and 2 use HKDF-SHA256 and HMAC-SHA256 (32-byte tag).
 *
 * Adding a suite = one entry here plus its id in docs/sfi/README.md. Ids are
 * never reused.
 */
export interface KeystreamSource {
	next(count: number): Uint8Array;
}

/** The hash under HKDF and HMAC. */
export type SuiteHash = "sha256" | "sha384" | "sha512";

export interface CipherSuite {
	readonly id: number;
	readonly name: SuiteName;
	readonly hash: SuiteHash;
	/** HMAC output length: 32, 48 or 64 bytes. */
	readonly tagBytes: number;
	/** HKDF label of the MAC key, under the KDF label. */
	readonly macLabel: string;
	open(key: Uint8Array, nonce: Uint8Array): KeystreamSource;
}

export type SuiteName =
	| "aes-256-ctr"
	| "chacha20"
	| "aes-256-ctr-sha384"
	| "aes-256-ctr-sha512";
export const DEFAULT_SUITE: SuiteName = "aes-256-ctr-sha384";

function aesCtr(key: Uint8Array, nonce: Uint8Array): KeystreamSource {
	const iv = Buffer.alloc(16);
	iv.set(nonce); // last 4 bytes: block counter from 0 (64 GiB per nonce)
	const aes = createCipheriv("aes-256-ctr", key, iv);
	return { next: (count) => new Uint8Array(aes.update(Buffer.alloc(count))) };
}

const AES_256_CTR: CipherSuite = {
	id: 1,
	name: "aes-256-ctr",
	hash: "sha256",
	tagBytes: 32,
	macLabel: "mac",
	open: aesCtr,
};

const CHACHA20: CipherSuite = {
	id: 2,
	name: "chacha20",
	hash: "sha256",
	tagBytes: 32,
	macLabel: "mac",
	open(key, nonce) {
		const c = new ChaCha20(key, nonce, 0);
		return { next: (count) => c.next(count) };
	},
};

/** Suites 3 and 4 give the MAC key its own label too, so no two suites share it. */
const AES_256_CTR_SHA384: CipherSuite = {
	id: 3,
	name: "aes-256-ctr-sha384",
	hash: "sha384",
	tagBytes: 48,
	macLabel: "mac/aes-256-ctr-sha384",
	open: aesCtr,
};

const AES_256_CTR_SHA512: CipherSuite = {
	id: 4,
	name: "aes-256-ctr-sha512",
	hash: "sha512",
	tagBytes: 64,
	macLabel: "mac/aes-256-ctr-sha512",
	open: aesCtr,
};

const SUITES: readonly CipherSuite[] = [
	AES_256_CTR,
	CHACHA20,
	AES_256_CTR_SHA384,
	AES_256_CTR_SHA512,
];

export const SUITE_NAMES: readonly SuiteName[] = SUITES.map((s) => s.name);

export function suiteByName(name: string): CipherSuite {
	const s = SUITES.find((x) => x.name === name);
	if (!s) {
		throw new ValidationError(
			`cipher must be one of: ${SUITE_NAMES.join(", ")}`,
		);
	}
	return s;
}

export function suiteById(id: number): CipherSuite {
	const s = SUITES.find((x) => x.id === id);
	if (!s) throw new ValidationError(`unknown cipher suite ${id}`);
	return s;
}
