import { createCipheriv } from "node:crypto";
import { ValidationError } from "../../domain/validation.ts";
import { ChaCha20 } from "./ChaCha20.ts";

/**
 * The stream ciphers a sealed index can use. Each one turns a 32-byte key and
 * a 12-byte nonce into keystream bytes; SurfaceCipher reads those bytes as
 * strokes. The suite id is stored in the file header (and covered by the
 * tag), so a reader picks the right cipher from the file itself.
 *
 *  - chacha20 (default): RFC 8439, block counter from 0. Fast and
 *    constant-time in plain software, so it suits IoT devices and phones
 *    without AES hardware.
 *  - aes-256-ctr: NIST SP 800-38A, counter = nonce || 32-bit block counter
 *    from 0. The fastest choice on CPUs with AES instructions (AES-NI, ARMv8).
 *
 * Adding a suite = one entry here plus its id in docs/sfi/README.md. Ids are
 * never reused.
 */
export interface KeystreamSource {
	next(count: number): Uint8Array;
}

export interface CipherSuite {
	readonly id: number;
	readonly name: SuiteName;
	open(key: Uint8Array, nonce: Uint8Array): KeystreamSource;
}

export type SuiteName = "aes-256-ctr" | "chacha20";
export const DEFAULT_SUITE: SuiteName = "chacha20";

const AES_256_CTR: CipherSuite = {
	id: 1,
	name: "aes-256-ctr",
	open(key, nonce) {
		const iv = Buffer.alloc(16);
		iv.set(nonce); // last 4 bytes: block counter from 0 (64 GiB per nonce)
		const aes = createCipheriv("aes-256-ctr", key, iv);
		return { next: (count) => new Uint8Array(aes.update(Buffer.alloc(count))) };
	},
};

const CHACHA20: CipherSuite = {
	id: 2,
	name: "chacha20",
	open(key, nonce) {
		const c = new ChaCha20(key, nonce, 0);
		return { next: (count) => c.next(count) };
	},
};

const SUITES: readonly CipherSuite[] = [AES_256_CTR, CHACHA20];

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
