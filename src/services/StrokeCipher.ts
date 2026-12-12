import { ValidationError } from "../domain/validation.ts";
import { ByteStrokeCodec, MAX_CODEC_BYTES } from "./ByteStrokeCodec.ts";

/**
 * The PBKDF2 hash, named as strokepack's `--hash` names it. The message's
 * version byte records it: 1 = SHA-256, 2 = SHA-384, 3 = SHA-512, each
 * PBKDF2-HMAC with that hash -> AES-256-GCM. The version byte is in the
 * authenticated header, so it can't be changed to weaken the key.
 */
export type HashName = "sha256" | "sha384" | "sha512";

/** Weakest first: the order a minimum is checked in. */
export const HASHES: readonly HashName[] = ["sha256", "sha384", "sha512"];

const WEBCRYPTO_HASH: Record<HashName, string> = {
	sha256: "SHA-256",
	sha384: "SHA-384",
	sha512: "SHA-512",
};

function versionOf(hash: HashName): number {
	return HASHES.indexOf(hash) + 1;
}

function hashOfVersion(version: number): HashName | undefined {
	return HASHES[version - 1];
}

function isHashName(value: unknown): value is HashName {
	return (
		typeof value === "string" && (HASHES as readonly string[]).includes(value)
	);
}

const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** version (1) | iterations (u32 BE) | salt (16) | iv (12) */
const HEADER_BYTES = 1 + 4 + SALT_BYTES + IV_BYTES;

/** OWASP 2023 guidance for PBKDF2-HMAC-SHA256; used for every hash. */
export const DEFAULT_ITERATIONS = 600_000;
/** Upper bound on iterations read from a message, so a crafted one can't hang us. */
export const MAX_ITERATIONS = 5_000_000;
export const MIN_PASSPHRASE_LENGTH = 12;
export const MAX_PASSPHRASE_LENGTH = 1_024;
export const MAX_PLAINTEXT_BYTES = MAX_CODEC_BYTES - HEADER_BYTES - TAG_BYTES;

/** One message for every decryption failure: no oracle about which part was wrong. */
export const DECRYPT_FAILED = "wrong passphrase or damaged message";

export type RandomBytes = (length: number) => Uint8Array<ArrayBuffer>;

export interface StrokeCipherOptions {
	/** PBKDF2 iterations used when encrypting. */
	iterations?: number;
	/** Fewest iterations accepted when decrypting. Lower only in tests. */
	minIterations?: number;
	/** PBKDF2 hash used when encrypting. Default sha256. */
	hash?: HashName;
	/** Messages with a weaker hash are refused when decrypting. Default sha256. */
	minHash?: HashName;
	random?: RandomBytes;
}

const defaultRandom: RandomBytes = (length) =>
	crypto.getRandomValues(new Uint8Array(length));

/**
 * Passphrase encryption written in strokes. The secrecy comes entirely from
 * AES-256-GCM with a PBKDF2 key; the strokes are only how the ciphertext is
 * written down. Every message gets a fresh random salt and IV, and the header
 * is authenticated, so any change to the strokes makes decryption fail.
 */
export class StrokeCipher {
	private readonly iterations: number;
	private readonly minIterations: number;
	private readonly hash: HashName;
	private readonly minHash: HashName;
	private readonly random: RandomBytes;

	constructor(
		options: StrokeCipherOptions = {},
		private readonly codec = new ByteStrokeCodec(),
	) {
		this.minIterations = options.minIterations ?? DEFAULT_ITERATIONS;
		this.iterations = options.iterations ?? DEFAULT_ITERATIONS;
		this.random = options.random ?? defaultRandom;
		const hash = options.hash ?? "sha256";
		const minHash = options.minHash ?? "sha256";
		if (!isHashName(hash) || !isHashName(minHash)) {
			throw new ValidationError("hash must be sha256, sha384 or sha512");
		}
		if (versionOf(hash) < versionOf(minHash)) {
			throw new ValidationError("hash is weaker than minHash");
		}
		this.hash = hash;
		this.minHash = minHash;
		if (!isIterationCount(this.minIterations)) {
			throw new ValidationError("minIterations is out of range");
		}
		if (
			!isIterationCount(this.iterations) ||
			this.iterations < this.minIterations
		) {
			throw new ValidationError(
				`iterations must be an integer in [${this.minIterations}, ${MAX_ITERATIONS}]`,
			);
		}
	}

	async encrypt(text: string, passphrase: string): Promise<string> {
		const plaintext = encodePlaintext(text);
		validatePassphrase(passphrase);

		const header = new Uint8Array(HEADER_BYTES);
		const view = new DataView(header.buffer);
		view.setUint8(0, versionOf(this.hash));
		view.setUint32(1, this.iterations);
		const salt = this.random(SALT_BYTES);
		const iv = this.random(IV_BYTES);
		if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) {
			throw new Error("random source returned the wrong length");
		}
		header.set(salt, 5);
		header.set(iv, 5 + SALT_BYTES);

		const key = await deriveKey(
			passphrase,
			salt,
			this.iterations,
			this.hash,
			"encrypt",
		);
		const sealed = new Uint8Array(
			await crypto.subtle.encrypt(
				{ name: "AES-GCM", iv, additionalData: header },
				key,
				plaintext,
			),
		);
		const message = new Uint8Array(HEADER_BYTES + sealed.length);
		message.set(header, 0);
		message.set(sealed, HEADER_BYTES);
		return this.codec.encode(message);
	}

	async decrypt(script: string, passphrase: string): Promise<string> {
		validatePassphrase(passphrase);
		const message = this.codec.decode(script);
		if (message.length < HEADER_BYTES + TAG_BYTES) {
			throw new ValidationError("too short to be an encrypted message");
		}
		const header = message.slice(0, HEADER_BYTES);
		const view = new DataView(header.buffer);
		const hash = hashOfVersion(view.getUint8(0));
		if (hash === undefined) {
			throw new ValidationError("unknown message version");
		}
		// Before any key derivation: a weaker hash than required is refused.
		if (versionOf(hash) < versionOf(this.minHash)) {
			throw new ValidationError(
				`message uses ${hash}, but ${this.minHash} or stronger is required`,
			);
		}
		const iterations = view.getUint32(1);
		if (iterations < this.minIterations || iterations > MAX_ITERATIONS) {
			throw new ValidationError("message has an unsafe iteration count");
		}
		const salt = header.slice(5, 5 + SALT_BYTES);
		const iv = header.slice(5 + SALT_BYTES);

		const key = await deriveKey(passphrase, salt, iterations, hash, "decrypt");
		let plaintext: ArrayBuffer;
		try {
			plaintext = await crypto.subtle.decrypt(
				{ name: "AES-GCM", iv, additionalData: header },
				key,
				message.slice(HEADER_BYTES),
			);
		} catch {
			throw new ValidationError(DECRYPT_FAILED);
		}
		try {
			return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
		} catch {
			throw new ValidationError(DECRYPT_FAILED);
		}
	}
}

function isIterationCount(n: number): boolean {
	return Number.isInteger(n) && n >= 1 && n <= MAX_ITERATIONS;
}

function encodePlaintext(text: string): Uint8Array<ArrayBuffer> {
	if (typeof text !== "string" || text.length === 0) {
		throw new ValidationError("text must be a non-empty string");
	}
	if (text.length > MAX_PLAINTEXT_BYTES || !text.isWellFormed()) {
		throw new ValidationError(
			text.length > MAX_PLAINTEXT_BYTES
				? `text is longer than ${MAX_PLAINTEXT_BYTES} bytes`
				: "text contains a lone surrogate",
		);
	}
	const bytes = new TextEncoder().encode(text);
	if (bytes.length > MAX_PLAINTEXT_BYTES) {
		throw new ValidationError(
			`text is longer than ${MAX_PLAINTEXT_BYTES} bytes`,
		);
	}
	return bytes;
}

function validatePassphrase(passphrase: string): void {
	if (typeof passphrase !== "string" || !passphrase.isWellFormed()) {
		throw new ValidationError("passphrase must be a well-formed string");
	}
	const length = [...passphrase.normalize("NFC")].length;
	if (length < MIN_PASSPHRASE_LENGTH || length > MAX_PASSPHRASE_LENGTH) {
		throw new ValidationError(
			`passphrase must be ${MIN_PASSPHRASE_LENGTH} to ${MAX_PASSPHRASE_LENGTH} characters`,
		);
	}
	if (passphrase.trim().length === 0) {
		throw new ValidationError("passphrase must not be only whitespace");
	}
}

async function deriveKey(
	passphrase: string,
	salt: Uint8Array<ArrayBuffer>,
	iterations: number,
	hash: HashName,
	use: "encrypt" | "decrypt",
): Promise<CryptoKey> {
	// NFC so the same passphrase typed on different keyboards derives one key.
	const base = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(passphrase.normalize("NFC")),
		"PBKDF2",
		false,
		["deriveKey"],
	);
	return crypto.subtle.deriveKey(
		{ name: "PBKDF2", hash: WEBCRYPTO_HASH[hash], salt, iterations },
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		[use],
	);
}
