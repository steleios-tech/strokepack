import { createHash, timingSafeEqual } from "node:crypto";

/**
 * The hashes the app uses for integrity (downloads, health checks, build
 * tags). SHA-384 is the base (CNSA 2.0); SHA-512 can be chosen instead.
 * Nothing weaker is accepted: a SHA-256 value is refused, never compared.
 */
export type HashAlg = "sha384" | "sha512";

export const DEFAULT_HASH: HashAlg = "sha384";

const HEX_CHARS: Readonly<Record<HashAlg, number>> = {
	sha384: 96,
	sha512: 128,
};
const STRENGTH: Readonly<Record<HashAlg, number>> = { sha384: 1, sha512: 2 };

/** A hash with the algorithm that made it, so it can't be misread. */
export interface Digest {
	alg: HashAlg;
	/** Lower-case hex. */
	hex: string;
}

/** An allowed algorithm name; anything else (sha256, md5, "") fails. */
export function validAlg(alg: unknown): HashAlg {
	if (alg === "sha384" || alg === "sha512") return alg;
	throw new Error(`hash must be sha384 or sha512, got ${JSON.stringify(alg)}`);
}

export function digestOf(
	data: Uint8Array,
	alg: HashAlg = DEFAULT_HASH,
): Digest {
	return {
		alg: validAlg(alg),
		hex: createHash(alg).update(data).digest("hex"),
	};
}

/**
 * A digest from outside (an offer, a config): the right shape, an allowed
 * algorithm at least as strong as `min`, and hex of exactly its length.
 */
export function validDigest(d: unknown, min: HashAlg = DEFAULT_HASH): Digest {
	if (typeof d !== "object" || d === null || Array.isArray(d)) {
		throw new Error("digest must be an object");
	}
	const r = d as Record<string, unknown>;
	if (Object.keys(r).sort().join() !== "alg,hex") {
		throw new Error("digest must have exactly alg and hex");
	}
	const alg = validAlg(r.alg);
	if (STRENGTH[alg] < STRENGTH[validAlg(min)]) {
		throw new Error(`digest ${alg} is weaker than the required ${min}`);
	}
	if (
		typeof r.hex !== "string" ||
		r.hex.length !== HEX_CHARS[alg] ||
		!/^[0-9a-f]+$/.test(r.hex)
	) {
		throw new Error(`digest is not ${HEX_CHARS[alg]} lower-case hex`);
	}
	return { alg, hex: r.hex };
}

/** True when `data` hashes to `expected` (same algorithm; constant time). */
export function matches(data: Uint8Array, expected: Digest): boolean {
	const want = validDigest(expected, expected.alg);
	const got = Buffer.from(digestOf(data, want.alg).hex, "hex");
	return timingSafeEqual(got, Buffer.from(want.hex, "hex"));
}
