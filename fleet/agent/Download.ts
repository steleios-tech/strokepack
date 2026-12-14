import { readFileSync, statSync } from "node:fs";
import { UpdateError } from "../../src/strokepack/ExitCodes.ts";
import {
	DEFAULT_HASH,
	type Digest,
	digestOf,
	type HashAlg,
	matches,
	validDigest,
} from "./Digest.ts";

/** Largest pack file a device hashes (stroke files are ~7 bytes per byte). */
export const MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024;

/** The digest of a file's bytes: SHA-384 by default, or SHA-512. */
export function digestFile(path: string, alg: HashAlg = DEFAULT_HASH): Digest {
	return digestOf(readDownload(path), alg);
}

/**
 * Checks a downloaded pack against the digest in its offer, before the
 * pack is unpacked. This tells transport damage apart from forgery:
 *  - hash mismatch: the copy was damaged on the way (download_corrupt,
 *    worth fetching again; not a security event);
 *  - hash matches but the signature fails: the server offered a pack the
 *    build server never signed (signature_failed: a security event).
 * The hash says nothing about who made the pack; only the signature does.
 * `min` is the weakest algorithm the device accepts (SHA-384 unless raised).
 */
export function checkDownload(
	path: string,
	expected: Digest,
	min: HashAlg = DEFAULT_HASH,
): void {
	let want: Digest;
	try {
		want = validDigest(expected, min);
	} catch (e) {
		// A malformed or weak offer is never trusted: fail closed.
		throw new UpdateError("internal", `offer has no valid digest: ${e}`);
	}
	if (!matches(readDownload(path), want)) {
		throw new UpdateError(
			"download_corrupt",
			`downloaded pack does not match the offered ${want.alg}`,
		);
	}
}

function readDownload(path: string): Uint8Array {
	let size: number;
	try {
		size = statSync(path).size;
	} catch (e) {
		throw new UpdateError("io_error", `pack missing or unreadable: ${e}`);
	}
	if (size > MAX_DOWNLOAD_BYTES) {
		throw new UpdateError("too_large", "pack is over the download limit");
	}
	return readFileSync(path);
}
