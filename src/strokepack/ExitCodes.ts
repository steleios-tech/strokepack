/**
 * Fixed exit codes for an update attempt, so a device can report exactly why
 * it failed. Codes 10-15 and 17-19 come from strokepack itself (tools/
 * strokepack/src/error.rs); 16 and 20+ are the runner's own. Never renumber,
 * only add.
 */
export const EXIT = {
	passed: 0,
	internal: 1,
	usage: 2,
	/** Not a failure: the device already runs this release or a newer one,
	 * so it skipped the offer (fleet devices only). */
	already_newer: 3,
	auth_failed: 10,
	key_missing: 11,
	rollback_refused: 12,
	wrong_base: 13,
	too_large: 14,
	io_error: 15,
	bundle_invalid: 16,
	signature_failed: 17,
	/** The update manifest is past its expiry, or the device clock is not
	 * set (a frozen manifest is never accepted). */
	manifest_expired: 18,
	/** A/B install: neither the trial nor the committed slot passed its
	 * check, so nothing runs (strokepack slot-start). */
	no_valid_slot: 19,
	start_failed: 20,
	health_failed: 21,
	/** The downloaded pack does not match the digest in its offer: damaged
	 * on the way (fleet devices; retried once, never a security event). */
	download_corrupt: 22,
	/** The offer has no pack this device can verify: none in a hash suite
	 * it supports at or above its floor (mixed fleets: the server must
	 * offer it another variant). Nothing was installed. */
	offer_unsupported: 23,
} as const;

export type ExitName = keyof typeof EXIT;
export type FailureCode = Exclude<ExitName, "passed" | "already_newer">;

// Strokepack never exits 3 (already_newer is decided by the device, not the
// tool), so an exit code of 3 from it is unexpected: internal.
const BY_NUMBER = new Map<number, FailureCode>(
	(Object.entries(EXIT) as [ExitName, number][])
		.filter(
			(e): e is [FailureCode, number] =>
				e[0] !== "passed" && e[0] !== "already_newer",
		)
		.map(([name, n]) => [n, name]),
);

/** The failure a strokepack exit code stands for; unknown codes are internal. */
export function codeFromExit(exitCode: number | null): FailureCode {
	if (exitCode === null || exitCode === 0) return "internal";
	return BY_NUMBER.get(exitCode) ?? "internal";
}

/** An update failure with its fixed code. */
export class UpdateError extends Error {
	override readonly name = "UpdateError";
	constructor(
		readonly code: FailureCode,
		message: string,
	) {
		super(message);
	}

	get exitCode(): number {
		return EXIT[this.code];
	}
}
