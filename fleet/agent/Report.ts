import { EXIT, type ExitName } from "../../src/strokepack/ExitCodes.ts";

/**
 * What a device sends after every update attempt. The server checks every
 * field again (never trusting the device), so a fake or altered report is
 * refused.
 *
 * v1: signed with the device's Ed25519 key (legacy devices).
 * v2: signed with the device's ML-DSA-87 key (FIPS 204; the CNSA 2.0
 *     signature algorithm) and carries the device's exact A/B slot status.
 * Which version a device may send is fixed by the key it was enrolled with,
 * so a v2 device can never be made to fall back to v1.
 */
export interface UpdateReport {
	v: 1 | 2;
	deviceId: string;
	/** Per-device counter: each report must be newer than the last (replays). */
	seq: number;
	/** The release this attempt tried to install. */
	release: number;
	/** The release the device was running before. */
	previous: number;
	code: ExitName;
	exit: number;
	/** How long the attempt took. */
	ms: number;
	/** Health checks passed / run; null when the attempt stopped earlier. */
	health: { passed: number; total: number } | null;
	/** Install attempts made (1 = first try worked or failed for good). */
	attempts: number;
	/** True when the delta did not fit and the full pack was used instead. */
	fallback: boolean;
	/** ISO 8601 UTC time the device sent it. */
	sentAt: string;
	/**
	 * v2 only: the A/B slot record after the attempt, exactly as strokepack
	 * reported it (authenticated on the device). null when the device could
	 * not read it (no key, damaged record).
	 */
	slots?: DeviceSlots | null;
	/**
	 * v2 only: the device's pre-flight check (strokepack slot-verify) before
	 * it tried to update. null when it did not run: a fresh device being
	 * provisioned, or one that could not read its record.
	 */
	preflight?: Preflight | null;
}

/** The result of slot-verify: every slot that could run, re-proved. */
export interface Preflight {
	clean: boolean;
	/** The committed slot passed (false also when there is none). */
	committed: boolean;
	/** The trial passed; null when there is no trial. */
	trial: boolean | null;
}

export type SlotName = "a" | "b";

export interface SlotReport {
	status: "empty" | "installed" | "failed";
	release: number;
	manifestVersion: number;
	/** SHA-384 of the encrypted pack in the slot (hex). */
	packSha384: string;
}

/** A device's A/B state: which slot runs, the floor, any trial. */
export interface DeviceSlots {
	generation: number;
	committed: SlotName | null;
	/** The committed release: nothing older is installed or run. */
	floor: number;
	trial: { slot: SlotName; attemptsLeft: number; attemptsUsed: number } | null;
	a: SlotReport;
	b: SlotReport;
}

export interface SignedReport {
	report: UpdateReport;
	/**
	 * Base64 signature over canonicalReport(report): Ed25519 (64 bytes) for
	 * v1, ML-DSA-87 (4627 bytes) for v2.
	 */
	signature: string;
}

export class ReportError extends Error {
	override readonly name = "ReportError";
	constructor(
		readonly reason: string,
		message: string,
	) {
		super(message);
	}
}

const DEVICE_ID = /^[a-z0-9][a-z0-9-]{2,63}$/;

/** A device id as reports carry it: lower-case letters, digits and dashes. */
export function isDeviceId(id: unknown): id is string {
	return typeof id === "string" && DEVICE_ID.test(id);
}
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const MAX_MS = 10 * 60 * 1000;
export const MAX_ATTEMPTS = 5;
const MAX_RELEASE = 1_000_000_000;
/** v2 carries a 4627-byte ML-DSA-87 signature (6172 base64 characters). */
export const MAX_REPORT_BYTES = 16 * 1024;
export const ED25519_SIGNATURE_BYTES = 64;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
/** strokepack's limit on starts per trial. */
export const MAX_SLOT_ATTEMPTS = 10;

const isInt = (n: unknown, min: number, max: number): n is number =>
	typeof n === "number" && Number.isSafeInteger(n) && n >= min && n <= max;

/**
 * Checks shape, types, ranges and business rules. Returns a clean copy with
 * exactly the known fields (no mass assignment of extra properties).
 */
export function validateReport(input: unknown): UpdateReport {
	const fail = (m: string): never => {
		throw new ReportError("invalid", m);
	};
	if (typeof input !== "object" || input === null || Array.isArray(input)) {
		fail("report must be an object");
	}
	const r = input as Record<string, unknown>;
	if (r.v !== 1 && r.v !== 2) fail("unknown report version");
	if (typeof r.deviceId !== "string" || !DEVICE_ID.test(r.deviceId)) {
		fail("bad deviceId");
	}
	if (!isInt(r.seq, 1, Number.MAX_SAFE_INTEGER)) fail("bad seq");
	if (!isInt(r.release, 1, MAX_RELEASE)) fail("bad release");
	if (!isInt(r.previous, 0, MAX_RELEASE)) fail("bad previous release");
	if (typeof r.code !== "string" || !Object.hasOwn(EXIT, r.code)) {
		fail("unknown code");
	}
	const code = r.code as ExitName;
	if (r.exit !== EXIT[code]) fail("exit does not match code");
	if (!isInt(r.ms, 0, MAX_MS)) fail("bad ms");
	let health: UpdateReport["health"] = null;
	if (r.health !== null) {
		const h = r.health as Record<string, unknown> | undefined;
		if (
			typeof h !== "object" ||
			h === null ||
			!isInt(h.total, 1, 1000) ||
			!isInt(h.passed, 0, h.total as number)
		) {
			fail("bad health");
		}
		health = { passed: h?.passed as number, total: h?.total as number };
	}
	// Business rules: a pass means a healthy install of a newer release.
	if (code === "passed") {
		if ((r.release as number) <= (r.previous as number)) {
			fail("passed must move to a newer release");
		}
		if (health === null || health.passed !== health.total) {
			fail("passed needs every health check passed");
		}
	}
	if (!isInt(r.attempts, 1, MAX_ATTEMPTS)) fail("bad attempts");
	if (typeof r.fallback !== "boolean") fail("bad fallback");
	if (code === "already_newer") {
		if ((r.release as number) > (r.previous as number)) {
			fail("already_newer needs a release no newer than the device's");
		}
		if (health !== null || r.attempts !== 1 || r.fallback !== false) {
			fail("already_newer means nothing was attempted");
		}
	}
	if (
		code === "health_failed" &&
		(health === null || health.passed === health.total)
	) {
		fail("health_failed needs a failed health check");
	}
	if (typeof r.sentAt !== "string" || !ISO_UTC.test(r.sentAt)) {
		fail("bad sentAt");
	}
	if (Number.isNaN(Date.parse(r.sentAt as string))) fail("bad sentAt");
	if (r.v === 1) {
		if ("slots" in r || "preflight" in r) {
			fail("v1 reports carry no slot status");
		}
	} else if (!("slots" in r) || !("preflight" in r)) {
		fail("v2 reports carry the slot status and pre-flight");
	}
	const slots = r.v === 2 ? validateSlots(r.slots, fail) : undefined;
	const preflight =
		r.v === 2 ? validatePreflight(r.preflight, fail) : undefined;
	if (slots !== undefined) {
		checkSlotRules(
			code,
			r.release as number,
			r.previous as number,
			slots,
			fail,
		);
		checkPreflightRules(
			code,
			r.previous as number,
			slots,
			preflight ?? null,
			fail,
		);
	}
	return {
		v: r.v as 1 | 2,
		deviceId: r.deviceId as string,
		seq: r.seq as number,
		release: r.release as number,
		previous: r.previous as number,
		code,
		exit: r.exit as number,
		ms: r.ms as number,
		health,
		attempts: r.attempts as number,
		fallback: r.fallback as boolean,
		sentAt: r.sentAt as string,
		...(slots === undefined ? {} : { slots, preflight: preflight ?? null }),
	};
}

function validatePreflight(
	v: unknown,
	fail: (m: string) => never,
): Preflight | null {
	if (v === null) return null;
	const p = exact(v, ["clean", "committed", "trial"], "preflight", fail);
	if (
		typeof p.clean !== "boolean" ||
		typeof p.committed !== "boolean" ||
		(p.trial !== null && typeof p.trial !== "boolean")
	) {
		fail("bad preflight");
	}
	if (p.clean !== (p.committed === true && p.trial !== false)) {
		fail("preflight clean does not match its checks");
	}
	return {
		clean: p.clean as boolean,
		committed: p.committed as boolean,
		trial: p.trial as boolean | null,
	};
}

/**
 * An update is only tried on a clean device: a device whose pre-flight
 * failed must have refused (no_valid_slot). Only a fresh device (nothing
 * committed before) skips the pre-flight.
 */
function checkPreflightRules(
	code: ExitName,
	previous: number,
	slots: DeviceSlots | null,
	preflight: Preflight | null,
	fail: (m: string) => never,
): void {
	if (slots === null && preflight !== null) {
		fail("a preflight needs a readable slot record");
	}
	if (preflight !== null && !preflight.clean && code !== "no_valid_slot") {
		fail("a device that failed its pre-flight must not update");
	}
	const attempted = code === "passed" || code === "health_failed";
	if (attempted && preflight === null && previous !== 0) {
		fail("an update needs a clean pre-flight first");
	}
}

/** An object with exactly these keys, or fail. */
function exact(
	v: unknown,
	keys: readonly string[],
	what: string,
	fail: (m: string) => never,
): Record<string, unknown> {
	if (typeof v !== "object" || v === null || Array.isArray(v)) {
		fail(`bad ${what}`);
	}
	const got = Object.keys(v as object).sort();
	if (got.join() !== [...keys].sort().join()) fail(`bad ${what} fields`);
	return v as Record<string, unknown>;
}

const SHA384_HEX = /^[0-9a-f]{96}$/;
const ZERO_HASH = "0".repeat(96);

function validateSlot(
	v: unknown,
	what: string,
	fail: (m: string) => never,
): SlotReport {
	const s = exact(
		v,
		["status", "release", "manifestVersion", "packSha384"],
		what,
		fail,
	);
	if (
		s.status !== "empty" &&
		s.status !== "installed" &&
		s.status !== "failed"
	) {
		fail(`bad ${what} status`);
	}
	if (!isInt(s.release, 0, MAX_RELEASE)) fail(`bad ${what} release`);
	if (!isInt(s.manifestVersion, 0, Number.MAX_SAFE_INTEGER)) {
		fail(`bad ${what} manifest version`);
	}
	if (typeof s.packSha384 !== "string" || !SHA384_HEX.test(s.packSha384)) {
		fail(`bad ${what} hash`);
	}
	const empty = s.status === "empty";
	if (
		empty !==
		(s.release === 0 && s.manifestVersion === 0 && s.packSha384 === ZERO_HASH)
	) {
		fail(`${what} status does not match its contents`);
	}
	return {
		status: s.status as SlotReport["status"],
		release: s.release as number,
		manifestVersion: s.manifestVersion as number,
		packSha384: s.packSha384 as string,
	};
}

const slotName = (v: unknown, fail: (m: string) => never): SlotName =>
	v === "a" || v === "b" ? v : fail("bad slot name");

/** The slot record's own rules (strokepack keeps them; check them again). */
function validateSlots(
	v: unknown,
	fail: (m: string) => never,
): DeviceSlots | null {
	if (v === null) return null;
	const r = exact(
		v,
		["generation", "committed", "floor", "trial", "a", "b"],
		"slots",
		fail,
	);
	if (!isInt(r.generation, 0, Number.MAX_SAFE_INTEGER)) fail("bad generation");
	if (!isInt(r.floor, 0, MAX_RELEASE)) fail("bad floor");
	const committed = r.committed === null ? null : slotName(r.committed, fail);
	const a = validateSlot(r.a, "slot a", fail);
	const b = validateSlot(r.b, "slot b", fail);
	const bySlot = { a, b };
	if (committed === null) {
		if (r.floor !== 0) fail("a floor needs a committed slot");
	} else {
		const c = bySlot[committed];
		if (c.status !== "installed" || c.release !== r.floor) {
			fail("the committed slot does not match the floor");
		}
	}
	let trial: DeviceSlots["trial"] = null;
	if (r.trial !== null) {
		const t = exact(
			r.trial,
			["slot", "attemptsLeft", "attemptsUsed"],
			"trial",
			fail,
		);
		const slot = slotName(t.slot, fail);
		if (!isInt(t.attemptsLeft, 0, MAX_SLOT_ATTEMPTS)) fail("bad attempts");
		if (!isInt(t.attemptsUsed, 0, MAX_SLOT_ATTEMPTS)) fail("bad attempts");
		const total = (t.attemptsLeft as number) + (t.attemptsUsed as number);
		if (total < 1 || total > MAX_SLOT_ATTEMPTS) fail("bad attempts");
		const ts = bySlot[slot];
		if (
			slot === committed ||
			ts.status !== "installed" ||
			ts.release < (r.floor as number)
		) {
			fail("bad trial");
		}
		trial = {
			slot,
			attemptsLeft: t.attemptsLeft as number,
			attemptsUsed: t.attemptsUsed as number,
		};
	}
	return {
		generation: r.generation as number,
		committed,
		floor: r.floor as number,
		trial,
		a,
		b,
	};
}

/**
 * What each outcome must leave behind on an A/B device. A pass means the
 * new release is committed and runs; any failure after install means the
 * device is back on (or still on) its previous release.
 */
function checkSlotRules(
	code: ExitName,
	release: number,
	previous: number,
	slots: DeviceSlots | null,
	fail: (m: string) => never,
): void {
	if (slots === null) {
		// Only a device that can't read its own record may say so.
		if (
			!["auth_failed", "key_missing", "io_error", "internal"].includes(code)
		) {
			fail("this outcome needs the slot status");
		}
		return;
	}
	if (slots.floor < previous) fail("the floor went down");
	if (code === "passed") {
		if (slots.floor !== release || slots.trial !== null) {
			fail("passed needs the release committed");
		}
	} else if (code !== "already_newer" && slots.floor !== previous) {
		fail("a failed update must leave the previous release committed");
	}
	if (code === "health_failed") {
		if (slots.trial !== null) fail("health_failed must end the trial");
		const tried = [slots.a, slots.b].some(
			(s) => s.status === "failed" && s.release === release,
		);
		if (!tried) fail("health_failed needs the failed slot");
	}
}

const slotTuple = (s: SlotReport) => [
	s.status,
	s.release,
	s.manifestVersion,
	s.packSha384,
];

/**
 * The exact bytes that are signed: fixed field order, no whitespace. v2
 * adds the slot status and a different label, so a signature over one
 * version can never be read as the other.
 */
export function canonicalReport(r: UpdateReport): Uint8Array {
	const slots =
		r.slots === undefined || r.slots === null
			? null
			: [
					r.slots.generation,
					r.slots.committed,
					r.slots.floor,
					r.slots.trial === null
						? null
						: [
								r.slots.trial.slot,
								r.slots.trial.attemptsLeft,
								r.slots.trial.attemptsUsed,
							],
					slotTuple(r.slots.a),
					slotTuple(r.slots.b),
				];
	return new TextEncoder().encode(
		JSON.stringify([
			r.v === 2 ? "strokepack-report-v2" : "strokepack-report",
			r.v,
			r.deviceId,
			r.seq,
			r.release,
			r.previous,
			r.code,
			r.exit,
			r.ms,
			r.health === null ? null : [r.health.passed, r.health.total],
			r.attempts,
			r.fallback,
			r.sentAt,
			...(r.v === 2
				? [
						slots,
						r.preflight === undefined || r.preflight === null
							? null
							: [r.preflight.clean, r.preflight.committed, r.preflight.trial],
					]
				: []),
		]),
	);
}
