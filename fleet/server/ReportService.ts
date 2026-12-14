import { type KeyObject, verify } from "node:crypto";
import {
	canonicalReport,
	ED25519_SIGNATURE_BYTES,
	MAX_REPORT_BYTES,
	ML_DSA_87_SIGNATURE_BYTES,
	ReportError,
	type UpdateReport,
	validateReport,
} from "../agent/Report.ts";
import type { DeviceKeys } from "./Enrolment.ts";
import type { ReportStore } from "./ReportStore.ts";

export interface ReceiveResult {
	accepted: boolean;
	reason: string;
	deviceId: string | null;
}

export interface ServiceOptions {
	/** Reports per device per window; default 20 per 60 s. */
	rateLimit?: number;
	rateWindowMs?: number;
	/** How far a report's sentAt may be from the server clock; default 5 min. */
	maxSkewMs?: number;
	/** Block a device after this many rate-limited reports; default 5. */
	blockAfter?: number;
	/**
	 * CNSA 2.0 profile: accept only devices enrolled with an ML-DSA-87 key
	 * (v2 reports). Ed25519 (v1) devices are refused, at enrolment and at
	 * every report. Default false (legacy fleets).
	 */
	requirePostQuantum?: boolean;
}

/** The report version and signature each enrolled key type allows. */
const SCHEMES: Record<string, { v: 1 | 2; bytes: number }> = {
	ed25519: { v: 1, bytes: ED25519_SIGNATURE_BYTES },
	"ml-dsa-87": { v: 2, bytes: ML_DSA_87_SIGNATURE_BYTES },
};

/** Strict base64 of exactly `bytes` bytes (canonical padding). */
function decodeSignature(sig: unknown, bytes: number): Buffer | null {
	if (typeof sig !== "string") return null;
	const chars = Math.ceil(bytes / 3) * 4;
	if (sig.length !== chars || !/^[A-Za-z0-9+/]+={0,2}$/.test(sig)) return null;
	const b = Buffer.from(sig, "base64");
	// Re-encoding must give the same text: no non-canonical padding bits.
	if (b.length !== bytes || b.toString("base64") !== sig) return null;
	return b;
}

/**
 * Receives status reports. Every report is checked in full: size, shape,
 * enrolled device, rate, signature, replay, clock. Every attempt, accepted
 * or not, goes into the append-only audit log.
 */
export class ReportService {
	private readonly windows = new Map<
		string,
		{ start: number; count: number }
	>();
	private readonly rateLimit: number;
	private readonly rateWindowMs: number;
	private readonly maxSkewMs: number;
	private readonly blockAfter: number;
	private readonly strikes = new Map<string, number>();
	private readonly blockedIds = new Set<string>();
	private readonly requirePostQuantum: boolean;

	constructor(
		/** Enrolled report keys: a Map, or EnrolmentService.keys() (live). */
		private readonly devices: DeviceKeys,
		private readonly store: ReportStore,
		opts: ServiceOptions = {},
	) {
		this.rateLimit = opts.rateLimit ?? 20;
		this.rateWindowMs = opts.rateWindowMs ?? 60_000;
		this.maxSkewMs = opts.maxSkewMs ?? 5 * 60_000;
		this.blockAfter = opts.blockAfter ?? 5;
		if (!Number.isInteger(this.blockAfter) || this.blockAfter < 1) {
			throw new Error("blockAfter must be a whole number from 1");
		}
		this.requirePostQuantum = opts.requirePostQuantum === true;
		for (const [id, key] of devices.entries()) {
			if (!this.keyAllowed(key)) {
				throw new Error(`device ${id} is enrolled with a key not allowed here`);
			}
		}
	}

	/** Public keys of an allowed type only; ML-DSA-87 only when required. */
	private keyAllowed(key: KeyObject): boolean {
		const t = key.type === "public" ? key.asymmetricKeyType : undefined;
		if (t === undefined || !(t in SCHEMES)) return false;
		return !this.requirePostQuantum || t === "ml-dsa-87";
	}

	receive(body: string, now: Date = new Date()): ReceiveResult {
		let deviceId: string | null = null;
		try {
			const report = this.check(body, now, (id) => {
				deviceId = id;
			});
			this.store.saveReport(report, now.toISOString());
			return this.audit(now, report.deviceId, true, "accepted");
		} catch (e) {
			const reason = e instanceof ReportError ? e.reason : "internal";
			return this.audit(now, deviceId, false, reason);
		}
	}

	private check(
		body: string,
		now: Date,
		seen: (id: string) => void,
	): UpdateReport {
		const reject = (reason: string, m: string): never => {
			throw new ReportError(reason, m);
		};
		if (new TextEncoder().encode(body).length > MAX_REPORT_BYTES) {
			reject("too_large", "report too large");
		}
		let parsed: unknown;
		try {
			parsed = JSON.parse(body);
		} catch {
			reject("invalid", "not JSON");
		}
		const outer = parsed as { report?: unknown; signature?: unknown };
		if (typeof outer !== "object" || outer === null || Array.isArray(outer)) {
			reject("invalid", "not an object");
		}
		const report = validateReport(outer.report);
		seen(report.deviceId);

		const key = this.devices.get(report.deviceId);
		if (key === undefined) reject("unknown_device", "device not enrolled");
		if (!this.keyAllowed(key as KeyObject)) {
			reject("key_not_allowed", "device key type is not allowed");
		}
		// The enrolled key fixes the version: an ML-DSA-87 device can never
		// be talked down to an Ed25519 (v1) report.
		const scheme = SCHEMES[(key as KeyObject).asymmetricKeyType as string];
		if (scheme === undefined || report.v !== scheme.v) {
			reject("wrong_version", "report version does not match the device key");
		}
		// Signature before rate limit: otherwise anyone could flood reports
		// claiming a real device's id and lock that device out. (Unsigned
		// floods are limited per source address in front of this service.)
		const sig = decodeSignature(outer.signature, scheme?.bytes ?? 0);
		if (
			sig === null ||
			!verify(null, canonicalReport(report), key as KeyObject, sig)
		) {
			reject("bad_signature", "signature does not verify");
		}
		// Blocking and rate limits come after the signature check, so only
		// the device itself (or whoever holds its key) can trigger them.
		if (this.blockedIds.has(report.deviceId)) {
			reject("blocked", "device is blocked");
		}
		if (!this.allow(report.deviceId, now.getTime())) {
			const strikes = (this.strikes.get(report.deviceId) ?? 0) + 1;
			this.strikes.set(report.deviceId, strikes);
			if (strikes >= this.blockAfter) this.blockedIds.add(report.deviceId);
			reject("rate_limited", "too many reports");
		}
		if (report.seq <= this.store.lastSeq(report.deviceId)) {
			reject("replay", "seq not newer than the last report");
		}
		if (Math.abs(Date.parse(report.sentAt) - now.getTime()) > this.maxSkewMs) {
			reject("stale", "sentAt too far from server time");
		}
		return report;
	}

	/** Devices blocked for flooding, until an operator unblocks them. */
	blocked(): string[] {
		return [...this.blockedIds].sort();
	}

	/** Operator action: let a blocked device report again. */
	unblock(deviceId: string): boolean {
		this.strikes.delete(deviceId);
		return this.blockedIds.delete(deviceId);
	}

	private allow(deviceId: string, t: number): boolean {
		const w = this.windows.get(deviceId);
		if (w === undefined || t - w.start >= this.rateWindowMs) {
			this.windows.set(deviceId, { start: t, count: 1 });
			return true;
		}
		w.count++;
		return w.count <= this.rateLimit;
	}

	private audit(
		now: Date,
		deviceId: string | null,
		accepted: boolean,
		reason: string,
	): ReceiveResult {
		this.store.appendAudit({
			at: now.toISOString(),
			deviceId,
			accepted,
			reason,
		});
		return { accepted, reason, deviceId };
	}
}
