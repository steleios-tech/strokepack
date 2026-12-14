import { type KeyObject, sign, verify } from "node:crypto";
import {
	canonicalAnswer,
	canonicalRequest,
	fail,
	isPq,
	parseSigned,
	type SeqAnswer,
	SeqRecoveryError,
	signatureBytes,
	validRequest,
} from "../agent/SeqRecovery.ts";
import type { DeviceKeys } from "./Enrolment.ts";
import type { ReportStore } from "./ReportStore.ts";

/**
 * Report sequence recovery, server side (the protocol and the device side
 * are in fleet/agent/SeqRecovery.ts): answers a device's signed
 * request with the last report seq the server accepted from it, signed
 * with the server's ML-DSA-87 key and bound to the device's nonce.
 */
export interface SeqRecoveryOptions {
	/** How far a request's sentAt may be from the server clock; default 5 min. */
	maxSkewMs?: number;
	/** Requests answered per device per window; default 3 per hour. */
	rateLimit?: number;
	rateWindowMs?: number;
}

export type SeqRecoveryResult =
	| { ok: true; body: string; lastSeq: number }
	| { ok: false; reason: string };

/**
 * Server side. Every request is checked in full (size, shape, enrolled and
 * active device, signature, freshness, nonce never seen, rate), and every
 * attempt goes into the report audit log, answered or not.
 */
export class SeqRecoveryService {
	private readonly maxSkewMs: number;
	private readonly rateLimit: number;
	private readonly rateWindowMs: number;
	/** Nonces answered, with when they may be forgotten (past the skew window). */
	private readonly seen = new Map<string, number>();
	private readonly windows = new Map<
		string,
		{ start: number; count: number }
	>();

	constructor(
		private readonly devices: DeviceKeys,
		private readonly store: ReportStore,
		private readonly serverKey: KeyObject,
		opts: SeqRecoveryOptions = {},
	) {
		if (!isPq(serverKey, "private")) {
			throw new Error("the server signs answers with an ML-DSA-87 private key");
		}
		this.maxSkewMs = opts.maxSkewMs ?? 5 * 60_000;
		this.rateLimit = opts.rateLimit ?? 3;
		this.rateWindowMs = opts.rateWindowMs ?? 3_600_000;
		for (const [n, v] of [
			["maxSkewMs", this.maxSkewMs],
			["rateLimit", this.rateLimit],
			["rateWindowMs", this.rateWindowMs],
		] as const) {
			if (!Number.isSafeInteger(v) || v < 1) {
				throw new Error(`${n} must be a whole number from 1`);
			}
		}
	}

	answer(body: string, now: Date = new Date()): SeqRecoveryResult {
		let deviceId: string | null = null;
		try {
			const { message, signature } = parseSigned(body);
			const request = validRequest(message);
			deviceId = request.deviceId;
			const key = this.devices.get(request.deviceId);
			if (key === undefined) fail("unknown_device", "device not enrolled");
			if (
				!verify(
					null,
					canonicalRequest(request),
					key as KeyObject,
					signatureBytes(signature),
				)
			) {
				fail("bad_signature", "request signature does not verify");
			}
			const t = now.getTime();
			if (Math.abs(Date.parse(request.sentAt) - t) > this.maxSkewMs) {
				fail("stale", "sentAt too far from server time");
			}
			this.forgetOld(t);
			if (this.seen.has(request.nonce))
				fail("replay", "nonce already answered");
			if (!this.allow(request.deviceId, t)) {
				fail("rate_limited", "too many recovery requests");
			}
			this.seen.set(request.nonce, t + 2 * this.maxSkewMs);
			const answer: SeqAnswer = {
				v: 1,
				deviceId: request.deviceId,
				nonce: request.nonce,
				lastSeq: this.store.lastSeq(request.deviceId),
				at: now.toISOString(),
			};
			const sig = sign(null, canonicalAnswer(answer), this.serverKey);
			this.audit(now, deviceId, true, "seq_recovery");
			return {
				ok: true,
				lastSeq: answer.lastSeq,
				body: JSON.stringify({
					message: answer,
					signature: sig.toString("base64"),
				}),
			};
		} catch (e) {
			const reason = e instanceof SeqRecoveryError ? e.reason : "internal";
			this.audit(now, deviceId, false, `seq_recovery:${reason}`);
			return { ok: false, reason };
		}
	}

	private forgetOld(t: number): void {
		for (const [nonce, until] of this.seen)
			if (until < t) this.seen.delete(nonce);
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
	): void {
		this.store.appendAudit({
			at: now.toISOString(),
			deviceId,
			accepted,
			reason,
		});
	}
}
