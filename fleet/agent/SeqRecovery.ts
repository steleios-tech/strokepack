import { type KeyObject, randomBytes, sign, verify } from "node:crypto";
import { isDeviceId, ML_DSA_87_SIGNATURE_BYTES } from "./Report.ts";

/**
 * Report sequence recovery: a device whose stored report counter was lost
 * or damaged asks the fleet server for the last number it accepted, and
 * carries on above it. Without this, a device that restarted at 1 would
 * have every report refused as a replay until it passed its old count.
 *
 *   device -> server   request {deviceId, nonce, sentAt}, signed with the
 *                      device's ML-DSA-87 report key
 *   server -> device   answer {deviceId, nonce, lastSeq, at}, signed with
 *                      the server's ML-DSA-87 key
 *
 * This file is the protocol and the device side; the server side is
 * fleet/server/SeqRecoveryService.ts.
 *
 * The device's signature proves the request is the device's; the server
 * checks it fresh, and each nonce is answered once. The server's signature,
 * over the device's own fresh nonce, proves the answer is the server's and
 * is not an old one replayed: a forged or replayed answer is refused, so
 * nobody between them can push the device's counter down (which would
 * silence it). The server's public key is installed on each device at
 * provisioning. Both messages are domain-separated, so neither signature
 * can be passed off as a report or as the other message.
 */

export const SEQ_PROTOCOL = 1;
export const MAX_SEQ_MESSAGE_BYTES = 16 * 1024;
const REQUEST_DOMAIN = "strokepack/seq-recovery/request/v1\0";
const ANSWER_DOMAIN = "strokepack/seq-recovery/answer/v1\0";
const NONCE = /^[0-9a-f]{64}$/;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

export interface SeqRequest {
	v: 1;
	deviceId: string;
	/** 32 random bytes from the device, lower-case hex. */
	nonce: string;
	sentAt: string;
}

export interface SeqAnswer {
	v: 1;
	deviceId: string;
	/** The request's nonce, echoed: binds the answer to that request. */
	nonce: string;
	/** The last report seq the server accepted from the device (0: none). */
	lastSeq: number;
	at: string;
}

export interface SignedMessage<T> {
	message: T;
	signature: string;
}

export class SeqRecoveryError extends Error {
	override readonly name = "SeqRecoveryError";
	constructor(
		readonly reason: string,
		message: string,
	) {
		super(message);
	}
}

export const fail = (reason: string, m: string): never => {
	throw new SeqRecoveryError(reason, m);
};

export function canonicalRequest(r: SeqRequest): Uint8Array {
	return new TextEncoder().encode(
		REQUEST_DOMAIN + JSON.stringify([r.v, r.deviceId, r.nonce, r.sentAt]),
	);
}

export function canonicalAnswer(a: SeqAnswer): Uint8Array {
	return new TextEncoder().encode(
		ANSWER_DOMAIN + JSON.stringify([a.v, a.deviceId, a.nonce, a.lastSeq, a.at]),
	);
}

function exactKeys(o: Record<string, unknown>, keys: string[]): void {
	if (Object.keys(o).sort().join() !== [...keys].sort().join()) {
		fail("invalid", `must have exactly ${keys.join(", ")}`);
	}
}

function object(x: unknown): Record<string, unknown> {
	if (typeof x !== "object" || x === null || Array.isArray(x)) {
		fail("invalid", "not an object");
	}
	return x as Record<string, unknown>;
}

function time(x: unknown): string {
	if (
		typeof x !== "string" ||
		!ISO_UTC.test(x) ||
		Number.isNaN(Date.parse(x))
	) {
		fail("invalid", "bad time");
	}
	return x as string;
}

export function validRequest(x: unknown): SeqRequest {
	const o = object(x);
	exactKeys(o, ["v", "deviceId", "nonce", "sentAt"]);
	if (o.v !== SEQ_PROTOCOL) fail("invalid", "unknown version");
	if (!isDeviceId(o.deviceId)) fail("invalid", "bad deviceId");
	if (typeof o.nonce !== "string" || !NONCE.test(o.nonce)) {
		fail("invalid", "bad nonce");
	}
	return {
		v: 1,
		deviceId: o.deviceId as string,
		nonce: o.nonce as string,
		sentAt: time(o.sentAt),
	};
}

export function validAnswer(x: unknown): SeqAnswer {
	const o = object(x);
	exactKeys(o, ["v", "deviceId", "nonce", "lastSeq", "at"]);
	if (o.v !== SEQ_PROTOCOL) fail("invalid", "unknown version");
	if (!isDeviceId(o.deviceId)) fail("invalid", "bad deviceId");
	if (typeof o.nonce !== "string" || !NONCE.test(o.nonce)) {
		fail("invalid", "bad nonce");
	}
	if (
		typeof o.lastSeq !== "number" ||
		!Number.isSafeInteger(o.lastSeq) ||
		o.lastSeq < 0
	) {
		fail("invalid", "bad lastSeq");
	}
	return {
		v: 1,
		deviceId: o.deviceId as string,
		nonce: o.nonce as string,
		lastSeq: o.lastSeq as number,
		at: time(o.at),
	};
}

/** Strict base64 of one ML-DSA-87 signature. */
export function signatureBytes(sig: unknown): Buffer {
	const chars = Math.ceil(ML_DSA_87_SIGNATURE_BYTES / 3) * 4;
	if (
		typeof sig !== "string" ||
		sig.length !== chars ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(sig)
	) {
		fail("bad_signature", "malformed signature");
	}
	const b = Buffer.from(sig as string, "base64");
	if (b.length !== ML_DSA_87_SIGNATURE_BYTES || b.toString("base64") !== sig) {
		fail("bad_signature", "malformed signature");
	}
	return b;
}

/** Parses a signed message: size, JSON, exact shape. */
export function parseSigned(body: string): {
	message: unknown;
	signature: unknown;
} {
	if (new TextEncoder().encode(body).length > MAX_SEQ_MESSAGE_BYTES) {
		fail("too_large", "message too large");
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(body);
	} catch {
		fail("invalid", "not JSON");
	}
	const o = object(parsed);
	exactKeys(o, ["message", "signature"]);
	return { message: o.message, signature: o.signature };
}

export const isPq = (k: KeyObject, type: "public" | "private") =>
	k.type === type && k.asymmetricKeyType === "ml-dsa-87";

/** Device side: a fresh, signed request. Keep the nonce to check the answer. */
export function makeRequest(
	deviceId: string,
	deviceKey: KeyObject,
	now: Date = new Date(),
): { body: string; nonce: string } {
	if (!isPq(deviceKey, "private")) {
		throw new Error("requests are signed with the device's ML-DSA-87 key");
	}
	const message: SeqRequest = {
		v: 1,
		deviceId,
		nonce: randomBytes(32).toString("hex"),
		sentAt: now.toISOString(),
	};
	validRequest(message);
	const signature = sign(null, canonicalRequest(message), deviceKey).toString(
		"base64",
	);
	return { body: JSON.stringify({ message, signature }), nonce: message.nonce };
}

/**
 * Device side: the answer to its own request, verified with the server's
 * public key. Anything else (another nonce, another device, a bad or
 * missing signature) is refused.
 */
export function openAnswer(
	body: string,
	expect: { deviceId: string; nonce: string },
	serverKey: KeyObject,
): SeqAnswer {
	if (!isPq(serverKey, "public")) {
		throw new Error("answers are verified with the server's ML-DSA-87 key");
	}
	const { message, signature } = parseSigned(body);
	const answer = validAnswer(message);
	if (answer.deviceId !== expect.deviceId) {
		fail("wrong_device", "answer is for another device");
	}
	if (answer.nonce !== expect.nonce) {
		fail("replay", "answer is not for this request");
	}
	if (
		!verify(null, canonicalAnswer(answer), serverKey, signatureBytes(signature))
	) {
		fail("bad_signature", "answer signature does not verify");
	}
	return answer;
}
