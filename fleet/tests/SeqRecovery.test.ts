import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import {
	canonicalAnswer,
	makeRequest,
	openAnswer,
	type SeqAnswer,
	SeqRecoveryError,
} from "../agent/SeqRecovery.ts";
import { InMemoryReportStore } from "../server/ReportStore.ts";
import { SeqRecoveryService } from "../server/SeqRecoveryService.ts";
import { pqKeys } from "./helpers.ts";

/**
 * Report sequence recovery, protocol level: the server answers only fresh,
 * signed requests from enrolled devices, once per nonce and within its rate;
 * the device accepts only the server's signed answer to its own request.
 */
const T = new Date("2026-12-14T12:00:00Z");
const device = pqKeys();
const server = pqKeys();

const setup = (opts = {}) => {
	const store = new InMemoryReportStore();
	const keys = new Map([["edge-001", device.publicKey]]);
	const svc = new SeqRecoveryService(keys, store, server.privateKey, opts);
	return { store, svc };
};

const reasonOf = (fn: () => unknown) => {
	try {
		fn();
		return "accepted";
	} catch (e) {
		return e instanceof SeqRecoveryError ? e.reason : `untyped: ${e}`;
	}
};

describe("the server side", () => {
	test("answers a fresh request with the last accepted seq, signed", () => {
		const { svc, store } = setup();
		const { body, nonce } = makeRequest("edge-001", device.privateKey, T);
		const res = svc.answer(body, T);
		expect(res.ok).toBe(true);
		if (!res.ok) return;
		expect(res.lastSeq).toBe(0);
		const a = openAnswer(
			res.body,
			{ deviceId: "edge-001", nonce },
			server.publicKey,
		);
		expect(a).toMatchObject({ deviceId: "edge-001", nonce, lastSeq: 0 });
		expect(store.audit().at(-1)).toMatchObject({
			accepted: true,
			reason: "seq_recovery",
		});
	});

	test.each<[string, (s: ReturnType<typeof setup>) => string, string]>([
		["not JSON", () => "{{", "invalid"],
		["an oversized body", () => "x".repeat(16 * 1024 + 1), "too_large"],
		[
			"an extra field",
			() => {
				const b = JSON.parse(
					makeRequest("edge-001", device.privateKey, T).body,
				);
				b.message.lastSeq = 9;
				return JSON.stringify(b);
			},
			"invalid",
		],
		[
			"an unenrolled device",
			() => makeRequest("edge-999", device.privateKey, T).body,
			"unknown_device",
		],
		[
			"another device's key",
			() => makeRequest("edge-001", pqKeys().privateKey, T).body,
			"bad_signature",
		],
		[
			"an edited request",
			() => {
				const b = JSON.parse(
					makeRequest("edge-001", device.privateKey, T).body,
				);
				b.message.nonce = "0".repeat(64);
				return JSON.stringify(b);
			},
			"bad_signature",
		],
		[
			"a stale request",
			() =>
				makeRequest(
					"edge-001",
					device.privateKey,
					new Date(T.getTime() - 10 * 60_000),
				).body,
			"stale",
		],
	])("refuses %s, and audits it", (_, body, why) => {
		const s = setup();
		const res = s.svc.answer(body(s), T);
		expect(res).toEqual({ ok: false, reason: why });
		expect(s.store.audit().at(-1)).toMatchObject({
			accepted: false,
			reason: `seq_recovery:${why}`,
		});
	});

	test("each request is answered once; then the rate limit holds", () => {
		const { svc } = setup({ rateLimit: 2 });
		const first = makeRequest("edge-001", device.privateKey, T).body;
		expect(svc.answer(first, T).ok).toBe(true);
		expect(svc.answer(first, T)).toEqual({ ok: false, reason: "replay" });
		expect(
			svc.answer(makeRequest("edge-001", device.privateKey, T).body, T).ok,
		).toBe(true);
		expect(
			svc.answer(makeRequest("edge-001", device.privateKey, T).body, T),
		).toEqual({
			ok: false,
			reason: "rate_limited",
		});
		// A new window: allowed again.
		const later = new Date(T.getTime() + 3_600_000);
		expect(
			svc.answer(makeRequest("edge-001", device.privateKey, later).body, later)
				.ok,
		).toBe(true);
	});

	test("ML-DSA-87 keys only, and sane options", () => {
		const ed = generateKeyPairSync("ed25519");
		const store = new InMemoryReportStore();
		expect(
			() => new SeqRecoveryService(new Map(), store, ed.privateKey),
		).toThrow("ML-DSA-87");
		expect(
			() => new SeqRecoveryService(new Map(), store, server.publicKey),
		).toThrow("ML-DSA-87");
		expect(
			() =>
				new SeqRecoveryService(new Map(), store, server.privateKey, {
					rateLimit: 0,
				}),
		).toThrow();
		expect(() => makeRequest("edge-001", ed.privateKey, T)).toThrow(
			"ML-DSA-87",
		);
	});
});

describe("the device side", () => {
	const answer = (over: Partial<SeqAnswer> = {}, key = server.privateKey) => {
		const message: SeqAnswer = {
			v: 1,
			deviceId: "edge-001",
			nonce: "a".repeat(64),
			lastSeq: 41,
			at: T.toISOString(),
			...over,
		};
		return JSON.stringify({
			message,
			signature: sign(null, canonicalAnswer(message), key).toString("base64"),
		});
	};
	const want = { deviceId: "edge-001", nonce: "a".repeat(64) };

	test("accepts the server's answer to its own request", () => {
		expect(openAnswer(answer(), want, server.publicKey).lastSeq).toBe(41);
	});

	test.each<[string, () => string, string]>([
		[
			"an answer for another request (replayed)",
			() => answer({ nonce: "b".repeat(64) }),
			"replay",
		],
		[
			"an answer for another device",
			() => answer({ deviceId: "edge-002" }),
			"wrong_device",
		],
		[
			"an answer signed by someone else",
			() => answer({}, pqKeys().privateKey),
			"bad_signature",
		],
		[
			"an answer with its count lowered",
			() => {
				const b = JSON.parse(answer());
				b.message.lastSeq = 1;
				return JSON.stringify(b);
			},
			"bad_signature",
		],
		["a negative count", () => answer({ lastSeq: -1 }), "invalid"],
		["a fractional count", () => answer({ lastSeq: 1.5 }), "invalid"],
		[
			"no signature",
			() =>
				JSON.stringify({
					message: JSON.parse(answer()).message,
					signature: "",
				}),
			"bad_signature",
		],
	])("refuses %s", (_, body, why) => {
		expect(reasonOf(() => openAnswer(body(), want, server.publicKey))).toBe(
			why,
		);
	});

	test("verifies with an ML-DSA-87 public key only", () => {
		expect(() => openAnswer(answer(), want, server.privateKey)).toThrow(
			"ML-DSA-87",
		);
	});
});
