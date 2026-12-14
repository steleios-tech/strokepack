import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import type { Offer } from "../agent/DeviceAgent.ts";
import {
	EnrolmentError,
	EnrolmentService,
	InMemoryDeviceRegistry,
	verifyEventChain,
} from "../server/Enrolment.ts";
import { inventory } from "../server/FleetStatus.ts";
import { coverage, offerFor } from "../server/Targeting.ts";
import { pqKeys } from "./helpers.ts";

/**
 * The device registry: validated, logged enrolment, updates and
 * revocation; offers targeted from each device's capabilities; the
 * inventory the dashboard shows.
 */
const both = { hashes: ["sha384", "sha512"], minHash: "sha384" };
const sha512only = { hashes: ["sha384", "sha512"], minHash: "sha512" };
const old = { hashes: ["sha384"], minHash: "sha384" };
const T = new Date("2026-12-14T10:00:00Z");

const setup = (profiles?: ("hardware" | "keyfile" | "dev")[]) => {
	const registry = new InMemoryDeviceRegistry();
	const service = new EnrolmentService(registry, profiles ? { profiles } : {});
	const enrol = (
		id: string,
		capabilities: unknown = both,
		profile = "hardware",
	) =>
		service.enrol(
			"ada",
			{ deviceId: id, publicKey: pqKeys().publicKey, capabilities, profile },
			T,
		);
	return { registry, service, enrol };
};

describe("EnrolmentService", () => {
	test("enrols, updates and revokes, each logged with its operator", () => {
		const { registry, service, enrol } = setup();
		const r = enrol("edge-001");
		expect(r).toMatchObject({
			deviceId: "edge-001",
			status: "active",
			profile: "hardware",
		});
		service.update("grace", "edge-001", { capabilities: sha512only }, T);
		expect(registry.get("edge-001")?.capabilities.minHash).toBe("sha512");
		service.revoke("ada+grace", "edge-001", T);
		expect(registry.get("edge-001")?.status).toBe("revoked");
		expect(registry.events().map((e) => [e.action, e.actor])).toEqual([
			["enrol", "ada"],
			["update", "grace"],
			["revoke", "ada+grace"],
		]);
		expect(verifyEventChain(registry.events())).toBe(true);
	});

	test("revocation takes the key out of the live view at once", () => {
		const { service, enrol } = setup();
		const r = enrol("edge-002");
		const keys = service.keys();
		expect(keys.get("edge-002")).toBe(r.publicKey);
		service.revoke("ada", "edge-002", T);
		expect(keys.get("edge-002")).toBeUndefined();
		expect([...keys.entries()]).toHaveLength(0);
	});

	test.each<[string, (s: ReturnType<typeof setup>) => unknown]>([
		["a bad device id", (s) => s.enrol("Edge_1")],
		[
			"an Ed25519 key",
			(s) =>
				s.service.enrol("ada", {
					deviceId: "edge-003",
					publicKey: generateKeyPairSync("ed25519").publicKey,
					capabilities: both,
					profile: "hardware",
				}),
		],
		[
			"a private key",
			(s) =>
				s.service.enrol("ada", {
					deviceId: "edge-003",
					publicKey: pqKeys().privateKey,
					capabilities: both,
					profile: "hardware",
				}),
		],
		[
			"no key",
			(s) =>
				s.service.enrol("ada", {
					deviceId: "edge-003",
					publicKey: "key",
					capabilities: both,
					profile: "hardware",
				}),
		],
		[
			"SHA-256 capabilities",
			(s) => s.enrol("edge-003", { hashes: ["sha256"], minHash: "sha384" }),
		],
		[
			"an unmet floor",
			(s) => s.enrol("edge-003", { hashes: ["sha384"], minHash: "sha512" }),
		],
		["an unknown profile", (s) => s.enrol("edge-003", both, "prod")],
		[
			"an anonymous operator",
			(s) =>
				s.service.enrol("", {
					deviceId: "edge-003",
					publicKey: pqKeys().publicKey,
					capabilities: both,
					profile: "hardware",
				}),
		],
		[
			"an operator id with spaces",
			(s) =>
				s.service.enrol("a b", {
					deviceId: "edge-003",
					publicKey: pqKeys().publicKey,
					capabilities: both,
					profile: "hardware",
				}),
		],
		[
			"updating nothing",
			(s) => {
				s.enrol("edge-004");
				return s.service.update("ada", "edge-004", {});
			},
		],
		[
			"updating an unknown device",
			(s) => s.service.update("ada", "edge-404", { profile: "keyfile" }),
		],
		[
			"revoking twice",
			(s) => {
				s.enrol("edge-005");
				s.service.revoke("ada", "edge-005");
				return s.service.revoke("ada", "edge-005");
			},
		],
		[
			"updating a revoked device",
			(s) => {
				s.enrol("edge-006");
				s.service.revoke("ada", "edge-006");
				return s.service.update("ada", "edge-006", { profile: "keyfile" });
			},
		],
	])("refuses %s", (_, fn) => {
		const s = setup();
		expect(() => fn(s)).toThrow(EnrolmentError);
		// The refused change itself left no record and no log entry.
		expect(
			s.registry
				.events()
				.every((e) => e.action !== "update" || e.deviceId !== "edge-404"),
		).toBe(true);
		expect(s.registry.get("edge-003")).toBeUndefined();
	});

	test("an id or a key is never enrolled twice, not even after revocation", () => {
		const { service, enrol } = setup();
		const r = enrol("edge-010");
		service.revoke("ada", "edge-010", T);
		expect(() => enrol("edge-010")).toThrow("already enrolled");
		expect(() =>
			service.enrol("ada", {
				deviceId: "edge-011",
				publicKey: r.publicKey,
				capabilities: both,
				profile: "hardware",
			}),
		).toThrow("key is already enrolled");
	});

	test("a production fleet refuses weaker profiles", () => {
		const { enrol } = setup(["hardware"]);
		expect(() => enrol("edge-020", both, "keyfile")).toThrow(
			"does not accept profile keyfile",
		);
		expect(() => enrol("edge-021", both, "dev")).toThrow();
		expect(enrol("edge-022", both, "hardware").profile).toBe("hardware");
		expect(
			() =>
				new EnrolmentService(new InMemoryDeviceRegistry(), { profiles: [] }),
		).toThrow();
	});

	test("an edited registry log no longer verifies", () => {
		const { registry, enrol } = setup();
		enrol("edge-030");
		enrol("edge-031");
		const events = registry.events().map((e) => ({ ...e }));
		(events[1] as { actor: string }).actor = "mallory";
		expect(verifyEventChain(events)).toBe(false);
		expect(verifyEventChain(registry.events().slice(1))).toBe(false);
	});
});

describe("targeting and inventory", () => {
	const release: Offer = {
		release: 7,
		name: "app",
		variants: [
			{
				hash: "sha384",
				pack: "p384",
				manifest: "m384",
				digest: { alg: "sha384", hex: "a".repeat(96) },
			},
			{
				hash: "sha512",
				pack: "p512",
				manifest: "m512",
				digest: { alg: "sha512", hex: "b".repeat(128) },
			},
		],
	};

	test("each device is offered only the pack it takes", () => {
		const { registry, service, enrol } = setup();
		enrol("edge-101", both);
		enrol("edge-102", sha512only);
		enrol("edge-103", old, "keyfile");
		enrol("edge-104", both);
		service.revoke("ada", "edge-104", T);
		const offer = (id: string) => offerFor(registry.get(id) as never, release);
		expect(offer("edge-101")?.variants.map((v) => v.hash)).toEqual(["sha512"]);
		expect(offer("edge-102")?.variants.map((v) => v.hash)).toEqual(["sha512"]);
		expect(offer("edge-103")?.variants.map((v) => v.hash)).toEqual(["sha384"]);
		expect(offer("edge-104")).toBeNull();
		expect(coverage(registry.all(), release)).toEqual({
			bySuite: { sha512: ["edge-101", "edge-102"], sha384: ["edge-103"] },
			unservable: [],
			revoked: ["edge-104"],
		});
		// Published in SHA-384 only: the SHA-512-only device can't be served,
		// and the publisher sees it before the rollout.
		const only384 = { ...release, variants: [release.variants[0]] } as Offer;
		expect(coverage(registry.all(), only384).unservable).toEqual(["edge-102"]);
		expect(offerFor(registry.get("edge-102") as never, only384)).toBeNull();
	});

	test("the inventory counts profiles and hash support", () => {
		const { registry, service, enrol } = setup();
		enrol("edge-201", both, "hardware");
		enrol("edge-202", sha512only, "hardware");
		enrol("edge-203", old, "keyfile");
		enrol("edge-204", both, "dev");
		service.revoke("ada", "edge-204", T);
		expect(inventory(registry.all())).toEqual({
			active: 3,
			revoked: ["edge-204"],
			byProfile: { hardware: 2, keyfile: 1 },
			byMinHash: { sha384: 2, sha512: 1 },
			sha384Only: ["edge-203"],
		});
	});
});
