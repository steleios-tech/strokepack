import { createHash, type KeyObject } from "node:crypto";
import { type Capabilities, validCapabilities } from "../agent/DeviceAgent.ts";
import { isDeviceId } from "../agent/Report.ts";

/**
 * The fleet server's device registry: who may report, with which key, and
 * what each device can verify (its hash suites and floor) and is bound with
 * (its binding profile). Offers are targeted from it (Targeting.ts), and
 * ReportService and SeqRecoveryService look keys up in it, so a revoked
 * device is refused at once.
 *
 * Enrolment, updates and revocation are operator actions. Who may do them
 * is decided by the server's auth middleware (RBAC) before this service
 * runs; the service validates every change again, refuses any it can't
 * apply, and records each one, with the operator, in its own append-only,
 * hash-chained log. The registry sits behind the DeviceRegistry interface:
 * in memory here, PostgreSQL (with migrations) on a real server.
 */

/** Binding profiles, as strokepack names them (docs/device-binding.md). */
export type Profile = "hardware" | "keyfile" | "dev";

export interface DeviceRecord {
	deviceId: string;
	/** The device's ML-DSA-87 report key (public). */
	publicKey: KeyObject;
	capabilities: Capabilities;
	/** The profile the device was provisioned at (the operator's record). */
	profile: Profile;
	status: "active" | "revoked";
	enrolledAt: string;
	updatedAt: string;
}

/** One change to the registry. */
export interface RegistryEvent {
	n: number;
	at: string;
	/** The operator who made the change (from the auth middleware). */
	actor: string;
	action: "enrol" | "update" | "revoke";
	deviceId: string;
	/** SHA-384 of the public key (SPKI DER), so a key change is visible. */
	keySha384: string;
	/** SHA-384(previous hash + this event). */
	hash: string;
}

/** Where device records and registry events live. */
export interface DeviceRegistry {
	get(deviceId: string): DeviceRecord | undefined;
	all(): readonly DeviceRecord[];
	put(record: DeviceRecord): void;
	appendEvent(e: Omit<RegistryEvent, "n" | "hash">): RegistryEvent;
	events(): readonly RegistryEvent[];
}

export class EnrolmentError extends Error {
	override readonly name = "EnrolmentError";
}

const GENESIS = "0".repeat(96);
const ACTOR = /^[a-z0-9][a-z0-9._@+-]{0,511}$/i;

export function eventHash(
	prev: string,
	e: Omit<RegistryEvent, "hash">,
): string {
	return createHash("sha384")
		.update(prev)
		.update(
			JSON.stringify([e.n, e.at, e.actor, e.action, e.deviceId, e.keySha384]),
		)
		.digest("hex");
}

/** True when no registry event was changed, removed or reordered. */
export function verifyEventChain(events: readonly RegistryEvent[]): boolean {
	let prev = GENESIS;
	for (const [i, e] of events.entries()) {
		if (e.n !== i + 1 || e.hash !== eventHash(prev, e)) return false;
		prev = e.hash;
	}
	return true;
}

export function keySha384(key: KeyObject): string {
	return createHash("sha384")
		.update(key.export({ type: "spki", format: "der" }))
		.digest("hex");
}

export class InMemoryDeviceRegistry implements DeviceRegistry {
	private readonly records = new Map<string, DeviceRecord>();
	private readonly log: RegistryEvent[] = [];

	get(deviceId: string): DeviceRecord | undefined {
		return this.records.get(deviceId);
	}

	all(): readonly DeviceRecord[] {
		return [...this.records.values()];
	}

	put(record: DeviceRecord): void {
		this.records.set(record.deviceId, Object.freeze({ ...record }));
	}

	appendEvent(e: Omit<RegistryEvent, "n" | "hash">): RegistryEvent {
		const prev = this.log.at(-1)?.hash ?? GENESIS;
		const base = { ...e, n: this.log.length + 1 };
		const event: RegistryEvent = { ...base, hash: eventHash(prev, base) };
		this.log.push(Object.freeze(event));
		return event;
	}

	events(): readonly RegistryEvent[] {
		return this.log;
	}
}

function validProfile(p: unknown): Profile {
	if (p === "hardware" || p === "keyfile" || p === "dev") return p;
	throw new EnrolmentError("profile must be hardware, keyfile or dev");
}

function validKey(k: unknown): KeyObject {
	if (
		typeof k !== "object" ||
		k === null ||
		(k as KeyObject).type !== "public" ||
		(k as KeyObject).asymmetricKeyType !== "ml-dsa-87"
	) {
		// CNSA 2.0: device reports are ML-DSA-87 (v2) only.
		throw new EnrolmentError("a device enrols with an ML-DSA-87 public key");
	}
	return k as KeyObject;
}

function validActor(a: unknown): string {
	if (typeof a !== "string" || !ACTOR.test(a)) {
		throw new EnrolmentError("actor must name the operator");
	}
	return a;
}

/**
 * Registry changes, each validated and logged. `profiles` limits what this
 * fleet accepts: a production fleet passes ["hardware"] (or ["hardware",
 * "keyfile"] while devices without a TPM remain), so a dev-profile device
 * can't be enrolled into it.
 */
export class EnrolmentService {
	private readonly profiles: ReadonlySet<Profile>;

	constructor(
		private readonly registry: DeviceRegistry,
		opts: { profiles?: readonly Profile[] } = {},
	) {
		const p = (opts.profiles ?? ["hardware", "keyfile", "dev"]).map(
			validProfile,
		);
		if (p.length === 0) throw new EnrolmentError("allow at least one profile");
		this.profiles = new Set(p);
	}

	enrol(
		actor: string,
		input: {
			deviceId: unknown;
			publicKey: unknown;
			capabilities: unknown;
			profile: unknown;
		},
		now: Date = new Date(),
	): DeviceRecord {
		const who = validActor(actor);
		if (!isDeviceId(input.deviceId)) throw new EnrolmentError("bad device id");
		if (this.registry.get(input.deviceId) !== undefined) {
			// A device id is never reused, not even after revocation: old
			// reports and audit entries must keep naming one device.
			throw new EnrolmentError("device id already enrolled");
		}
		const record: DeviceRecord = {
			deviceId: input.deviceId,
			publicKey: validKey(input.publicKey),
			capabilities: this.caps(input.capabilities),
			profile: this.profile(input.profile),
			status: "active",
			enrolledAt: now.toISOString(),
			updatedAt: now.toISOString(),
		};
		const fingerprint = keySha384(record.publicKey);
		if (
			this.registry.all().some((r) => keySha384(r.publicKey) === fingerprint)
		) {
			throw new EnrolmentError("this key is already enrolled for a device");
		}
		this.registry.put(record);
		this.log(who, "enrol", record, now);
		return record;
	}

	/**
	 * A device's firmware or hardware changed: new capabilities or profile.
	 * The key stays; a new key means revoking and enrolling a new id.
	 */
	update(
		actor: string,
		deviceId: string,
		change: { capabilities?: unknown; profile?: unknown },
		now: Date = new Date(),
	): DeviceRecord {
		const who = validActor(actor);
		const old = this.active(deviceId);
		if (change.capabilities === undefined && change.profile === undefined) {
			throw new EnrolmentError("nothing to update");
		}
		const record: DeviceRecord = {
			...old,
			...(change.capabilities === undefined
				? {}
				: { capabilities: this.caps(change.capabilities) }),
			...(change.profile === undefined
				? {}
				: { profile: this.profile(change.profile) }),
			updatedAt: now.toISOString(),
		};
		this.registry.put(record);
		this.log(who, "update", record, now);
		return record;
	}

	/** The device (a lost or captured one) may no longer report: at once. */
	revoke(
		actor: string,
		deviceId: string,
		now: Date = new Date(),
	): DeviceRecord {
		const who = validActor(actor);
		const record: DeviceRecord = {
			...this.active(deviceId),
			status: "revoked",
			updatedAt: now.toISOString(),
		};
		this.registry.put(record);
		this.log(who, "revoke", record, now);
		return record;
	}

	/** Report keys of active devices only (for ReportService). */
	keys(): DeviceKeys {
		const registry = this.registry;
		const active = (id: string) => {
			const r = registry.get(id);
			return r?.status === "active" ? r.publicKey : undefined;
		};
		return {
			get: active,
			*entries() {
				for (const r of registry.all()) {
					if (r.status === "active") yield [r.deviceId, r.publicKey];
				}
			},
		};
	}

	private active(deviceId: string): DeviceRecord {
		const r = this.registry.get(deviceId);
		if (r === undefined) throw new EnrolmentError("device not enrolled");
		if (r.status !== "active") throw new EnrolmentError("device is revoked");
		return r;
	}

	private caps(c: unknown): Capabilities {
		try {
			return validCapabilities(c);
		} catch (e) {
			throw new EnrolmentError(String((e as Error).message));
		}
	}

	private profile(p: unknown): Profile {
		const profile = validProfile(p);
		if (!this.profiles.has(profile)) {
			throw new EnrolmentError(`this fleet does not accept profile ${profile}`);
		}
		return profile;
	}

	private log(
		actor: string,
		action: RegistryEvent["action"],
		r: DeviceRecord,
		now: Date,
	): void {
		this.registry.appendEvent({
			at: now.toISOString(),
			actor,
			action,
			deviceId: r.deviceId,
			keySha384: keySha384(r.publicKey),
		});
	}
}

/** Report keys by device id: a Map, or the registry's live view. */
export interface DeviceKeys {
	get(deviceId: string): KeyObject | undefined;
	entries(): Iterable<[string, KeyObject]>;
}
