import { createHash, type KeyObject, verify } from "node:crypto";
import { isDeviceId, ML_DSA_87_SIGNATURE_BYTES } from "../agent/Report.ts";

/**
 * Operator commands: how anyone changes the fleet. The fleet server is
 * command and control (rollouts, enrolment, revocation), so it is held to
 * the same CNSA 2.0 level as the devices: an operator's command is valid
 * only when it is signed with the operator's ML-DSA-87 key (kept on a
 * hardware token, never on the server), whatever session it arrives on.
 *
 * Each command is checked in full before anything runs: exact shape, its
 * own arguments, a short lifetime, a command id never seen before (no
 * replay), and enough approvals: distinct, active operators whose role
 * covers the command, each signature verified. Commands that can take
 * devices out of service or push code to them need two approvers; stopping
 * or pausing a rollout needs one, so a single operator can always halt.
 * Every attempt, accepted or refused, goes into an append-only,
 * hash-chained command log with its approvers.
 */

export type Role = "viewer" | "operator" | "admin";
const RANK: Readonly<Record<Role, number>> = {
	viewer: 0,
	operator: 1,
	admin: 2,
};

export type CommandKind =
	| "rollout_start"
	| "rollout_pause"
	| "rollout_stop"
	| "enrol"
	| "update_device"
	| "revoke"
	| "unblock";

/** Who may run each command, and how many must sign it. */
export const POLICY: Readonly<
	Record<CommandKind, { role: Role; approvals: number }>
> = {
	rollout_start: { role: "operator", approvals: 2 },
	rollout_pause: { role: "operator", approvals: 1 },
	rollout_stop: { role: "operator", approvals: 1 },
	enrol: { role: "admin", approvals: 2 },
	update_device: { role: "admin", approvals: 2 },
	revoke: { role: "admin", approvals: 2 },
	unblock: { role: "admin", approvals: 1 },
};

export type CommandArgs = Readonly<Record<string, string | number>>;

export interface Command {
	v: 1;
	/** 32 random bytes, lower-case hex: each command runs at most once. */
	id: string;
	kind: CommandKind;
	args: CommandArgs;
	issuedAt: string;
	expiresAt: string;
}

export interface Approval {
	operatorId: string;
	/** Base64 ML-DSA-87 signature over canonicalCommand(command). */
	signature: string;
}

export interface SignedCommand {
	command: Command;
	approvals: Approval[];
}

export interface Operator {
	operatorId: string;
	publicKey: KeyObject;
	role: Role;
	active: boolean;
}

export interface OperatorDirectory {
	get(operatorId: string): Operator | undefined;
}

export interface CommandLogEntry {
	n: number;
	at: string;
	commandId: string | null;
	kind: string | null;
	approvers: string[];
	accepted: boolean;
	reason: string;
	hash: string;
}

export interface CommandLog {
	append(e: Omit<CommandLogEntry, "n" | "hash">): CommandLogEntry;
	entries(): readonly CommandLogEntry[];
	/** Whether a command id was ever accepted (ids are never reused). */
	accepted(commandId: string): boolean;
}

export class CommandError extends Error {
	override readonly name = "CommandError";
	constructor(
		readonly reason: string,
		message: string,
	) {
		super(message);
	}
}

const DOMAIN = "strokepack/fleet-command/v1\0";
export const MAX_COMMAND_BYTES = 64 * 1024;
/** The longest a command may stay valid: approvers sign close to its use. */
export const MAX_COMMAND_LIFETIME_MS = 15 * 60_000;
const GENESIS = "0".repeat(96);
const HEX64 = /^[0-9a-f]{64}$/;
const OPERATOR_ID = /^[a-z0-9][a-z0-9._@-]{0,127}$/i;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const MAX_RELEASE = 1_000_000_000;

const fail = (reason: string, m: string): never => {
	throw new CommandError(reason, m);
};

/** The bytes approvers sign: domain, then every field in a fixed order. */
export function canonicalCommand(c: Command): Uint8Array {
	const args = Object.keys(c.args)
		.sort()
		.map((k) => [k, c.args[k]]);
	return new TextEncoder().encode(
		DOMAIN + JSON.stringify([c.v, c.id, c.kind, args, c.issuedAt, c.expiresAt]),
	);
}

const isRelease = (x: unknown) =>
	typeof x === "number" && Number.isInteger(x) && x >= 1 && x <= MAX_RELEASE;
const isB64 = (x: unknown, max: number) =>
	typeof x === "string" &&
	x.length > 0 &&
	x.length <= max &&
	/^[A-Za-z0-9+/]+={0,2}$/.test(x);

/** Each kind's arguments: exactly these, each of its type. */
const ARGS: Readonly<
	Record<CommandKind, Record<string, (x: unknown) => boolean>>
> = {
	rollout_start: { release: isRelease },
	rollout_pause: { release: isRelease },
	rollout_stop: { release: isRelease },
	enrol: {
		deviceId: isDeviceId,
		// SPKI DER of the device's ML-DSA-87 key, base64 (~3.5 KB).
		publicKey: (x) => isB64(x, 8192),
		// "sha384,sha512" and "sha384": the device's capabilities.
		hashes: (x) =>
			typeof x === "string" && /^sha(384|512)(,sha(384|512))?$/.test(x),
		minHash: (x) => x === "sha384" || x === "sha512",
		profile: (x) => x === "hardware" || x === "keyfile" || x === "dev",
	},
	update_device: {
		deviceId: isDeviceId,
		hashes: (x) =>
			typeof x === "string" && /^sha(384|512)(,sha(384|512))?$/.test(x),
		minHash: (x) => x === "sha384" || x === "sha512",
		profile: (x) => x === "hardware" || x === "keyfile" || x === "dev",
	},
	revoke: { deviceId: isDeviceId },
	unblock: { deviceId: isDeviceId },
};

function object(x: unknown, what: string): Record<string, unknown> {
	if (typeof x !== "object" || x === null || Array.isArray(x)) {
		fail("invalid", `${what} must be an object`);
	}
	return x as Record<string, unknown>;
}

function exactKeys(
	o: Record<string, unknown>,
	keys: readonly string[],
	what: string,
) {
	if (Object.keys(o).sort().join() !== [...keys].sort().join()) {
		fail("invalid", `${what} must have exactly ${keys.join(", ")}`);
	}
}

export function validCommand(x: unknown): Command {
	const o = object(x, "command");
	exactKeys(o, ["v", "id", "kind", "args", "issuedAt", "expiresAt"], "command");
	if (o.v !== 1) fail("invalid", "unknown command version");
	if (typeof o.id !== "string" || !HEX64.test(o.id)) fail("invalid", "bad id");
	if (typeof o.kind !== "string" || !(o.kind in POLICY)) {
		fail("invalid", "unknown command");
	}
	const kind = o.kind as CommandKind;
	const args = object(o.args, "args");
	const spec = ARGS[kind];
	exactKeys(args, Object.keys(spec), `${kind} args`);
	for (const [k, ok] of Object.entries(spec)) {
		if (!ok(args[k])) fail("invalid", `bad ${kind} argument ${k}`);
	}
	for (const t of ["issuedAt", "expiresAt"] as const) {
		if (typeof o[t] !== "string" || !ISO_UTC.test(o[t] as string)) {
			fail("invalid", `bad ${t}`);
		}
	}
	const issued = Date.parse(o.issuedAt as string);
	const expires = Date.parse(o.expiresAt as string);
	if (Number.isNaN(issued) || Number.isNaN(expires) || expires <= issued) {
		fail("invalid", "expiresAt must be after issuedAt");
	}
	if (expires - issued > MAX_COMMAND_LIFETIME_MS) {
		fail("invalid", "command lifetime over 15 minutes");
	}
	return {
		v: 1,
		id: o.id as string,
		kind,
		args: args as CommandArgs,
		issuedAt: o.issuedAt as string,
		expiresAt: o.expiresAt as string,
	};
}

function signatureBytes(sig: unknown): Buffer | null {
	const chars = Math.ceil(ML_DSA_87_SIGNATURE_BYTES / 3) * 4;
	if (typeof sig !== "string" || sig.length !== chars) return null;
	const b = Buffer.from(sig, "base64");
	return b.length === ML_DSA_87_SIGNATURE_BYTES && b.toString("base64") === sig
		? b
		: null;
}

export class InMemoryCommandLog implements CommandLog {
	private readonly log: CommandLogEntry[] = [];
	private readonly ids = new Set<string>();

	append(e: Omit<CommandLogEntry, "n" | "hash">): CommandLogEntry {
		const prev = this.log.at(-1)?.hash ?? GENESIS;
		const base = { ...e, approvers: [...e.approvers], n: this.log.length + 1 };
		const entry: CommandLogEntry = {
			...base,
			hash: commandLogHash(prev, base),
		};
		this.log.push(Object.freeze(entry));
		if (e.accepted && e.commandId !== null) this.ids.add(e.commandId);
		return entry;
	}

	entries(): readonly CommandLogEntry[] {
		return this.log;
	}

	accepted(commandId: string): boolean {
		return this.ids.has(commandId);
	}
}

export function commandLogHash(
	prev: string,
	e: Omit<CommandLogEntry, "hash">,
): string {
	return createHash("sha384")
		.update(prev)
		.update(
			JSON.stringify([
				e.n,
				e.at,
				e.commandId,
				e.kind,
				e.approvers,
				e.accepted,
				e.reason,
			]),
		)
		.digest("hex");
}

/** True when no command log entry was changed, removed or reordered. */
export function verifyCommandLog(entries: readonly CommandLogEntry[]): boolean {
	let prev = GENESIS;
	for (const [i, e] of entries.entries()) {
		if (e.n !== i + 1 || e.hash !== commandLogHash(prev, e)) return false;
		prev = e.hash;
	}
	return true;
}

export interface AuthorizedCommand {
	command: Command;
	/** The approvers, sorted: they are the actor in every record it changes. */
	approvers: string[];
}

/**
 * Checks signed commands (the server's command middleware): nothing
 * reaches a service unless this accepts it.
 */
export class CommandAuthorizer {
	constructor(
		private readonly operators: OperatorDirectory,
		private readonly log: CommandLog,
		private readonly opts: { maxSkewMs?: number } = {},
	) {}

	authorize(body: string, now: Date = new Date()): AuthorizedCommand {
		let id: string | null = null;
		let kind: string | null = null;
		let approvers: string[] = [];
		try {
			if (new TextEncoder().encode(body).length > MAX_COMMAND_BYTES) {
				fail("too_large", "command too large");
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(body);
			} catch {
				fail("invalid", "not JSON");
			}
			const outer = object(parsed, "signed command");
			exactKeys(outer, ["command", "approvals"], "signed command");
			const command = validCommand(outer.command);
			id = command.id;
			kind = command.kind;
			const t = now.getTime();
			const skew = this.opts.maxSkewMs ?? 2 * 60_000;
			if (Date.parse(command.issuedAt) - t > skew) {
				fail("stale", "issued in the future");
			}
			if (Date.parse(command.expiresAt) <= t)
				fail("expired", "command expired");
			if (this.log.accepted(command.id)) fail("replay", "command already run");
			approvers = this.approvals(command, outer.approvals);
			const entry = { command, approvers };
			this.record(now, id, kind, approvers, true, "accepted");
			return entry;
		} catch (e) {
			const reason = e instanceof CommandError ? e.reason : "internal";
			this.record(now, id, kind, approvers, false, reason);
			throw e instanceof CommandError
				? e
				: new CommandError("internal", String(e));
		}
	}

	/** Distinct, active operators of the needed role, each signature valid. */
	private approvals(command: Command, raw: unknown): string[] {
		const policy = POLICY[command.kind];
		if (!Array.isArray(raw) || raw.length === 0 || raw.length > 8) {
			fail("invalid", "approvals must list 1 to 8 signatures");
		}
		const bytes = canonicalCommand(command);
		const seen = new Set<string>();
		for (const a of raw as unknown[]) {
			const o = object(a, "approval");
			exactKeys(o, ["operatorId", "signature"], "approval");
			if (typeof o.operatorId !== "string" || !OPERATOR_ID.test(o.operatorId)) {
				fail("invalid", "bad operatorId");
			}
			const id = o.operatorId as string;
			if (seen.has(id)) fail("duplicate_approver", `${id} approved twice`);
			const op = this.operators.get(id);
			if (op === undefined || !op.active) {
				fail("unknown_operator", `${id} is not an active operator`);
			}
			const operator = op as Operator;
			if (
				operator.publicKey.type !== "public" ||
				operator.publicKey.asymmetricKeyType !== "ml-dsa-87"
			) {
				fail("key_not_allowed", "operators sign with ML-DSA-87 only");
			}
			if (RANK[operator.role] < RANK[policy.role]) {
				fail("forbidden", `${id} (${operator.role}) may not ${command.kind}`);
			}
			const sig = signatureBytes(o.signature);
			if (sig === null || !verify(null, bytes, operator.publicKey, sig)) {
				fail("bad_signature", `${id}'s signature does not verify`);
			}
			seen.add(id);
		}
		if (seen.size < policy.approvals) {
			fail(
				"needs_approval",
				`${command.kind} needs ${policy.approvals} approvers, has ${seen.size}`,
			);
		}
		return [...seen].sort();
	}

	private record(
		now: Date,
		commandId: string | null,
		kind: string | null,
		approvers: string[],
		accepted: boolean,
		reason: string,
	): void {
		this.log.append({
			at: now.toISOString(),
			commandId,
			kind,
			approvers,
			accepted,
			reason,
		});
	}
}
