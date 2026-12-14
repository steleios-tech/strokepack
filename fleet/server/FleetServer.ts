import { createPublicKey, type KeyObject } from "node:crypto";
import type { HashAlg } from "../agent/Digest.ts";
import {
	type DeviceRecord,
	type DeviceRegistry,
	EnrolmentError,
	EnrolmentService,
	type Profile,
	verifyEventChain,
} from "./Enrolment.ts";
import {
	type FleetView,
	fleetView,
	type Inventory,
	inventory,
} from "./FleetStatus.ts";
import {
	type AuthorizedCommand,
	CommandAuthorizer,
	CommandError,
	type CommandLog,
	type CommandLogEntry,
	type OperatorDirectory,
	verifyCommandLog,
} from "./OperatorCommands.ts";
import { ReportService, type ServiceOptions } from "./ReportService.ts";
import { type ReportStore, verifyAuditChain } from "./ReportStore.ts";
import {
	type SeqRecoveryOptions,
	SeqRecoveryService,
} from "./SeqRecoveryService.ts";

/**
 * The fleet server's core, without transport: device enrolment, report
 * intake, sequence recovery, operator commands, rollout control and the
 * dashboard's read model, wired together at one security level.
 *
 * It is command and control for every device, so it is held to the same
 * CNSA 2.0 level as the devices, and refuses to start below it:
 *   - device reports: ML-DSA-87 (v2) only, always (no Ed25519 fallback);
 *   - the server's own signatures (recovery answers): ML-DSA-87;
 *   - operator commands: ML-DSA-87 signatures, two approvers where a
 *     command can take devices out of service or push code (see POLICY);
 *   - every log (reports, registry, commands): SHA-384 hash chains;
 *   - enrolment: production profiles only, unless a demo or test says
 *     allowDevProfile.
 * The HTTP layer, TLS (1.3 with ML-KEM-1024, AES-256-GCM, SHA-384),
 * operator sign-in, RBAC middleware and PostgreSQL repositories are not
 * built yet: see fleet/README.md.
 */

export interface FleetServerConfig {
	/** The server's ML-DSA-87 private key (in an HSM on a real server). */
	serverKey: KeyObject;
	registry: DeviceRegistry;
	store: ReportStore;
	operators: OperatorDirectory;
	commandLog: CommandLog;
	/** Profiles this fleet enrols; default hardware and keyfile. */
	profiles?: readonly Profile[];
	/** Allow the dev profile (tests and demos only). */
	allowDevProfile?: boolean;
	reports?: Omit<ServiceOptions, "requirePostQuantum">;
	seqRecovery?: SeqRecoveryOptions;
	/** How long without a report makes a device silent; default 30 days. */
	silentAfterMs?: number;
}

export type RolloutStatus = "rolling" | "paused" | "stopped";

export interface CommandResult {
	commandId: string;
	kind: string;
	approvers: string[];
	/** What changed, for the operator's console. */
	detail: Record<string, unknown>;
}

/** The dashboard's read model: everything it shows, nothing it can change. */
export interface Snapshot {
	at: string;
	inventory: Inventory;
	fleet: FleetView;
	rollouts: Record<number, RolloutStatus>;
	blocked: string[];
	commands: readonly CommandLogEntry[];
	/** Every log's hash chain still verifies (tampering shows here). */
	chains: { reports: boolean; registry: boolean; commands: boolean };
}

export class FleetServer {
	readonly enrolment: EnrolmentService;
	readonly reports: ReportService;
	readonly seqRecovery: SeqRecoveryService;
	private readonly commands: CommandAuthorizer;
	private readonly rolloutState = new Map<number, RolloutStatus>();
	private readonly silentAfterMs: number;

	constructor(private readonly cfg: FleetServerConfig) {
		const k = cfg.serverKey;
		if (k.type !== "private" || k.asymmetricKeyType !== "ml-dsa-87") {
			throw new Error("the fleet server key must be an ML-DSA-87 private key");
		}
		const profiles = cfg.profiles ?? ["hardware", "keyfile"];
		if (profiles.includes("dev") && cfg.allowDevProfile !== true) {
			throw new Error(
				"the dev profile is for tests and demos: set allowDevProfile to enrol it",
			);
		}
		this.silentAfterMs = cfg.silentAfterMs ?? 30 * 86_400_000;
		this.enrolment = new EnrolmentService(cfg.registry, { profiles });
		const keys = this.enrolment.keys();
		this.reports = new ReportService(keys, cfg.store, {
			...cfg.reports,
			requirePostQuantum: true,
		});
		this.seqRecovery = new SeqRecoveryService(
			keys,
			cfg.store,
			cfg.serverKey,
			cfg.seqRecovery,
		);
		this.commands = new CommandAuthorizer(cfg.operators, cfg.commandLog);
	}

	/**
	 * Runs one signed operator command: authorized first (signatures, roles,
	 * approvals, freshness, replay), then applied. A command that passes but
	 * can't be applied (enrolling a known id, say) is logged as failed.
	 */
	execute(body: string, now: Date = new Date()): CommandResult {
		const auth = this.commands.authorize(body, now);
		try {
			const detail = this.apply(auth, now);
			return {
				commandId: auth.command.id,
				kind: auth.command.kind,
				approvers: auth.approvers,
				detail,
			};
		} catch (e) {
			const reason =
				e instanceof EnrolmentError || e instanceof CommandError
					? "not_applied"
					: "internal";
			this.cfg.commandLog.append({
				at: now.toISOString(),
				commandId: auth.command.id,
				kind: auth.command.kind,
				approvers: auth.approvers,
				accepted: false,
				reason,
			});
			throw new CommandError(reason, String((e as Error).message));
		}
	}

	/** One enrolled device's record (read-only). */
	device(deviceId: string): DeviceRecord | undefined {
		return this.cfg.registry.get(deviceId);
	}

	/** Every enrolled device's record (read-only). */
	devices(): readonly DeviceRecord[] {
		return this.cfg.registry.all();
	}

	rollout(release: number): RolloutStatus | undefined {
		return this.rolloutState.get(release);
	}

	/** The dashboard's view: read-only, built from the logs and registry. */
	snapshot(now: Date = new Date()): Snapshot {
		const records = this.cfg.registry.all();
		const active = records
			.filter((r) => r.status === "active")
			.map((r) => r.deviceId);
		return {
			at: now.toISOString(),
			inventory: inventory(records),
			fleet: fleetView(
				active,
				this.cfg.store.reports(),
				now,
				this.silentAfterMs,
			),
			rollouts: Object.fromEntries(this.rolloutState),
			blocked: this.reports.blocked(),
			commands: this.cfg.commandLog.entries().slice(-50),
			chains: {
				reports: verifyAuditChain(this.cfg.store.audit()),
				registry: verifyEventChain(this.cfg.registry.events()),
				commands: verifyCommandLog(this.cfg.commandLog.entries()),
			},
		};
	}

	private apply(auth: AuthorizedCommand, now: Date): Record<string, unknown> {
		const { command, approvers } = auth;
		const actor = approvers.join("+");
		const a = command.args;
		const caps = () => ({
			hashes: String(a.hashes).split(",") as HashAlg[],
			minHash: a.minHash as HashAlg,
		});
		switch (command.kind) {
			case "enrol": {
				let publicKey: KeyObject;
				try {
					publicKey = createPublicKey({
						key: Buffer.from(String(a.publicKey), "base64"),
						format: "der",
						type: "spki",
					});
				} catch {
					throw new EnrolmentError("publicKey is not an SPKI public key");
				}
				const r = this.enrolment.enrol(
					actor,
					{
						deviceId: a.deviceId,
						publicKey,
						capabilities: caps(),
						profile: a.profile,
					},
					now,
				);
				return { deviceId: r.deviceId, profile: r.profile };
			}
			case "update_device": {
				const r = this.enrolment.update(
					actor,
					String(a.deviceId),
					{ capabilities: caps(), profile: a.profile },
					now,
				);
				return { deviceId: r.deviceId, profile: r.profile };
			}
			case "revoke":
				this.enrolment.revoke(actor, String(a.deviceId), now);
				return { deviceId: a.deviceId, status: "revoked" };
			case "unblock":
				return {
					deviceId: a.deviceId,
					unblocked: this.reports.unblock(String(a.deviceId)),
				};
			case "rollout_start":
			case "rollout_pause":
			case "rollout_stop":
				return this.moveRollout(command.kind, Number(a.release));
		}
	}

	/**
	 * Rollout control. Stop is final for a release (a stopped release is
	 * never resumed: publish a new one); pause and start move between
	 * rolling and paused.
	 */
	private moveRollout(
		kind: "rollout_start" | "rollout_pause" | "rollout_stop",
		release: number,
	): Record<string, unknown> {
		const now = this.rolloutState.get(release);
		if (now === "stopped") {
			throw new CommandError("not_applied", `release ${release} was stopped`);
		}
		const next: RolloutStatus =
			kind === "rollout_start"
				? "rolling"
				: kind === "rollout_pause"
					? "paused"
					: "stopped";
		if (kind === "rollout_pause" && now !== "rolling") {
			throw new CommandError(
				"not_applied",
				`release ${release} is not rolling`,
			);
		}
		this.rolloutState.set(release, next);
		return { release, from: now ?? null, to: next };
	}
}
