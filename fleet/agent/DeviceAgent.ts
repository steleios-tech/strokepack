import { type KeyObject, sign } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readFileSync,
	renameSync,
	writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
	EXIT,
	type ExitName,
	UpdateError,
} from "../../src/strokepack/ExitCodes.ts";
import {
	type DeviceBinding,
	type PackSecret,
	type SealResult,
	type SlotStarted,
	type SlotStatus,
	StrokepackCli,
	validBinding,
} from "../../src/strokepack/Strokepack.ts";
import {
	DEFAULT_HASH,
	type Digest,
	type HashAlg,
	validAlg,
	validDigest,
} from "./Digest.ts";
import { checkDownload } from "./Download.ts";
import {
	canonicalReport,
	type DeviceSlots,
	isDeviceId,
	MAX_ATTEMPTS,
	type Preflight,
	type SignedReport,
	type UpdateReport,
} from "./Report.ts";
import { makeRequest, openAnswer } from "./SeqRecovery.ts";

/** Gives any thrown value its fixed code: its own, or "internal". */
function classify(e: unknown): UpdateError {
	if (e instanceof UpdateError) return e;
	return new UpdateError(
		"internal",
		e instanceof Error ? e.message : String(e),
	);
}

/**
 * The device agent: the one update client every fleet device runs, shared
 * by the fleet demo, the fleet tests and the real fleet.
 *
 * It holds the device's identity (its ML-DSA-87 report key, so its reports
 * are post-quantum v2 only), its own storage (A/B slots, device state,
 * report sequence) and its device binding (key, counter, profile: see
 * docs/device-binding.md), and it runs the update the same way everywhere:
 *
 *   pre-flight (slot-verify; a dirty device installs nothing)
 *   -> pick the offer's pack this device can verify (mixed fleets)
 *   -> fetch and check its digest (a damaged copy is fetched once more)
 *   -> slot-install as a trial -> slot-start -> health check
 *   -> commit, or abort back to the committed slot
 *   -> a signed report with the exact slot status.
 *
 * Fleets are mixed: devices differ in hardware and in which hash suites
 * their strokepack can verify, and in the weakest they accept. An offer
 * carries one pack per hash suite; each device takes the strongest it
 * supports at or above its floor, and reports offer_unsupported (nothing
 * installed) when there is none. Transport and the health check are hooks,
 * so a demo can inject faults without the agent knowing about them.
 *
 * The agent returns signed reports; delivering them is the caller's job.
 */

/** One pack of a release, in one hash suite. */
export interface PackVariant {
	hash: HashAlg;
	/** The pack file (as fetched by the default transport). */
	pack: string;
	/** Its signed manifest. */
	manifest: string;
	/** Digest of the pack file, in `hash`, checked before installing. */
	digest: Digest;
}

/** A release offered to a device. */
export interface Offer {
	release: number;
	/** The manifest entry name of the app. */
	name: string;
	variants: readonly PackVariant[];
}

/** What this device can verify. */
export interface Capabilities {
	/** Hash suites its strokepack verifies. */
	hashes: readonly HashAlg[];
	/** The weakest it accepts: packs, manifests and downloads below are refused. */
	minHash: HashAlg;
}

export type HealthResult = { passed: number; total: number };

/**
 * Checks a started release (the device's own health check). Throwing an
 * UpdateError (start_failed, for one) fails the update with that code.
 */
export type HealthProbe = (
	run: SlotStarted,
) => HealthResult | Promise<HealthResult>;

/** Brings a pack to the device; returns the local path. */
export type Transport = (variant: PackVariant, attempt: number) => string;

export interface AgentConfig {
	id: string;
	/** The device's own folder: slots/, device.state, report.seq. */
	home: string;
	exe: string;
	/** The fleet's pack key (a key file: A/B slots need one). */
	secret: PackSecret;
	/** The build server's manifest verify key. */
	verifyKey: string;
	/** The device's report signing key: ML-DSA-87 only. */
	reportKey: KeyObject;
	binding?: DeviceBinding;
	capabilities?: Capabilities;
	/** Starts a trial gets (1-10); strokepack's default when unset. */
	attempts?: number;
	health: HealthProbe;
	transport?: Transport;
	/** The device's clock, for report times. */
	now?: () => Date;
	/** A trusted start time (Unix seconds) for a device without a clock. */
	startTime?: () => number | undefined;
	/**
	 * The fleet server's ML-DSA-87 public key, installed at provisioning:
	 * verifies its answers when the report sequence is recovered.
	 */
	serverKey?: KeyObject;
}

/** Every suite current strokepack builds verify, SHA-384 the floor. */
export const DEFAULT_CAPABILITIES: Capabilities = {
	hashes: ["sha384", "sha512"],
	minHash: DEFAULT_HASH,
};

const STRENGTH: Readonly<Record<HashAlg, number>> = { sha384: 1, sha512: 2 };
const MAX_RELEASE = 1_000_000_000;
const MAX_UNPACKED_BYTES = 64 * 1024 * 1024;
const SEQ_FILE = "report.seq";

/** Damage on the way: worth one more fetch, never a security event. */
const REFETCH: ReadonlySet<ExitName> = new Set([
	"download_corrupt",
	"io_error",
]);

/** Capabilities, checked: known suites, the floor among them. */
export function validCapabilities(c: unknown): Capabilities {
	if (typeof c !== "object" || c === null) {
		throw new Error("capabilities must be an object");
	}
	const o = c as Record<string, unknown>;
	if (!Array.isArray(o.hashes) || o.hashes.length === 0) {
		throw new Error("capabilities.hashes must list at least one suite");
	}
	const hashes = [...new Set(o.hashes.map(validAlg))];
	const minHash = validAlg(o.minHash);
	if (!hashes.some((h) => STRENGTH[h] >= STRENGTH[minHash])) {
		throw new Error("no supported suite meets capabilities.minHash");
	}
	return { hashes, minHash };
}

/** An offer from the server, checked field by field (never trusted). */
export function validOffer(o: unknown): Offer {
	if (typeof o !== "object" || o === null)
		throw new Error("offer must be an object");
	const r = o as Record<string, unknown>;
	if (
		typeof r.release !== "number" ||
		!Number.isInteger(r.release) ||
		r.release < 1 ||
		r.release > MAX_RELEASE
	) {
		throw new Error("offer.release must be a whole number from 1");
	}
	if (typeof r.name !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(r.name)) {
		throw new Error("offer.name is not a manifest entry name");
	}
	if (
		!Array.isArray(r.variants) ||
		r.variants.length === 0 ||
		r.variants.length > 4
	) {
		throw new Error("offer.variants must list 1 to 4 packs");
	}
	const seen = new Set<HashAlg>();
	const variants = r.variants.map((v: unknown): PackVariant => {
		if (typeof v !== "object" || v === null)
			throw new Error("variant must be an object");
		const x = v as Record<string, unknown>;
		const hash = validAlg(x.hash);
		if (seen.has(hash)) throw new Error(`two ${hash} variants`);
		seen.add(hash);
		const digest = validDigest(x.digest, hash);
		if (digest.alg !== hash)
			throw new Error("variant digest is not in its hash");
		for (const k of ["pack", "manifest"] as const) {
			if (
				typeof x[k] !== "string" ||
				x[k] === "" ||
				(x[k] as string).includes("\0")
			) {
				throw new Error(`variant.${k} must be a path`);
			}
		}
		return {
			hash,
			pack: x.pack as string,
			manifest: x.manifest as string,
			digest,
		};
	});
	return { release: r.release, name: r.name, variants };
}

/**
 * The pack a device with `caps` takes: the strongest suite it verifies, at
 * or above its floor; undefined when there is none. The fleet server uses
 * the same rule to target offers (Targeting.ts).
 */
export function bestVariant<V extends { hash: HashAlg }>(
	caps: Capabilities,
	variants: readonly V[],
): V | undefined {
	return variants
		.filter(
			(v) =>
				caps.hashes.includes(v.hash) &&
				STRENGTH[v.hash] >= STRENGTH[caps.minHash],
		)
		.sort((a, b) => STRENGTH[b.hash] - STRENGTH[a.hash])[0];
}

/** The strokepack slot status in the report's shape. */
export function asReported(s: SlotStatus): DeviceSlots {
	return {
		generation: s.generation,
		committed: s.committed,
		floor: s.floor,
		trial: s.trial,
		a: s.slots.a,
		b: s.slots.b,
	};
}

export class DeviceAgent {
	private secret: PackSecret;
	private readonly caps: Capabilities;
	/** The last floor read: what a heartbeat names when the record can't be read. */
	private lastFloor = 0;
	/** The nonce of the sequence recovery request in flight. */
	private pendingNonce: string | undefined;
	readonly slots: string;
	readonly state: string;

	constructor(private readonly cfg: AgentConfig) {
		if (!isDeviceId(cfg.id)) throw new Error("device id is not valid");
		if (cfg.reportKey.asymmetricKeyType !== "ml-dsa-87") {
			throw new Error("device reports are signed with ML-DSA-87 only (v2)");
		}
		if (cfg.reportKey.type !== "private") {
			throw new Error("reportKey must be the device's private key");
		}
		if (
			cfg.attempts !== undefined &&
			(!Number.isInteger(cfg.attempts) || cfg.attempts < 1 || cfg.attempts > 10)
		) {
			throw new Error("attempts must be 1 to 10");
		}
		this.caps = validCapabilities(cfg.capabilities ?? DEFAULT_CAPABILITIES);
		this.secret = cfg.secret;
		mkdirSync(cfg.home, { recursive: true });
		this.slots = join(cfg.home, "slots");
		this.state = join(cfg.home, "device.state");
		// A fresh device (no slot record yet) starts its report count at 0.
		// On a device that has run, a missing count was lost: it is never
		// restarted here (see nextSeq), only recovered from the server.
		if (
			!existsSync(this.seqFile) &&
			!existsSync(join(this.slots, "slots.record"))
		) {
			this.writeSeq(0);
		}
		if (cfg.binding !== undefined) validBinding(cfg.binding);
	}

	get id(): string {
		return this.cfg.id;
	}

	get capabilities(): Capabilities {
		return this.caps;
	}

	/** The strokepack wrapper with this device's keys and binding. */
	get cli(): StrokepackCli {
		return new StrokepackCli(
			this.cfg.exe,
			this.secret,
			{ verifyKey: this.cfg.verifyKey },
			this.cfg.binding,
		);
	}

	/** Replaces the pack key (a device re-provisioned, or a fault injected). */
	useSecret(secret: PackSecret): void {
		this.secret = secret;
	}

	/** Seals the device's files at its binding's profile (once, at enrolment). */
	provision(): SealResult | null {
		if (this.cfg.binding === undefined) return null;
		return this.cli.seal({ state: this.state, slots: this.slots });
	}

	status(): SlotStatus {
		const s = this.cli.slotStatus(this.slots);
		this.lastFloor = s.floor;
		return s;
	}

	/** What the device runs after a (re)boot. */
	boot(): SlotStarted {
		return this.cli.slotStart(this.slots, MAX_UNPACKED_BYTES);
	}

	/**
	 * Pre-flight: every slot that could run, re-proved. null for a fresh
	 * device (nothing committed, no trial): there is nothing to check yet.
	 */
	preflight(): Preflight | null {
		const s = this.status();
		if (s.committed === null && s.trial === null) return null;
		const v = this.cli.slotVerify(this.slots);
		return {
			clean: v.clean,
			committed: v.committed?.ok ?? false,
			trial: v.trial === null ? null : v.trial.ok,
		};
	}

	/** The strongest variant this device verifies, at or above its floor. */
	choose(offer: Offer): PackVariant {
		const best = bestVariant(this.caps, offer.variants);
		if (best === undefined) {
			throw new UpdateError(
				"offer_unsupported",
				`no pack in ${this.caps.hashes.join("/")} at or above ${this.caps.minHash}`,
			);
		}
		return best;
	}

	/**
	 * Installs one variant as a trial (no start): fetch, digest check (one
	 * more fetch if damaged), slot-install. Returns the fetches made.
	 * `attempts` overrides the configured starts for this trial.
	 */
	install(
		offer: Offer,
		opts: { variant?: PackVariant; attempts?: number } = {},
	): number {
		const variant = opts.variant ?? this.choose(offer);
		const starts = opts.attempts ?? this.cfg.attempts;
		const fetch = this.cfg.transport ?? ((v: PackVariant) => v.pack);
		for (let attempt = 1; ; attempt++) {
			try {
				const pack = fetch(variant, attempt);
				checkDownload(pack, variant.digest, this.caps.minHash);
				const start = this.cfg.startTime?.();
				this.cli.slotInstall(pack, {
					slots: this.slots,
					manifest: variant.manifest,
					name: offer.name,
					state: this.state,
					minHash: this.caps.minHash,
					...(starts === undefined ? {} : { attempts: starts }),
					...(start === undefined ? {} : { startTime: start }),
				});
				return attempt;
			} catch (e) {
				const err = classify(e);
				if (attempt < 2 && REFETCH.has(err.code)) continue;
				throw err;
			}
		}
	}

	/**
	 * The update every fleet device runs (see the class comment); returns
	 * the signed report to deliver. A device already on this release or a
	 * newer one installs nothing and reports already_newer.
	 */
	async update(input: Offer): Promise<SignedReport> {
		const started = performance.now();
		const offer = validOffer(input);
		let previous = 0;
		let code: ExitName = "passed";
		let health: UpdateReport["health"] = null;
		let preflight: Preflight | null = null;
		let attempts = 1;
		try {
			previous = this.status().floor;
			preflight = this.preflight();
			if (preflight !== null && !preflight.clean) {
				throw new UpdateError("no_valid_slot", "pre-flight check failed");
			}
			if (previous >= offer.release) {
				code = "already_newer";
			} else {
				attempts = this.install(offer);
				const run = this.boot();
				if (!run.trial || run.release !== offer.release) {
					throw new UpdateError("start_failed", "the trial did not run");
				}
				health = await this.check(run);
				if (health.passed === health.total) {
					this.cli.slotCommit(this.slots);
				} else {
					this.cli.slotAbort(this.slots);
					code = "health_failed";
				}
			}
		} catch (e) {
			code = classify(e).code;
		}
		return this.report({
			release: offer.release,
			previous,
			code,
			health: code === "passed" || code === "health_failed" ? health : null,
			preflight,
			attempts,
			ms: Math.round(performance.now() - started),
		});
	}

	/**
	 * Monitoring: the pre-flight check and the exact slot status, signed,
	 * nothing installed. Clean: already_newer; dirty: no_valid_slot.
	 */
	heartbeat(): SignedReport {
		let floor = this.lastFloor;
		let pre: Preflight | null = null;
		let code: ExitName = "already_newer";
		try {
			floor = this.status().floor;
			pre = this.preflight();
			if (pre !== null && !pre.clean) code = "no_valid_slot";
		} catch (e) {
			code = classify(e).code;
		}
		// A report names a release of at least 1, even from a device that
		// never read its record.
		return this.report({
			release: Math.max(floor, 1),
			previous: floor,
			code,
			preflight: pre,
		});
	}

	/**
	 * A signed v2 report with the device's exact slot status (null when it
	 * can't be read; the pre-flight then too). The sequence number is
	 * stored before the report leaves, so a restart never reuses one.
	 */
	report(r: {
		release: number;
		previous: number;
		code: ExitName;
		health?: UpdateReport["health"];
		preflight?: Preflight | null;
		attempts?: number;
		ms?: number;
	}): SignedReport {
		let slots: DeviceSlots | null = null;
		try {
			slots = asReported(this.status());
		} catch (e) {
			if (!(e instanceof UpdateError)) throw e;
		}
		const report: UpdateReport = {
			v: 2,
			deviceId: this.cfg.id,
			seq: this.nextSeq(),
			release: r.release,
			previous: r.previous,
			code: r.code,
			exit: EXIT[r.code],
			ms: Math.min(r.ms ?? 0, 10 * 60 * 1000),
			health: r.health ?? null,
			attempts: Math.min(Math.max(r.attempts ?? 1, 1), MAX_ATTEMPTS),
			fallback: false,
			sentAt: (this.cfg.now?.() ?? new Date()).toISOString(),
			slots,
			preflight: slots === null ? null : (r.preflight ?? null),
		};
		const signature = sign(null, canonicalReport(report), this.cfg.reportKey);
		return { report, signature: signature.toString("base64") };
	}

	/** The health check; a throw aborts the trial so it never runs again. */
	private async check(run: SlotStarted): Promise<HealthResult> {
		try {
			const h = await this.cfg.health(run);
			if (
				!Number.isInteger(h.passed) ||
				!Number.isInteger(h.total) ||
				h.total < 1 ||
				h.passed < 0 ||
				h.passed > h.total
			) {
				throw new UpdateError("internal", "health check gave no valid result");
			}
			return h;
		} catch (e) {
			this.cli.slotAbort(this.slots);
			throw e;
		}
	}

	private get seqFile(): string {
		return join(this.cfg.home, SEQ_FILE);
	}

	/** The stored report count; undefined when missing or damaged. */
	private readSeq(): number | undefined {
		if (!existsSync(this.seqFile)) return undefined;
		const text = readFileSync(this.seqFile, "utf8");
		return /^\d{1,15}\n?$/.test(text) ? Number(text.trim()) : undefined;
	}

	private writeSeq(n: number): void {
		const tmp = `${this.seqFile}.tmp`;
		writeFileSync(tmp, `${n}\n`);
		renameSync(tmp, this.seqFile);
	}

	/**
	 * The next report sequence number, stored first. A lost or damaged count
	 * must never restart at 1 (the server would refuse every report as a
	 * replay): the agent fails loudly until it is recovered.
	 */
	private nextSeq(): number {
		const last = this.readSeq();
		if (last === undefined) {
			throw new UpdateError(
				"io_error",
				"report sequence is lost or damaged: recover it from the fleet server",
			);
		}
		this.writeSeq(last + 1);
		return last + 1;
	}

	/** True when the report count is lost or damaged (reports can't be sent). */
	seqNeedsRecovery(): boolean {
		return this.readSeq() === undefined;
	}

	/**
	 * Step 1 of recovery: a signed request for the server's last accepted
	 * report number (see SeqRecovery.ts). Send the body to the server.
	 */
	seqRecoveryRequest(now: Date = this.cfg.now?.() ?? new Date()): string {
		const { body, nonce } = makeRequest(this.cfg.id, this.cfg.reportKey, now);
		this.pendingNonce = nonce;
		return body;
	}

	/**
	 * Step 2: the server's answer, verified with its key and bound to the
	 * request just made. The count becomes the higher of the server's and
	 * any readable local one; returns it. Anything else is refused and
	 * changes nothing.
	 */
	applySeqRecovery(body: string): number {
		const serverKey = this.cfg.serverKey;
		if (serverKey === undefined) {
			throw new UpdateError(
				"key_missing",
				"no fleet server key on this device",
			);
		}
		const nonce = this.pendingNonce;
		if (nonce === undefined) {
			throw new UpdateError("internal", "no recovery request in flight");
		}
		let answer: ReturnType<typeof openAnswer>;
		try {
			answer = openAnswer(body, { deviceId: this.cfg.id, nonce }, serverKey);
		} catch (e) {
			throw new UpdateError("auth_failed", `recovery answer refused: ${e}`);
		}
		this.pendingNonce = undefined;
		const n = Math.max(answer.lastSeq, this.readSeq() ?? 0);
		this.writeSeq(n);
		return n;
	}
}
