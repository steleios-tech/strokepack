import type { UpdateReport } from "../agent/Report.ts";

/**
 * A staged rollout: a release goes to a growing share of the fleet in waves.
 * After each wave the reports are counted; if too many failed, the rollout
 * pauses and the rest of the fleet never gets the release. A single refused
 * signature stops it at once: that is an attack, not a quality problem.
 */
export interface RolloutPolicy {
	/** Cumulative shares of the fleet, ascending, ending at 1. */
	waves: readonly number[];
	/** Pause when failed / (passed + failed) exceeds this (0-1). */
	maxFailureRate: number;
	/** Only judge the failure rate once at least this many devices reported. */
	minReports: number;
}

export const DEFAULT_POLICY: RolloutPolicy = {
	waves: [0.05, 0.25, 0.5, 1],
	maxFailureRate: 0.2,
	minReports: 10,
};

/** Codes that mean someone tried to install something we did not sign. */
export const SECURITY_CODES: ReadonlySet<string> = new Set([
	"signature_failed",
]);

export function validatePolicy(p: RolloutPolicy): RolloutPolicy {
	const w = p.waves;
	if (
		w.length === 0 ||
		w.some(
			(x, i) => !(x > 0 && x <= 1) || (i > 0 && x <= (w[i - 1] as number)),
		) ||
		w.at(-1) !== 1
	) {
		throw new Error("waves must rise from above 0 to exactly 1");
	}
	if (!(p.maxFailureRate >= 0 && p.maxFailureRate <= 1)) {
		throw new Error("maxFailureRate must be 0-1");
	}
	if (!Number.isInteger(p.minReports) || p.minReports < 1) {
		throw new Error("minReports must be a whole number from 1");
	}
	return p;
}

/** Device counts per wave for a fleet of `n`: cumulative, at least 1. */
export function waveSizes(n: number, waves: readonly number[]): number[] {
	if (!Number.isInteger(n) || n < 1) throw new Error("fleet must have devices");
	return waves.map((share) => Math.max(1, Math.ceil(n * share)));
}

export interface ReleaseSummary {
	release: number;
	targeted: number;
	passed: number;
	/** Real failures, including no_report once the deadline has passed. */
	failed: number;
	/** Already on this release or newer: nothing to do, not a failure. */
	skipped: number;
	pending: number;
	/** Failures by code, e.g. { wrong_base: 5 }. */
	byCode: Record<string, number>;
	/** Passed only after a retry, or by falling back to the full pack. */
	recovered: { retried: number; fallback: number };
	/** Security-relevant failures (refused signatures). */
	security: number;
	/** Latest outcome per targeted device. */
	devices: Record<string, string>;
}

/** Counts the latest report from each targeted device for one release. */
export function summarize(
	release: number,
	targeted: readonly string[],
	reports: readonly UpdateReport[],
	noReportAfter = false,
): ReleaseSummary {
	const latest = new Map<string, UpdateReport>();
	const wanted = new Set(targeted);
	for (const r of reports) {
		if (r.release !== release || !wanted.has(r.deviceId)) continue;
		const prev = latest.get(r.deviceId);
		if (prev === undefined || r.seq > prev.seq) latest.set(r.deviceId, r);
	}
	const s: ReleaseSummary = {
		release,
		targeted: targeted.length,
		passed: 0,
		failed: 0,
		skipped: 0,
		pending: 0,
		byCode: {},
		recovered: { retried: 0, fallback: 0 },
		security: 0,
		devices: {},
	};
	for (const id of targeted) {
		const r = latest.get(id);
		const outcome = r?.code ?? (noReportAfter ? "no_report" : "pending");
		s.devices[id] = outcome;
		if (outcome === "passed") {
			s.passed++;
			if (r?.fallback) s.recovered.fallback++;
			else if ((r?.attempts ?? 1) > 1) s.recovered.retried++;
		} else if (outcome === "already_newer") s.skipped++;
		else if (outcome === "pending") s.pending++;
		else {
			s.failed++;
			s.byCode[outcome] = (s.byCode[outcome] ?? 0) + 1;
			if (SECURITY_CODES.has(outcome)) s.security++;
		}
	}
	return s;
}

export type Decision = "continue" | "pause" | "stop_security";

/** Whether to keep going, judged on the reports so far. */
export function decide(s: ReleaseSummary, policy: RolloutPolicy): Decision {
	if (s.security > 0) return "stop_security";
	const reported = s.passed + s.failed;
	if (reported < policy.minReports) return "continue";
	return s.failed / reported > policy.maxFailureRate ? "pause" : "continue";
}

/** Small seeded generator (mulberry32), so a plan can be reproduced. */
export function seeded(seed: number): () => number {
	let s = seed >>> 0;
	return () => {
		s = (s + 0x6d2b79f5) >>> 0;
		let t = s;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function shuffle<T>(items: readonly T[], rand: () => number): T[] {
	const out = [...items];
	for (let i = out.length - 1; i > 0; i--) {
		const j = Math.floor(rand() * (i + 1));
		[out[i], out[j]] = [out[j] as T, out[i] as T];
	}
	return out;
}

export interface PlanOptions {
	/** Mixed with the release number: every release gets a new order. */
	seed: number;
	/** Devices that always go first (e.g. lab or staff devices). */
	canary?: readonly string[];
	/** Devices with known problems: they go last, never in early waves. */
	holdBack?: ReadonlySet<string>;
}

/**
 * The order a release is offered in: canary devices first, then the healthy
 * fleet in a fresh random order for this release, then held-back devices.
 * Every device appears exactly once.
 */
export function planOrder(
	devices: readonly string[],
	release: number,
	opts: PlanOptions,
): string[] {
	if (new Set(devices).size !== devices.length) {
		throw new Error("duplicate device in fleet");
	}
	const known = new Set(devices);
	for (const id of opts.canary ?? []) {
		if (!known.has(id)) throw new Error(`canary ${id} is not in the fleet`);
	}
	const hold = opts.holdBack ?? new Set<string>();
	const canary = (opts.canary ?? []).filter((id) => !hold.has(id));
	const first = new Set(canary);
	const rand = seeded((opts.seed ^ Math.imul(release, 0x9e3779b1)) >>> 0);
	const rest = shuffle(
		devices.filter((id) => !first.has(id) && !hold.has(id)),
		rand,
	);
	const last = devices.filter((id) => hold.has(id));
	return [...canary, ...rest, ...last];
}

/**
 * Devices to keep out of early waves: those that failed (or never reported)
 * on a release the fleet otherwise took well. The release was fine, so the
 * problem is on the device.
 */
export function unhealthyDevices(
	s: ReleaseSummary,
	minPassRate = 0.8,
): Set<string> {
	const reported = s.passed + s.failed;
	if (reported === 0 || s.passed / reported < minPassRate) return new Set();
	return new Set(
		Object.entries(s.devices)
			.filter(
				([, o]) => o !== "passed" && o !== "already_newer" && o !== "pending",
			)
			.map(([id]) => id),
	);
}
