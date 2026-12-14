import type { DeviceView } from "./FleetStatus.ts";

/**
 * What the fleet server does with one A/B device, decided only from what
 * the device itself reported (signed, validated) and what the server
 * published. Nothing is offered to a device that is not known to be clean.
 *
 *   wait          silent or never seen: nothing can be done until it calls in
 *   none          clean and on the proven release
 *   install       clean and behind (returned after a gap, or just behind):
 *                 straight to the proven release, skipping the ones it missed
 *   finish_trial  clean, with a trial of the current release in progress
 *   abort_trial   committed slot fine, trial damaged or stale: abort it,
 *                 then install the proven release once it verifies clean
 *   reprovision   nothing it holds can run, or it was never provisioned:
 *                 needs service (a technician, or a factory image)
 *   quarantine    its report can't be trusted to describe known software
 *                 (record unreadable, wrong fleet key, software we never
 *                 published): no updates, security review
 */
export type Action =
	| { kind: "wait"; why: "never_seen" | "silent" }
	| { kind: "none"; why: "up_to_date" }
	| {
			kind: "install";
			release: number;
			why: "behind" | "returned_after_gap";
			/** Releases it skips. */
			skipped: number;
	  }
	| { kind: "finish_trial"; release: number }
	| {
			kind: "abort_trial";
			release: number;
			why: "damaged_trial" | "stale_trial";
	  }
	| { kind: "reprovision"; why: string }
	| { kind: "quarantine"; why: string };

/** What the server published: the proven release and every pack's hash. */
export interface Catalog {
	/** The newest release that finished its rollout: what catch-up installs. */
	proven: number;
	/** A release whose rollout is running now (a trial of it may finish). */
	rolling?: number;
	/** SHA-384 (hex) of each published pack, as a slot holds it. */
	packs: ReadonlyMap<number, string>;
}

export interface TriageOptions {
	/** A device silent for longer than this is waited for, not updated. */
	silent: boolean;
	/** A gap longer than this between two reports marks a returning device. */
	gapMs: number;
}

export function triage(
	view: DeviceView | undefined,
	catalog: Catalog,
	opts: TriageOptions,
): Action {
	if (view === undefined) return { kind: "wait", why: "never_seen" };
	if (opts.silent) return { kind: "wait", why: "silent" };
	const r = view.last;
	if (r.v !== 2) {
		return { kind: "reprovision", why: "legacy device without A/B slots" };
	}
	const slots = r.slots;
	if (slots === null || slots === undefined) {
		return r.code === "key_missing"
			? { kind: "reprovision", why: "device key lost" }
			: {
					kind: "quarantine",
					why: `slot record unreadable (${r.code}): damaged, or not our key`,
				};
	}
	// Every pack the device holds must be one we published, byte for byte.
	for (const name of ["a", "b"] as const) {
		const s = slots[name];
		if (s.status === "empty") continue;
		if (catalog.packs.get(s.release) !== s.packSha384) {
			return {
				kind: "quarantine",
				why: `slot ${name} holds software that was never published`,
			};
		}
	}
	if (slots.committed === null) {
		return { kind: "reprovision", why: "never provisioned" };
	}
	const pre = r.preflight;
	// With a pre-flight, its per-slot result decides: a damaged trial alone
	// leaves the committed slot running and is only aborted.
	const committedBad = pre ? !pre.committed : r.code === "no_valid_slot";
	if (committedBad) {
		return { kind: "reprovision", why: "the committed slot fails its check" };
	}
	if (slots.trial !== null) {
		const t = slots[slots.trial.slot].release;
		if (pre && pre.trial === false) {
			return { kind: "abort_trial", release: t, why: "damaged_trial" };
		}
		if (t === catalog.proven || t === catalog.rolling) {
			return { kind: "finish_trial", release: t };
		}
		return { kind: "abort_trial", release: t, why: "stale_trial" };
	}
	if (slots.floor > catalog.proven && slots.floor !== catalog.rolling) {
		return { kind: "quarantine", why: "runs a release newer than any proven" };
	}
	if (slots.floor >= catalog.proven) return { kind: "none", why: "up_to_date" };
	const returned = view.gapMs !== null && view.gapMs > opts.gapMs;
	return {
		kind: "install",
		release: catalog.proven,
		why: returned ? "returned_after_gap" : "behind",
		skipped: catalog.proven - slots.floor - 1,
	};
}
