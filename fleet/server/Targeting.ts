import { bestVariant, type Offer } from "../agent/DeviceAgent.ts";
import type { HashAlg } from "../agent/Digest.ts";
import type { DeviceRecord } from "./Enrolment.ts";

/**
 * Offer targeting for a mixed fleet. A release is published in one or
 * more hash suites; each enrolled device is offered only the pack it takes
 * (the same rule its agent applies: the strongest suite it verifies, at or
 * above its floor). Before a rollout, `coverage` shows which devices no
 * published suite can serve, so the publisher adds that suite instead of
 * finding out from offer_unsupported reports.
 */

/** The offer for one device, or null when nothing published fits it. */
export function offerFor(device: DeviceRecord, release: Offer): Offer | null {
	if (device.status !== "active") return null;
	const v = bestVariant(device.capabilities, release.variants);
	return v === undefined ? null : { ...release, variants: [v] };
}

export interface Coverage {
	/** Active devices per suite they would be offered. */
	bySuite: Partial<Record<HashAlg, string[]>>;
	/** Active devices no published pack can serve. */
	unservable: string[];
	/** Revoked devices (never offered anything). */
	revoked: string[];
}

export function coverage(
	devices: readonly DeviceRecord[],
	release: Offer,
): Coverage {
	const out: Coverage = { bySuite: {}, unservable: [], revoked: [] };
	for (const d of [...devices].sort((a, b) =>
		a.deviceId < b.deviceId ? -1 : 1,
	)) {
		if (d.status !== "active") {
			out.revoked.push(d.deviceId);
			continue;
		}
		const v = bestVariant(d.capabilities, release.variants);
		if (v === undefined) out.unservable.push(d.deviceId);
		else {
			const list = out.bySuite[v.hash] ?? [];
			list.push(d.deviceId);
			out.bySuite[v.hash] = list;
		}
	}
	return out;
}
