import type { AuditEntry } from "./ReportStore.ts";

/**
 * Read-only views over the audit log for the operator: a filtered tail, and
 * the devices whose rejected reports look like an attack or a fault.
 */
export type AuditFilter = "all" | "accepted" | "rejected";

export interface AuditQuery {
	filter: AuditFilter;
	/** Only this device's entries, or null for every device. */
	device: string | null;
	/** Newest entries returned, 1-200. */
	limit: number;
}

export class AuditQueryError extends Error {
	override readonly name = "AuditQueryError";
}

const FILTERS: ReadonlySet<string> = new Set(["all", "accepted", "rejected"]);
const DEVICE_ID = /^[a-z0-9][a-z0-9-]{2,63}$/;
export const MAX_AUDIT_LIMIT = 200;

/** Validates query parameters; anything unexpected is refused, not guessed. */
export function parseAuditQuery(params: URLSearchParams): AuditQuery {
	for (const key of params.keys()) {
		if (key !== "filter" && key !== "device" && key !== "limit") {
			throw new AuditQueryError(`unknown parameter ${key}`);
		}
	}
	const filter = params.get("filter") ?? "all";
	if (!FILTERS.has(filter)) {
		throw new AuditQueryError("filter must be all, accepted or rejected");
	}
	const rawDevice = params.get("device");
	const device = rawDevice === null || rawDevice === "" ? null : rawDevice;
	if (device !== null && !DEVICE_ID.test(device)) {
		throw new AuditQueryError("bad device id");
	}
	const rawLimit = params.get("limit") ?? "50";
	if (!/^\d{1,3}$/.test(rawLimit)) {
		throw new AuditQueryError(`limit must be 1-${MAX_AUDIT_LIMIT}`);
	}
	const limit = Number(rawLimit);
	if (limit < 1 || limit > MAX_AUDIT_LIMIT) {
		throw new AuditQueryError(`limit must be 1-${MAX_AUDIT_LIMIT}`);
	}
	return { filter: filter as AuditFilter, device, limit };
}

/** Matching entries, newest first, at most `limit`; plus the total matched. */
export function queryAudit(
	entries: readonly AuditEntry[],
	q: AuditQuery,
): { total: number; entries: AuditEntry[] } {
	const matched = entries.filter(
		(e) =>
			(q.filter === "all" || e.accepted === (q.filter === "accepted")) &&
			(q.device === null || e.deviceId === q.device),
	);
	return { total: matched.length, entries: matched.slice(-q.limit).reverse() };
}

export type SuspicionFlag =
	| "blocked" // locked out for flooding
	| "flooding" // rate limited
	| "impersonation" // a bad signature in the name of an enrolled device
	| "replay" // an old report sent again
	| "not_enrolled"; // an id the fleet never enrolled

export interface SuspiciousDevice {
	deviceId: string;
	rejected: number;
	reasons: Record<string, number>;
	flags: SuspicionFlag[];
	lastAt: string;
}

/**
 * Devices with rejected reports, worst first. Rejections without a device id
 * (not JSON, too large) cannot be pinned on a device and are left out.
 */
export function suspiciousDevices(
	entries: readonly AuditEntry[],
	isEnrolled: (id: string) => boolean,
	blocked: readonly string[],
): SuspiciousDevice[] {
	const byDevice = new Map<string, SuspiciousDevice>();
	for (const e of entries) {
		if (e.accepted || e.deviceId === null) continue;
		const d = byDevice.get(e.deviceId) ?? {
			deviceId: e.deviceId,
			rejected: 0,
			reasons: {},
			flags: [],
			lastAt: e.at,
		};
		d.rejected++;
		d.reasons[e.reason] = (d.reasons[e.reason] ?? 0) + 1;
		d.lastAt = e.at;
		byDevice.set(e.deviceId, d);
	}
	const blockedSet = new Set(blocked);
	for (const d of byDevice.values()) {
		const flags = new Set<SuspicionFlag>();
		if (blockedSet.has(d.deviceId)) flags.add("blocked");
		if (d.reasons.rate_limited || d.reasons.blocked) flags.add("flooding");
		if (d.reasons.bad_signature && isEnrolled(d.deviceId)) {
			flags.add("impersonation");
		}
		if (d.reasons.replay) flags.add("replay");
		if (d.reasons.unknown_device) flags.add("not_enrolled");
		d.flags = [...flags];
	}
	return [...byDevice.values()].sort(
		(a, b) =>
			b.flags.length - a.flags.length ||
			b.rejected - a.rejected ||
			a.deviceId.localeCompare(b.deviceId),
	);
}
