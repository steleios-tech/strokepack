import type { DeviceSlots, UpdateReport } from "../agent/Report.ts";
import type { DeviceRecord } from "./Enrolment.ts";

/**
 * The fleet server's view of one device, built only from reports that
 * passed ReportService (signed, validated, in order): its latest report and,
 * for A/B devices, the exact slot state it reported with it.
 */
export interface DeviceView {
	deviceId: string;
	/** The latest accepted report, by seq. */
	last: UpdateReport;
	/** The committed release it runs (v2), or what it last installed (v1). */
	running: number;
	/** A/B state from the latest report; null if the device could not read it. */
	slots: DeviceSlots | null | undefined;
	/** Time of the latest report (the device's sentAt, checked by the server). */
	lastSeen: string;
	/** Time between its two latest reports; null after its first one. */
	gapMs: number | null;
}

export interface FleetView {
	devices: Record<string, DeviceView>;
	/** Enrolled devices that never reported. */
	neverSeen: string[];
	/** Devices whose latest report is older than the silence window. */
	silent: string[];
	/** Devices whose last report says no slot is valid: nothing runs. */
	down: string[];
	/** Devices with a trial in progress (started, not yet committed). */
	inTrial: string[];
	/** Devices that came back after a silence longer than the window. */
	returned: string[];
	/** Devices per committed release. */
	byRelease: Record<number, number>;
}

/** What a device runs, according to its latest report. */
function runningRelease(r: UpdateReport): number {
	if (r.slots) return r.slots.floor;
	return r.code === "passed" ? r.release : r.previous;
}

/**
 * The fleet's state from its accepted reports. `silentAfterMs`: a device
 * not heard from for longer is listed as silent (offline, or lost).
 */
export function fleetView(
	enrolled: readonly string[],
	reports: readonly UpdateReport[],
	now: Date,
	silentAfterMs: number,
): FleetView {
	if (!Number.isSafeInteger(silentAfterMs) || silentAfterMs < 1) {
		throw new Error("silentAfterMs must be a whole number from 1");
	}
	const latest = new Map<string, UpdateReport>();
	const before = new Map<string, UpdateReport>();
	const known = new Set(enrolled);
	for (const r of reports) {
		if (!known.has(r.deviceId)) continue;
		const prev = latest.get(r.deviceId);
		if (prev === undefined || r.seq > prev.seq) {
			if (prev !== undefined) before.set(r.deviceId, prev);
			latest.set(r.deviceId, r);
		} else {
			const b = before.get(r.deviceId);
			if (b === undefined || r.seq > b.seq) before.set(r.deviceId, r);
		}
	}
	const view: FleetView = {
		devices: {},
		neverSeen: [],
		silent: [],
		down: [],
		inTrial: [],
		returned: [],
		byRelease: {},
	};
	for (const id of [...enrolled].sort()) {
		const r = latest.get(id);
		if (r === undefined) {
			view.neverSeen.push(id);
			continue;
		}
		const running = runningRelease(r);
		const prev = before.get(id);
		const gapMs =
			prev === undefined
				? null
				: Date.parse(r.sentAt) - Date.parse(prev.sentAt);
		view.devices[id] = {
			deviceId: id,
			last: r,
			running,
			slots: r.slots,
			lastSeen: r.sentAt,
			gapMs,
		};
		if (gapMs !== null && gapMs > silentAfterMs) view.returned.push(id);
		if (now.getTime() - Date.parse(r.sentAt) > silentAfterMs) {
			view.silent.push(id);
		}
		if (r.code === "no_valid_slot") view.down.push(id);
		if (r.slots?.trial) view.inTrial.push(id);
		view.byRelease[running] = (view.byRelease[running] ?? 0) + 1;
	}
	return view;
}

/**
 * The fleet's make-up, for the dashboard: from the device registry (what
 * operators enrolled), not from reports. Mixed fleets show here: how many
 * devices run each binding profile and which hash suites they can take.
 */
export interface Inventory {
	active: number;
	revoked: string[];
	byProfile: Record<string, number>;
	/** Active devices per weakest suite they accept. */
	byMinHash: Record<string, number>;
	/** Active devices that can't verify SHA-512 (older firmware). */
	sha384Only: string[];
}

export function inventory(records: readonly DeviceRecord[]): Inventory {
	const out: Inventory = {
		active: 0,
		revoked: [],
		byProfile: {},
		byMinHash: {},
		sha384Only: [],
	};
	for (const r of records) {
		if (r.status !== "active") {
			out.revoked.push(r.deviceId);
			continue;
		}
		out.active++;
		out.byProfile[r.profile] = (out.byProfile[r.profile] ?? 0) + 1;
		const min = r.capabilities.minHash;
		out.byMinHash[min] = (out.byMinHash[min] ?? 0) + 1;
		if (!r.capabilities.hashes.includes("sha512"))
			out.sha384Only.push(r.deviceId);
	}
	out.revoked.sort();
	out.sha384Only.sort();
	return out;
}
