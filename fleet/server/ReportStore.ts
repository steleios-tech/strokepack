import { createHash } from "node:crypto";
import type { UpdateReport } from "../agent/Report.ts";

/** One line of the audit log: every report received, accepted or not. */
export interface AuditEntry {
	n: number;
	at: string;
	deviceId: string | null;
	accepted: boolean;
	reason: string;
	/** SHA-384(previous hash + this entry): any edit breaks the chain. */
	hash: string;
}

/**
 * Where reports and the audit log live. The demo keeps them in memory; a
 * real fleet would put the same interface on PostgreSQL (reports, audit)
 * and Redis (rate limits).
 */
export interface ReportStore {
	lastSeq(deviceId: string): number;
	saveReport(r: UpdateReport, receivedAt: string): void;
	reports(): readonly UpdateReport[];
	appendAudit(e: Omit<AuditEntry, "n" | "hash">): AuditEntry;
	audit(): readonly AuditEntry[];
}

const GENESIS = "0".repeat(96);

export function auditHash(prev: string, e: Omit<AuditEntry, "hash">): string {
	return createHash("sha384")
		.update(prev)
		.update(JSON.stringify([e.n, e.at, e.deviceId, e.accepted, e.reason]))
		.digest("hex");
}

/** True when no audit entry was changed, removed or reordered. */
export function verifyAuditChain(entries: readonly AuditEntry[]): boolean {
	let prev = GENESIS;
	for (const [i, e] of entries.entries()) {
		if (e.n !== i + 1 || e.hash !== auditHash(prev, e)) return false;
		prev = e.hash;
	}
	return true;
}

export class InMemoryReportStore implements ReportStore {
	private readonly seqs = new Map<string, number>();
	private readonly saved: UpdateReport[] = [];
	private readonly log: AuditEntry[] = [];

	lastSeq(deviceId: string): number {
		return this.seqs.get(deviceId) ?? 0;
	}

	saveReport(r: UpdateReport): void {
		this.seqs.set(r.deviceId, r.seq);
		this.saved.push(r);
	}

	reports(): readonly UpdateReport[] {
		return this.saved;
	}

	appendAudit(e: Omit<AuditEntry, "n" | "hash">): AuditEntry {
		const prev = this.log.at(-1)?.hash ?? GENESIS;
		const base = { ...e, n: this.log.length + 1 };
		const entry: AuditEntry = { ...base, hash: auditHash(prev, base) };
		this.log.push(Object.freeze(entry));
		return entry;
	}

	audit(): readonly AuditEntry[] {
		return this.log;
	}
}
