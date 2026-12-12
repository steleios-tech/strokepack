import type { Database } from "bun:sqlite";

export interface AuditEntry {
	at: string;
	actor: string;
	action: string;
	resource: string;
	requestId: string;
	country: string;
}

export interface AuditStore {
	append(e: AuditEntry): void;
	/** Recomputes the chain; returns the id of the first broken row, or null when intact. */
	verify(): number | null;
}

const GENESIS = "0".repeat(64);

function entryHash(prev: string, e: AuditEntry): string {
	const canonical = JSON.stringify([
		prev,
		e.at,
		e.actor,
		e.action,
		e.resource,
		e.requestId,
		e.country,
	]);
	return new Bun.CryptoHasher("sha256").update(canonical).digest("hex");
}

/**
 * The audit log: append-only (database triggers refuse UPDATE and DELETE) and
 * hash-chained, so a removed or edited row breaks verification.
 */
export class AuditRepository implements AuditStore {
	constructor(private readonly db: Database) {}

	append(e: AuditEntry): void {
		this.db.transaction(() => {
			const prev =
				this.db
					.query<{ hash: string }, []>(
						"SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
					)
					.get()?.hash ?? GENESIS;
			this.db
				.query(
					"INSERT INTO audit_log (at, actor, action, resource, request_id, country, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
				)
				.run(
					e.at,
					e.actor,
					e.action,
					e.resource,
					e.requestId,
					e.country,
					prev,
					entryHash(prev, e),
				);
		})();
	}

	verify(): number | null {
		let prev = GENESIS;
		const rows = this.db
			.query<
				{
					id: number;
					at: string;
					actor: string;
					action: string;
					resource: string;
					request_id: string;
					country: string;
					prev_hash: string;
					hash: string;
				},
				[]
			>("SELECT * FROM audit_log ORDER BY id")
			.all();
		for (const r of rows) {
			const expected = entryHash(prev, {
				at: r.at,
				actor: r.actor,
				action: r.action,
				resource: r.resource,
				requestId: r.request_id,
				country: r.country,
			});
			if (r.prev_hash !== prev || r.hash !== expected) return r.id;
			prev = r.hash;
		}
		return null;
	}
}
