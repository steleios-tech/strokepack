import type { Database } from "bun:sqlite";

export const TOPICS = [
	"evaluating",
	"using",
	"bug",
	"feature",
	"docs",
	"other",
] as const;
export type Topic = (typeof TOPICS)[number];
export const STATUSES = ["new", "read", "done"] as const;
export type Status = (typeof STATUSES)[number];

export interface NewFeedback {
	ref: string;
	createdAt: string;
	topic: Topic;
	useCase: string;
	message: string;
	name: string;
	email: string;
	contactOk: boolean;
	country: string;
}

export interface FeedbackRow extends NewFeedback {
	id: number;
	status: Status;
}

export interface FeedbackStore {
	insert(f: NewFeedback): number;
	countSince(isoTime: string): number;
	list(limit: number, status?: Status): FeedbackRow[];
	byRef(ref: string): FeedbackRow | null;
	setStatus(ref: string, status: Status): boolean;
	delete(ref: string): boolean;
}

interface Raw {
	id: number;
	ref: string;
	created_at: string;
	topic: Topic;
	use_case: string;
	message: string;
	name: string;
	email: string;
	contact_ok: number;
	country: string;
	status: Status;
}

const toRow = (r: Raw): FeedbackRow => ({
	id: r.id,
	ref: r.ref,
	createdAt: r.created_at,
	topic: r.topic,
	useCase: r.use_case,
	message: r.message,
	name: r.name,
	email: r.email,
	contactOk: r.contact_ok === 1,
	country: r.country,
	status: r.status,
});

/** Feedback rows in SQLite. Parameterised queries only. */
export class FeedbackRepository implements FeedbackStore {
	constructor(private readonly db: Database) {}

	insert(f: NewFeedback): number {
		const r = this.db
			.query(
				`INSERT INTO feedback (ref, created_at, topic, use_case, message, name, email, contact_ok, country)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.run(
				f.ref,
				f.createdAt,
				f.topic,
				f.useCase,
				f.message,
				f.name,
				f.email,
				f.contactOk ? 1 : 0,
				f.country,
			);
		return Number(r.lastInsertRowid);
	}

	countSince(isoTime: string): number {
		return (
			this.db
				.query<{ n: number }, [string]>(
					"SELECT COUNT(*) AS n FROM feedback WHERE created_at >= ?",
				)
				.get(isoTime)?.n ?? 0
		);
	}

	list(limit: number, status?: Status): FeedbackRow[] {
		const rows = status
			? this.db
					.query<Raw, [string, number]>(
						"SELECT * FROM feedback WHERE status = ? ORDER BY id DESC LIMIT ?",
					)
					.all(status, limit)
			: this.db
					.query<Raw, [number]>(
						"SELECT * FROM feedback ORDER BY id DESC LIMIT ?",
					)
					.all(limit);
		return rows.map(toRow);
	}

	byRef(ref: string): FeedbackRow | null {
		const r = this.db
			.query<Raw, [string]>("SELECT * FROM feedback WHERE ref = ?")
			.get(ref);
		return r ? toRow(r) : null;
	}

	setStatus(ref: string, status: Status): boolean {
		return (
			this.db
				.query("UPDATE feedback SET status = ? WHERE ref = ?")
				.run(status, ref).changes === 1
		);
	}

	delete(ref: string): boolean {
		return (
			this.db.query("DELETE FROM feedback WHERE ref = ?").run(ref).changes === 1
		);
	}
}
