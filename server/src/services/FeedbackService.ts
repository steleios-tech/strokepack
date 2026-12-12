import type { Logger } from "../log.ts";
import type { AuditStore } from "../repos/AuditRepository.ts";
import {
	type FeedbackRow,
	type FeedbackStore,
	STATUSES,
	type Status,
} from "../repos/FeedbackRepository.ts";
import { type FeedbackInput, validateFeedback } from "./validation.ts";

export interface RequestContext {
	requestId: string;
	country: string;
	now: Date;
}

export type SubmitResult =
	| { kind: "stored"; ref: string }
	| { kind: "invalid"; errors: Record<string, string> }
	| { kind: "busy" };

const REF_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const REF = /^FB-[A-Z2-7]{8}$/;

/** A random reference such as FB-K3D9QX2M, so a visitor can quote their feedback later. */
export function newRef(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(8));
	return `FB-${[...bytes].map((b) => REF_ALPHABET[b & 31]).join("")}`;
}

export function isRef(v: string): boolean {
	return REF.test(v);
}

/**
 * Stores visitor feedback. Validates every field, refuses bots caught by the
 * honeypot without telling them, caps the total stored per day, and writes an
 * audit entry for every change.
 */
export class FeedbackService {
	constructor(
		private readonly store: FeedbackStore,
		private readonly audit: AuditStore,
		private readonly log: Logger,
		private readonly dailyCap = 200,
	) {}

	submit(body: unknown, ctx: RequestContext): SubmitResult {
		const v = validateFeedback(body);
		if (!v.ok) return { kind: "invalid", errors: v.errors };
		const input: FeedbackInput = v.value;
		if (input.website !== "") {
			this.log.log("warn", "feedback honeypot filled; dropped", {
				request_id: ctx.requestId,
			});
			return { kind: "stored", ref: newRef() };
		}
		const dayStart = `${ctx.now.toISOString().slice(0, 10)}T00:00:00.000Z`;
		if (this.store.countSince(dayStart) >= this.dailyCap) {
			this.log.log("warn", "feedback daily cap reached", {
				request_id: ctx.requestId,
			});
			return { kind: "busy" };
		}
		const ref = newRef();
		this.store.insert({
			ref,
			createdAt: ctx.now.toISOString(),
			topic: input.topic,
			useCase: input.useCase,
			message: input.message,
			name: input.name,
			email: input.email,
			contactOk: input.contactOk,
			country: ctx.country,
		});
		this.audit.append({
			at: ctx.now.toISOString(),
			actor: "visitor",
			action: "feedback.create",
			resource: ref,
			requestId: ctx.requestId,
			country: ctx.country,
		});
		this.log.log("info", "feedback stored", {
			request_id: ctx.requestId,
			ref,
			topic: input.topic,
			country: ctx.country,
		});
		return { kind: "stored", ref };
	}

	list(limit: number, status?: Status): FeedbackRow[] {
		if (!Number.isInteger(limit) || limit < 1 || limit > 1000)
			throw new Error("limit must be 1 to 1000");
		return this.store.list(limit, status);
	}

	/** Admin actions from the command line; each one is audited. */
	setStatus(
		ref: string,
		status: string,
		actor: string,
		now = new Date(),
	): boolean {
		if (!isRef(ref)) throw new Error(`not a feedback reference: ${ref}`);
		if (!(STATUSES as readonly string[]).includes(status))
			throw new Error(`status must be one of: ${STATUSES.join(", ")}`);
		const ok = this.store.setStatus(ref, status as Status);
		if (ok) this.adminAudit(`feedback.status.${status}`, ref, actor, now);
		return ok;
	}

	/** Deletes one item, for example when its sender asks (GDPR right to erasure). */
	delete(ref: string, actor: string, now = new Date()): boolean {
		if (!isRef(ref)) throw new Error(`not a feedback reference: ${ref}`);
		const ok = this.store.delete(ref);
		if (ok) this.adminAudit("feedback.delete", ref, actor, now);
		return ok;
	}

	private adminAudit(
		action: string,
		ref: string,
		actor: string,
		now: Date,
	): void {
		if (!/^[a-z0-9._-]{1,64}$/.test(actor)) throw new Error("bad actor name");
		this.audit.append({
			at: now.toISOString(),
			actor,
			action,
			resource: ref,
			requestId: "cli",
			country: "ZZ",
		});
	}
}
