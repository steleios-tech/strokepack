import { TOPICS, type Topic } from "../repos/FeedbackRepository.ts";

/** What a visitor may send. Anything else in the body is refused. */
export interface FeedbackInput {
	topic: Topic;
	useCase: string;
	message: string;
	name: string;
	email: string;
	contactOk: boolean;
	/** Honeypot: hidden from people, so only bots fill it. */
	website: string;
}

export type Validation<T> =
	| { ok: true; value: T }
	| { ok: false; errors: Record<string, string> };

export const LIMITS = {
	message: [10, 5000],
	useCase: 200,
	name: 100,
	email: 254,
} as const;

const ALLOWED = new Set([
	"topic",
	"useCase",
	"message",
	"name",
	"email",
	"contactOk",
	"website",
]);
// Control characters other than tab and newline.
/** Control characters other than tab and newline. */
const hasControl = (s: string): boolean =>
	[...s].some((c) => {
		const n = c.charCodeAt(0);
		return (n < 0x20 && n !== 0x09 && n !== 0x0a) || n === 0x7f;
	});
/** Any line break, including the Unicode line and paragraph separators. */
const hasLineBreak = (s: string): boolean =>
	[...s].some((c) => {
		const n = c.charCodeAt(0);
		return n === 0x0a || n === 0x0d || n === 0x2028 || n === 0x2029;
	});
const EMAIL =
	/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

function text(
	v: unknown,
	field: string,
	errors: Record<string, string>,
	opts: { max: number; min?: number; multiline?: boolean },
): string {
	if (v === undefined || v === null) v = "";
	if (typeof v !== "string") {
		errors[field] = "must be text";
		return "";
	}
	const s = v.replace(/\r\n?/g, "\n").trim();
	if (hasControl(s)) errors[field] = "contains control characters";
	else if (!opts.multiline && hasLineBreak(s))
		errors[field] = "must be one line";
	else if (s.length > opts.max)
		errors[field] = `must be at most ${opts.max} characters`;
	else if (opts.min !== undefined && s.length < opts.min)
		errors[field] = `must be at least ${opts.min} characters`;
	return s;
}

export function validateFeedback(body: unknown): Validation<FeedbackInput> {
	if (typeof body !== "object" || body === null || Array.isArray(body))
		return { ok: false, errors: { body: "must be a JSON object" } };
	const b = body as Record<string, unknown>;
	const errors: Record<string, string> = {};
	for (const k of Object.keys(b))
		if (!ALLOWED.has(k)) errors[k] = "unknown field";

	const topic = b.topic;
	if (
		typeof topic !== "string" ||
		!(TOPICS as readonly string[]).includes(topic)
	)
		errors.topic = `must be one of: ${TOPICS.join(", ")}`;
	const message = text(b.message, "message", errors, {
		min: LIMITS.message[0],
		max: LIMITS.message[1],
		multiline: true,
	});
	const useCase = text(b.useCase, "useCase", errors, { max: LIMITS.useCase });
	const name = text(b.name, "name", errors, { max: LIMITS.name });
	const email = text(b.email, "email", errors, { max: LIMITS.email });
	if (!errors.email && email !== "" && !EMAIL.test(email))
		errors.email = "is not a valid email address";
	const contactOk = b.contactOk ?? false;
	if (typeof contactOk !== "boolean")
		errors.contactOk = "must be true or false";
	else if (contactOk && email === "" && !errors.email)
		errors.email = "is needed if you want a reply";
	const website =
		typeof b.website === "string"
			? b.website
			: b.website === undefined
				? ""
				: "x";

	if (Object.keys(errors).length > 0) return { ok: false, errors };
	return {
		ok: true,
		value: {
			topic: topic as Topic,
			useCase,
			message,
			name,
			email: email.toLowerCase(),
			contactOk: contactOk as boolean,
			website,
		},
	};
}

/** Page paths the beacon may report: the site's own pages only. */
export const PAGE_PATH =
	/^\/(?:[a-z0-9][a-z0-9-]{0,60}\/){0,3}(?:[a-z0-9][a-z0-9-]{0,60}\.html)?$/;

/** A referring host such as "www.linkedin.com"; anything else is dropped. */
export function referrerHost(ref: unknown, ownHost: string): string {
	if (typeof ref !== "string" || ref === "" || ref.length > 2048) return "";
	let u: URL;
	try {
		u = new URL(ref);
	} catch {
		return "";
	}
	if (u.protocol !== "https:" && u.protocol !== "http:") return "";
	const host = u.hostname.toLowerCase();
	if (host === ownHost || host.length > 100) return "";
	// A bare IP address could point at a person; only named sites are kept.
	if (/^[0-9.]+$/.test(host)) return "";
	if (
		!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
			host,
		)
	)
		return "";
	return host.replace(/^www\./, "");
}

/** Links whose clicks are counted. */
export const CLICK_TARGETS = [
	"github",
	"get-started",
	"docs",
	"feedback",
	"download",
] as const;
export type ClickTarget = (typeof CLICK_TARGETS)[number];
export function isClickTarget(v: unknown): v is ClickTarget {
	return (
		typeof v === "string" && (CLICK_TARGETS as readonly string[]).includes(v)
	);
}
