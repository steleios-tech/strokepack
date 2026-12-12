import type { Logger } from "../log.ts";
import type { DownloadCatalog } from "../services/DownloadCatalog.ts";
import type { FeedbackService } from "../services/FeedbackService.ts";
import type { CountryLookup } from "../services/GeoIp.ts";
import { RateLimiter } from "../services/RateLimiter.ts";
import type { StatsService, Visit } from "../services/StatsService.ts";

export interface AppDeps {
	feedback: FeedbackService;
	stats: StatsService;
	geo: CountryLookup;
	downloads: DownloadCatalog;
	log: Logger;
	/** The site's origin, e.g. https://strokepack.io. Posts from anywhere else are refused. */
	origin: string;
	/** True behind Caddy: the client address is the X-Forwarded-For value Caddy sets. */
	trustProxy: boolean;
	now?: () => Date;
}

/** The peer address as Bun reports it; passed in so tests can supply one. */
export type PeerAddress = (req: Request) => string;

const HEADERS = {
	"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cache-Control": "no-store",
	"Cross-Origin-Resource-Policy": "same-origin",
};

const MAX_BODY = { feedback: 16 * 1024, beacon: 2 * 1024 } as const;

class HttpError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		readonly extra: Record<string, unknown> = {},
	) {
		super(code);
	}
}

function json(
	status: number,
	body: unknown,
	requestId: string,
	extra: Record<string, string> = {},
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			...HEADERS,
			"Content-Type": "application/json; charset=utf-8",
			"X-Request-Id": requestId,
			...extra,
		},
	});
}

/**
 * The HTTP layer: middleware (request id, security headers, method and origin
 * checks, body limits, rate limits, error handling) around thin handlers that
 * call the services. No cookies are read or set.
 */
export class App {
	private readonly limits = {
		feedbackHour: new RateLimiter(5, 60 * 60 * 1000),
		beaconMinute: new RateLimiter(120, 60 * 1000),
		downloadMinute: new RateLimiter(30, 60 * 1000),
	};
	private readonly now: () => Date;

	constructor(
		private readonly deps: AppDeps,
		private readonly peer: PeerAddress,
	) {
		if (!/^https?:\/\/[a-z0-9.-]+(:\d{2,5})?$/.test(deps.origin))
			throw new Error(`bad origin: ${deps.origin}`);
		this.now = deps.now ?? (() => new Date());
	}

	async handle(req: Request): Promise<Response> {
		const requestId = crypto.randomUUID();
		const started = performance.now();
		const url = new URL(req.url);
		let res: Response;
		try {
			res = await this.route(req, url, requestId);
		} catch (e) {
			if (e instanceof HttpError)
				res = json(
					e.status,
					{ ok: false, error: e.code, ...e.extra },
					requestId,
				);
			else {
				this.deps.log.log("error", "request failed", {
					request_id: requestId,
					path: url.pathname,
					error: e instanceof Error ? e.message : String(e),
				});
				res = json(500, { ok: false, error: "server_error" }, requestId);
			}
		}
		this.deps.log.log(res.status >= 500 ? "error" : "debug", "request", {
			request_id: requestId,
			method: req.method,
			path: url.pathname,
			status: res.status,
			ms: Math.round(performance.now() - started),
		});
		return res;
	}

	private async route(
		req: Request,
		url: URL,
		requestId: string,
	): Promise<Response> {
		const p = url.pathname;
		if (p === "/api/health" && req.method === "GET")
			return json(200, { ok: true }, requestId);
		if (p === "/api/feedback") return this.feedback(req, requestId);
		if (p === "/api/hit")
			return this.beacon(req, requestId, (b, v) =>
				this.deps.stats.pageView(b, v),
			);
		if (p === "/api/click")
			return this.beacon(req, requestId, (b, v) => this.deps.stats.click(b, v));
		if (p.startsWith("/download/"))
			return this.download(req, p.slice("/download/".length), requestId);
		throw new HttpError(404, "not_found");
	}

	// ---- middleware ----------------------------------------------------------

	private clientIp(req: Request): string {
		if (this.deps.trustProxy) {
			// Caddy replaces any client-sent value with the real peer address.
			const fwd = req.headers.get("x-forwarded-for") ?? "";
			const first = fwd.split(",")[0]?.trim() ?? "";
			if (first !== "" && first.length <= 45 && /^[0-9a-fA-F:.]+$/.test(first))
				return first;
		}
		return this.peer(req);
	}

	private visit(req: Request): Visit {
		const ip = this.clientIp(req);
		return {
			ip,
			userAgent: (req.headers.get("user-agent") ?? "").slice(0, 512),
			country: this.deps.geo.country(ip),
			now: this.now(),
		};
	}

	private requirePost(req: Request): void {
		if (req.method !== "POST") throw new HttpError(405, "method_not_allowed");
		// Same-origin only: browsers always send Origin on POST, and other sites cannot fake it.
		if (req.headers.get("origin") !== this.deps.origin)
			throw new HttpError(403, "bad_origin");
	}

	private rate(limiter: RateLimiter, key: string): void {
		if (!limiter.allow(key)) throw new HttpError(429, "too_many_requests");
	}

	private async readJson(
		req: Request,
		max: number,
		requireJsonType: boolean,
	): Promise<unknown> {
		const type = (req.headers.get("content-type") ?? "")
			.split(";")[0]
			?.trim()
			.toLowerCase();
		if (requireJsonType && type !== "application/json")
			throw new HttpError(415, "json_required");
		if (
			!requireJsonType &&
			type !== "application/json" &&
			type !== "text/plain"
		)
			throw new HttpError(415, "bad_type");
		const declared = Number(req.headers.get("content-length") ?? "0");
		if (declared > max) throw new HttpError(413, "too_large");
		const buf = await req.arrayBuffer();
		if (buf.byteLength > max) throw new HttpError(413, "too_large");
		let text: string;
		try {
			text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
		} catch {
			throw new HttpError(400, "bad_encoding");
		}
		try {
			return JSON.parse(text);
		} catch {
			throw new HttpError(400, "bad_json");
		}
	}

	// ---- handlers ------------------------------------------------------------

	private async feedback(req: Request, requestId: string): Promise<Response> {
		this.requirePost(req);
		// application/json makes a cross-site browser request need a CORS
		// pre-flight, which this service never grants: a second CSRF barrier.
		const body = await this.readJson(req, MAX_BODY.feedback, true);
		const v = this.visit(req);
		this.rate(this.limits.feedbackHour, v.ip);
		const r = this.deps.feedback.submit(body, {
			requestId,
			country: v.country,
			now: v.now,
		});
		if (r.kind === "invalid")
			throw new HttpError(422, "invalid", { fields: r.errors });
		if (r.kind === "busy") throw new HttpError(503, "busy");
		return json(201, { ok: true, ref: r.ref }, requestId);
	}

	private async beacon(
		req: Request,
		requestId: string,
		record: (body: unknown, v: Visit) => boolean,
	): Promise<Response> {
		this.requirePost(req);
		// sendBeacon posts text/plain; the body is still JSON.
		const body = await this.readJson(req, MAX_BODY.beacon, false);
		const v = this.visit(req);
		this.rate(this.limits.beaconMinute, v.ip);
		record(body, v);
		return new Response(null, {
			status: 204,
			headers: { ...HEADERS, "X-Request-Id": requestId },
		});
	}

	private download(req: Request, name: string, requestId: string): Response {
		if (req.method !== "GET" && req.method !== "HEAD")
			throw new HttpError(405, "method_not_allowed");
		const file = this.deps.downloads.get(name);
		if (!file) throw new HttpError(404, "not_found");
		const v = this.visit(req);
		this.rate(this.limits.downloadMinute, v.ip);
		if (req.method === "GET") this.deps.stats.download(file.name, v);
		return new Response(req.method === "HEAD" ? null : Bun.file(file.path), {
			status: 200,
			headers: {
				...HEADERS,
				"Content-Type": "application/octet-stream",
				"Content-Length": String(file.size),
				"Content-Disposition": `attachment; filename="${file.name}"`,
				"X-Checksum-Sha256": file.sha256,
				"X-Request-Id": requestId,
			},
		});
	}
}
