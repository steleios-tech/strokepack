import type { StatsStore } from "../repos/StatsRepository.ts";
import { utcDay, type VisitorHasher } from "./VisitorHasher.ts";
import { isClickTarget, PAGE_PATH, referrerHost } from "./validation.ts";

export interface Visit {
	ip: string;
	userAgent: string;
	country: string;
	now: Date;
}

/**
 * Anonymous, aggregate statistics. Page views only count for pages that
 * exist on the site; unknown paths and click targets are ignored, so the
 * tables cannot be filled with junk.
 */
export class StatsService {
	constructor(
		private readonly store: StatsStore,
		private readonly hasher: VisitorHasher,
		private readonly pages: ReadonlySet<string>,
		private readonly ownHost: string,
	) {}

	/** Returns false when the beacon was ignored. */
	pageView(body: unknown, v: Visit): boolean {
		if (typeof body !== "object" || body === null) return false;
		const b = body as Record<string, unknown>;
		const path = b.p;
		if (
			typeof path !== "string" ||
			!PAGE_PATH.test(path) ||
			!this.pages.has(path)
		)
			return false;
		const day = utcDay(v.now);
		this.store.addPageView(
			day,
			path,
			v.country,
			referrerHost(b.r, this.ownHost),
		);
		this.store.addVisitor(day, this.hasher.hash(day, v.ip, v.userAgent));
		return true;
	}

	click(body: unknown, v: Visit): boolean {
		if (typeof body !== "object" || body === null) return false;
		const t = (body as Record<string, unknown>).t;
		if (!isClickTarget(t)) return false;
		this.store.addClick(utcDay(v.now), t, v.country);
		return true;
	}

	download(file: string, v: Visit): void {
		this.store.addSiteDownload(utcDay(v.now), file, v.country);
	}

	/** Rolls yesterday's and older visitor hashes into counts and deletes them. */
	rollUp(now: Date): number {
		return this.store.rollUpVisitors(utcDay(now));
	}
}

/** The site's page paths from its sitemap.xml: "/" plus every "/x.html". */
export function pagesFromSitemap(xml: string, origin: string): Set<string> {
	const out = new Set<string>();
	for (const m of xml.matchAll(/<loc>([^<]{1,300})<\/loc>/g)) {
		const loc = m[1] ?? "";
		if (!loc.startsWith(`${origin}/`)) continue;
		const path = loc.slice(origin.length);
		if (PAGE_PATH.test(path)) out.add(path);
	}
	return out;
}
