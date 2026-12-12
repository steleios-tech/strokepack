import type { Database } from "bun:sqlite";

export interface StatsStore {
	addPageView(
		day: string,
		path: string,
		country: string,
		referrer: string,
	): void;
	/** Records a visitor hash for the day; true when it is new that day. */
	addVisitor(day: string, hash: string): boolean;
	/** Turns visitor hashes before `day` into daily counts, then deletes them. */
	rollUpVisitors(beforeDay: string): number;
	addClick(day: string, target: string, country: string): void;
	addSiteDownload(day: string, file: string, country: string): void;
	setGithubDownloads(
		day: string,
		tag: string,
		asset: string,
		downloads: number,
	): void;
	summary(sinceDay: string): StatsSummary;
}

export interface StatsSummary {
	views: number;
	visitors: number;
	topPages: { path: string; views: number }[];
	countries: { country: string; views: number }[];
	referrers: { referrer: string; views: number }[];
	clicks: { target: string; clicks: number }[];
	siteDownloads: { file: string; downloads: number }[];
	githubDownloads: { tag: string; asset: string; downloads: number }[];
	daily: { day: string; views: number; visitors: number }[];
}

/** Aggregate counters in SQLite: upserts that add one, never one row per visit. */
export class StatsRepository implements StatsStore {
	constructor(private readonly db: Database) {}

	addPageView(
		day: string,
		path: string,
		country: string,
		referrer: string,
	): void {
		this.db
			.query(
				`INSERT INTO page_views (day, path, country, referrer, views) VALUES (?, ?, ?, ?, 1)
				 ON CONFLICT (day, path, country, referrer) DO UPDATE SET views = views + 1`,
			)
			.run(day, path, country, referrer);
	}

	addVisitor(day: string, hash: string): boolean {
		return (
			this.db
				.query("INSERT OR IGNORE INTO visitor_hashes (day, hash) VALUES (?, ?)")
				.run(day, hash).changes === 1
		);
	}

	rollUpVisitors(beforeDay: string): number {
		return this.db.transaction(() => {
			this.db
				.query(
					`INSERT INTO daily_visitors (day, visitors)
					 SELECT day, COUNT(*) FROM visitor_hashes WHERE day < ? GROUP BY day
					 ON CONFLICT (day) DO UPDATE SET visitors = visitors + excluded.visitors`,
				)
				.run(beforeDay);
			return this.db
				.query("DELETE FROM visitor_hashes WHERE day < ?")
				.run(beforeDay).changes;
		})();
	}

	addClick(day: string, target: string, country: string): void {
		this.db
			.query(
				`INSERT INTO link_clicks (day, target, country, clicks) VALUES (?, ?, ?, 1)
				 ON CONFLICT (day, target, country) DO UPDATE SET clicks = clicks + 1`,
			)
			.run(day, target, country);
	}

	addSiteDownload(day: string, file: string, country: string): void {
		this.db
			.query(
				`INSERT INTO site_downloads (day, file, country, downloads) VALUES (?, ?, ?, 1)
				 ON CONFLICT (day, file, country) DO UPDATE SET downloads = downloads + 1`,
			)
			.run(day, file, country);
	}

	setGithubDownloads(
		day: string,
		tag: string,
		asset: string,
		downloads: number,
	): void {
		this.db
			.query(
				`INSERT INTO github_downloads (day, tag, asset, downloads) VALUES (?, ?, ?, ?)
				 ON CONFLICT (day, tag, asset) DO UPDATE SET downloads = excluded.downloads`,
			)
			.run(day, tag, asset, downloads);
	}

	summary(sinceDay: string): StatsSummary {
		const all = <T>(sql: string, ...args: (string | number)[]) =>
			this.db.query<T, (string | number)[]>(sql).all(...args);
		const one = (sql: string, ...args: string[]) =>
			this.db.query<{ n: number | null }, string[]>(sql).get(...args)?.n ?? 0;
		const latestGithub =
			this.db
				.query<{ day: string | null }, []>(
					"SELECT MAX(day) AS day FROM github_downloads",
				)
				.get()?.day ?? null;
		return {
			views: one(
				"SELECT SUM(views) AS n FROM page_views WHERE day >= ?",
				sinceDay,
			),
			visitors:
				one(
					"SELECT SUM(visitors) AS n FROM daily_visitors WHERE day >= ?",
					sinceDay,
				) +
				one(
					"SELECT COUNT(*) AS n FROM visitor_hashes WHERE day >= ?",
					sinceDay,
				),
			topPages: all(
				"SELECT path, SUM(views) AS views FROM page_views WHERE day >= ? GROUP BY path ORDER BY views DESC, path LIMIT 15",
				sinceDay,
			),
			countries: all(
				"SELECT country, SUM(views) AS views FROM page_views WHERE day >= ? GROUP BY country ORDER BY views DESC, country LIMIT 25",
				sinceDay,
			),
			referrers: all(
				"SELECT referrer, SUM(views) AS views FROM page_views WHERE day >= ? AND referrer <> '' GROUP BY referrer ORDER BY views DESC, referrer LIMIT 15",
				sinceDay,
			),
			clicks: all(
				"SELECT target, SUM(clicks) AS clicks FROM link_clicks WHERE day >= ? GROUP BY target ORDER BY clicks DESC, target",
				sinceDay,
			),
			siteDownloads: all(
				"SELECT file, SUM(downloads) AS downloads FROM site_downloads WHERE day >= ? GROUP BY file ORDER BY downloads DESC, file",
				sinceDay,
			),
			githubDownloads: latestGithub
				? all(
						"SELECT tag, asset, downloads FROM github_downloads WHERE day = ? ORDER BY downloads DESC, tag, asset",
						latestGithub,
					)
				: [],
			daily: all(
				`SELECT d.day AS day, d.views AS views,
				        COALESCE((SELECT visitors FROM daily_visitors v WHERE v.day = d.day), 0)
				      + (SELECT COUNT(*) FROM visitor_hashes h WHERE h.day = d.day) AS visitors
				 FROM (SELECT day, SUM(views) AS views FROM page_views WHERE day >= ? GROUP BY day) d
				 ORDER BY d.day`,
				sinceDay,
			),
		};
	}
}
