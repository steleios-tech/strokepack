import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "./config.ts";
import { openDatabase } from "./db/Db.ts";
import { App } from "./http/App.ts";
import { JsonLogger } from "./log.ts";
import { AuditRepository } from "./repos/AuditRepository.ts";
import { FeedbackRepository } from "./repos/FeedbackRepository.ts";
import { StatsRepository } from "./repos/StatsRepository.ts";
import { DownloadCatalog } from "./services/DownloadCatalog.ts";
import { FeedbackService } from "./services/FeedbackService.ts";
import { type CountryLookup, GeoIpIndex, NoGeoIp } from "./services/GeoIp.ts";
import { GithubDownloads } from "./services/GithubDownloads.ts";
import { pagesFromSitemap, StatsService } from "./services/StatsService.ts";
import { VisitorHasher } from "./services/VisitorHasher.ts";

/** strokepack.io feedback and statistics service. Configuration: see config.ts. */
const cfg = loadConfig(process.env);
const log = new JsonLogger("site.api", cfg.logLevel);
const db = openDatabase(cfg.dbPath, cfg.migrationsDir);

let geo: CountryLookup = new NoGeoIp();
if (cfg.geoipCsv !== "") {
	const raw = readFileSync(cfg.geoipCsv);
	const csv = cfg.geoipCsv.endsWith(".gz") ? Bun.gunzipSync(raw) : raw;
	const idx = GeoIpIndex.fromCsv(new TextDecoder().decode(csv));
	geo = idx;
	log.log("info", "geoip loaded", { ranges: idx.size });
} else log.log("warn", "no GEOIP_CSV: every country is ZZ");

const sitemap = join(cfg.siteDir, "sitemap.xml");
if (!existsSync(sitemap)) throw new Error(`no sitemap at ${sitemap}`);
const pages = pagesFromSitemap(readFileSync(sitemap, "utf8"), cfg.origin);
if (pages.size === 0)
	throw new Error("the sitemap lists no pages for this origin");

const statsRepo = new StatsRepository(db);
const stats = new StatsService(
	statsRepo,
	new VisitorHasher(cfg.secret),
	pages,
	new URL(cfg.origin).hostname,
);
const feedback = new FeedbackService(
	new FeedbackRepository(db),
	new AuditRepository(db),
	log,
);
const downloads =
	cfg.downloadsDir === ""
		? DownloadCatalog.empty()
		: DownloadCatalog.load(cfg.downloadsDir);

const app = new App(
	{
		feedback,
		stats,
		geo,
		downloads,
		log,
		origin: cfg.origin,
		trustProxy: cfg.trustProxy,
	},
	(req) => server.requestIP(req)?.address ?? "0.0.0.0",
);
const server = Bun.serve({
	hostname: cfg.host,
	port: cfg.port,
	maxRequestBodySize: 64 * 1024,
	fetch: (req) => app.handle(req),
});

// Housekeeping: roll visitor hashes into daily counts every hour, GitHub
// download counts once a day. Failures are logged, never fatal.
const HOUR = 60 * 60 * 1000;
const rollUp = () => {
	try {
		const n = stats.rollUp(new Date());
		if (n > 0) log.log("info", "visitor hashes rolled up", { deleted: n });
	} catch (e) {
		log.log("error", "roll-up failed", {
			error: e instanceof Error ? e.message : String(e),
		});
	}
};
rollUp();
setInterval(rollUp, HOUR);
if (cfg.githubRepo !== "") {
	const gh = new GithubDownloads(cfg.githubRepo, statsRepo, log);
	const snap = () =>
		gh.snapshot().catch((e) =>
			log.log("warn", "github snapshot failed", {
				error: e instanceof Error ? e.message : String(e),
			}),
		);
	snap();
	setInterval(snap, 24 * HOUR);
}

log.log("info", "listening", {
	host: cfg.host,
	port: server.port,
	pages: pages.size,
	downloads: downloads.size,
	trust_proxy: cfg.trustProxy,
});
