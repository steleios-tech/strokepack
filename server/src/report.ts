import { openDatabase } from "./db/Db.ts";
import { MemoryLogger } from "./log.ts";
import { AuditRepository } from "./repos/AuditRepository.ts";
import {
	FeedbackRepository,
	STATUSES,
	type Status,
} from "./repos/FeedbackRepository.ts";
import { StatsRepository } from "./repos/StatsRepository.ts";
import { FeedbackService } from "./services/FeedbackService.ts";
import { utcDay } from "./services/VisitorHasher.ts";

/**
 * The command-line report, run on the server over SSH:
 *   bun run server/src/report.ts stats [days]        visits, countries, referrers, clicks, downloads
 *   bun run server/src/report.ts feedback [new|read|done] [limit]
 *   bun run server/src/report.ts status FB-XXXXXXXX read|done
 *   bun run server/src/report.ts delete FB-XXXXXXXX  (on request; audited)
 *   bun run server/src/report.ts verify-audit
 * DB_PATH and MIGRATIONS_DIR come from the environment, as for the service.
 */
const [cmd = "stats", a, b] = process.argv.slice(2);
const dbPath = process.env.DB_PATH;
const migrations = process.env.MIGRATIONS_DIR;
if (!dbPath || !migrations)
	throw new Error("DB_PATH and MIGRATIONS_DIR are required");
const db = openDatabase(dbPath, migrations);
const audit = new AuditRepository(db);
const feedback = new FeedbackService(
	new FeedbackRepository(db),
	audit,
	new MemoryLogger(),
);
const actor = "admin-cli";
const out = (s = "") => console.log(s);

function table(rows: Record<string, unknown>[], cols: string[]): void {
	if (rows.length === 0) {
		out("  (none)");
		return;
	}
	const w = cols.map((c) =>
		Math.max(c.length, ...rows.map((r) => String(r[c] ?? "").length)),
	);
	out(`  ${cols.map((c, i) => c.padEnd(w[i] ?? 0)).join("  ")}`);
	for (const r of rows)
		out(
			`  ${cols.map((c, i) => String(r[c] ?? "").padEnd(w[i] ?? 0)).join("  ")}`,
		);
}

switch (cmd) {
	case "stats": {
		const days = Number(a ?? "30");
		if (!Number.isInteger(days) || days < 1 || days > 3650)
			throw new Error("days must be 1 to 3650");
		const since = utcDay(new Date(Date.now() - (days - 1) * 86_400_000));
		const s = new StatsRepository(db).summary(since);
		out(`strokepack.io, last ${days} days (since ${since})`);
		out(`  page views ${s.views}, unique visitors ${s.visitors}`);
		out("\nPer day");
		table(s.daily, ["day", "views", "visitors"]);
		out("\nTop pages");
		table(s.topPages, ["path", "views"]);
		out("\nCountries (ZZ = unknown)");
		table(s.countries, ["country", "views"]);
		out("\nReferring sites");
		table(s.referrers, ["referrer", "views"]);
		out("\nLink clicks");
		table(s.clicks, ["target", "clicks"]);
		out("\nDownloads from strokepack.io");
		table(s.siteDownloads, ["file", "downloads"]);
		out("\nGitHub release downloads (latest snapshot, all time)");
		table(s.githubDownloads, ["tag", "asset", "downloads"]);
		break;
	}
	case "feedback": {
		const status =
			a && (STATUSES as readonly string[]).includes(a)
				? (a as Status)
				: undefined;
		const limit = Number((status ? b : a) ?? "50");
		for (const f of feedback.list(limit, status)) {
			out(`${f.ref}  ${f.createdAt}  ${f.topic}  ${f.country}  [${f.status}]`);
			if (f.name || f.email)
				out(
					`  from: ${f.name}${f.email ? ` <${f.email}>` : ""}${f.contactOk ? "  (reply welcome)" : ""}`,
				);
			if (f.useCase) out(`  use case: ${f.useCase}`);
			out(`  ${f.message.replace(/\n/g, "\n  ")}`);
			out();
		}
		break;
	}
	case "status":
		out(
			feedback.setStatus(a ?? "", b ?? "", actor)
				? "updated"
				: "no such feedback",
		);
		break;
	case "delete":
		out(feedback.delete(a ?? "", actor) ? "deleted" : "no such feedback");
		break;
	case "verify-audit": {
		const broken = audit.verify();
		out(
			broken === null
				? "audit log intact"
				: `audit log BROKEN at row ${broken}`,
		);
		if (broken !== null) process.exitCode = 1;
		break;
	}
	default:
		throw new Error(
			`unknown command ${cmd}: use stats, feedback, status, delete or verify-audit`,
		);
}
db.close();
