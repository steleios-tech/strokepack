import type { Logger } from "../log.ts";
import type { StatsStore } from "../repos/StatsRepository.ts";
import { utcDay } from "./VisitorHasher.ts";

/** The slice of GitHub's release JSON that is used, checked field by field. */
interface Release {
	tag: string;
	assets: { name: string; downloads: number }[];
}

const NAME = /^[A-Za-z0-9._+-]{1,128}$/;

export function parseReleases(json: unknown): Release[] {
	if (!Array.isArray(json)) throw new Error("releases: expected an array");
	return json.slice(0, 100).map((r, i) => {
		const tag = (r as { tag_name?: unknown })?.tag_name;
		const assets = (r as { assets?: unknown })?.assets;
		if (typeof tag !== "string" || !NAME.test(tag))
			throw new Error(`release ${i}: bad tag_name`);
		if (!Array.isArray(assets)) throw new Error(`release ${i}: bad assets`);
		return {
			tag,
			assets: assets.slice(0, 100).map((a, j) => {
				const name = (a as { name?: unknown })?.name;
				const n = (a as { download_count?: unknown })?.download_count;
				if (typeof name !== "string" || !NAME.test(name))
					throw new Error(`release ${i} asset ${j}: bad name`);
				if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0)
					throw new Error(`release ${i} asset ${j}: bad download_count`);
				return { name, downloads: n };
			}),
		};
	});
}

/**
 * Once a day, reads the download counts of the repository's GitHub release
 * files (public API, no token) and stores a snapshot. The URL is fixed from
 * a validated "owner/repo", so it cannot be pointed anywhere else.
 */
export class GithubDownloads {
	private readonly url: string;

	constructor(
		repo: string,
		private readonly store: StatsStore,
		private readonly log: Logger,
		private readonly fetcher: typeof fetch = fetch,
	) {
		if (
			!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/.test(repo)
		)
			throw new Error(`bad GitHub repository: ${repo}`);
		this.url = `https://api.github.com/repos/${repo}/releases?per_page=100`;
	}

	async snapshot(now = new Date()): Promise<number> {
		const res = await this.fetcher(this.url, {
			headers: {
				Accept: "application/vnd.github+json",
				"User-Agent": "strokepack-site-stats",
				"X-GitHub-Api-Version": "2022-11-28",
			},
			redirect: "error",
			signal: AbortSignal.timeout(15_000),
		});
		if (!res.ok) throw new Error(`GitHub API answered ${res.status}`);
		const text = await res.text();
		if (text.length > 5_000_000) throw new Error("GitHub API answer too large");
		const releases = parseReleases(JSON.parse(text));
		const day = utcDay(now);
		let n = 0;
		for (const r of releases)
			for (const a of r.assets) {
				this.store.setGithubDownloads(day, r.tag, a.name, a.downloads);
				n++;
			}
		this.log.log("info", "github downloads snapshot", {
			releases: releases.length,
			assets: n,
		});
		return n;
	}
}
