import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Files offered for download from strokepack.io. Only files listed in
 * downloads.json can be served, each with its SHA-256; a file that does not
 * match its checksum at start-up is refused, so a swapped file is never served.
 */
export interface DownloadFile {
	name: string;
	sha256: string;
	size: number;
	path: string;
}

const NAME = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const SHA = /^[0-9a-f]{64}$/;

export class DownloadCatalog {
	private constructor(private readonly files: Map<string, DownloadFile>) {}

	static empty(): DownloadCatalog {
		return new DownloadCatalog(new Map());
	}

	/** Reads `dir/downloads.json`: [{ "name": "...", "sha256": "..." }]. A missing manifest means no downloads. */
	static load(dir: string): DownloadCatalog {
		const manifest = join(dir, "downloads.json");
		if (!existsSync(manifest)) return DownloadCatalog.empty();
		const list: unknown = JSON.parse(readFileSync(manifest, "utf8"));
		if (!Array.isArray(list) || list.length > 200)
			throw new Error("downloads.json must be a list of up to 200 files");
		const files = new Map<string, DownloadFile>();
		for (const item of list) {
			const name = (item as { name?: unknown })?.name;
			const sha256 = (item as { sha256?: unknown })?.sha256;
			if (
				typeof name !== "string" ||
				!NAME.test(name) ||
				name === "downloads.json"
			)
				throw new Error(`downloads.json: bad file name ${String(name)}`);
			if (typeof sha256 !== "string" || !SHA.test(sha256))
				throw new Error(`downloads.json: bad sha256 for ${name}`);
			if (files.has(name))
				throw new Error(`downloads.json: ${name} listed twice`);
			const path = join(dir, name);
			const st = lstatSync(path);
			if (!st.isFile()) throw new Error(`${name} is not a regular file`);
			const actual = createHash("sha256")
				.update(readFileSync(path))
				.digest("hex");
			if (actual !== sha256)
				throw new Error(`${name} does not match its sha256`);
			files.set(name, { name, sha256, size: st.size, path });
		}
		return new DownloadCatalog(files);
	}

	get(name: string): DownloadFile | null {
		return NAME.test(name) ? (this.files.get(name) ?? null) : null;
	}

	get size(): number {
		return this.files.size;
	}
}
