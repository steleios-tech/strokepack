import {
	copyFileSync,
	existsSync,
	lstatSync,
	mkdirSync,
	readdirSync,
	readFileSync,
} from "node:fs";
import { dirname, join, posix, relative, resolve, sep } from "node:path";
import type { ReleaseManifest } from "../manifest.ts";

/** One reason a file can't be released. */
export interface Finding {
	path: string;
	rule: string;
}

export interface ExportReport {
	files: string[];
	bytes: number;
}

export class ReleaseError extends Error {
	override readonly name = "ReleaseError";
	constructor(readonly findings: Finding[]) {
		super(
			`release refused:\n  ${findings.map((f) => `${f.path}: ${f.rule}`).join("\n  ")}`,
		);
	}
}

/** File names that are secrets or private state, wherever they appear. */
const SECRET_NAMES: { re: RegExp; rule: string }[] = [
	{
		re: /^\.env(?!\.example$)(\..+)?$/,
		rule: "environment file (only .env.example may ship)",
	},
	{
		re: /\.(key|sign|pem|p12|pfx|jks|keystore)$/i,
		rule: "key or certificate file",
	},
	{ re: /^id_(rsa|ecdsa|ed25519)/, rule: "SSH key" },
	{ re: /\.(exe|dll|so|dylib)$/i, rule: "compiled binary" },
];

/** Content that must never be published. */
const SECRET_CONTENT: { re: RegExp; rule: string }[] = [
	{ re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, rule: "private key" },
	{ re: /\bAKIA[0-9A-Z]{16}\b/, rule: "AWS access key id" },
	{ re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, rule: "GitHub token" },
	{
		re: /[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}[A-Za-z0-9._-]+/,
		rule: "Windows home path",
	},
	{ re: /\/Users\/[a-z][a-z0-9._-]*\//, rule: "macOS home path" },
	{ re: /\/home\/(?!runner\/)[a-z][a-z0-9._-]*\//, rule: "Linux home path" },
];

/**
 * Copies the release allowlist into a fresh folder, refusing the whole export
 * if any file looks like a secret, a personal path, a deny-listed term, an
 * unexpected binary, a symlink or an oversized file. Nothing is written
 * unless every file passes.
 */
export class ReleaseExporter {
	constructor(
		private readonly manifest: ReleaseManifest,
		/** Extra case-insensitive terms to refuse (names, emails); kept out of the repo. */
		private readonly denyTerms: string[] = [],
	) {
		for (const t of denyTerms) {
			if (typeof t !== "string" || t.trim().length < 3) {
				throw new Error("deny terms must be strings of at least 3 characters");
			}
		}
	}

	/** Lists the files the release would contain, relative to root, with forward slashes. */
	collect(root: string): string[] {
		const base = resolve(root);
		const out = new Set<string>();
		for (const entry of this.manifest.include) {
			const path = this.safeRel(entry);
			const abs = join(base, path);
			if (!existsSync(abs))
				throw new ReleaseError([
					{ path: entry, rule: "listed in the manifest but missing" },
				]);
			this.walk(base, abs, out);
		}
		return [...out].sort();
	}

	/** Every reason the listed files can't be released; empty means clean. */
	scan(root: string, files: string[]): Finding[] {
		const findings: Finding[] = [];
		const terms = this.denyTerms.map((t) => t.trim().toLowerCase());
		for (const f of files) {
			const abs = join(root, f);
			const name = posix.basename(f);
			for (const s of SECRET_NAMES)
				if (s.re.test(name)) findings.push({ path: f, rule: s.rule });
			const st = lstatSync(abs);
			if (st.size > this.manifest.maxFileBytes)
				findings.push({
					path: f,
					rule: `larger than ${this.manifest.maxFileBytes} bytes`,
				});
			if (this.manifest.binaries.includes(f)) continue;
			const bytes = readFileSync(abs);
			let text: string;
			try {
				text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
			} catch {
				findings.push({ path: f, rule: "binary file not in the allowed list" });
				continue;
			}
			if (text.includes("\u0000"))
				findings.push({ path: f, rule: "contains NUL bytes" });
			for (const s of SECRET_CONTENT)
				if (s.re.test(text)) findings.push({ path: f, rule: s.rule });
			const lower = text.toLowerCase();
			for (const t of terms)
				if (lower.includes(t))
					findings.push({ path: f, rule: "contains a deny-listed term" });
		}
		return findings;
	}

	/** Scans, then copies into outDir, which must be new and outside the repo. */
	export(root: string, outDir: string): ExportReport {
		const base = resolve(root);
		const out = resolve(outDir);
		if (
			out === base ||
			out.startsWith(base + sep) ||
			base.startsWith(out + sep)
		) {
			throw new ReleaseError([
				{ path: outDir, rule: "output must be outside the repository" },
			]);
		}
		if (existsSync(out) && readdirSync(out).length > 0) {
			throw new ReleaseError([
				{ path: outDir, rule: "output folder exists and is not empty" },
			]);
		}
		const files = this.collect(base);
		const findings = this.scan(base, files);
		if (findings.length > 0) throw new ReleaseError(findings);
		let bytes = 0;
		for (const f of files) {
			const to = join(out, f);
			mkdirSync(dirname(to), { recursive: true });
			copyFileSync(join(base, f), to);
			bytes += lstatSync(to).size;
		}
		return { files, bytes };
	}

	private walk(base: string, abs: string, out: Set<string>): void {
		const rel = relative(base, abs).split(sep).join("/");
		const st = lstatSync(abs);
		if (st.isSymbolicLink())
			throw new ReleaseError([
				{
					path: rel,
					rule: "symlink (refused: it could point outside the release)",
				},
			]);
		if (this.excluded(rel, st.isDirectory())) return;
		if (st.isDirectory()) {
			if (this.manifest.skipDirs.includes(posix.basename(rel))) return;
			for (const name of readdirSync(abs).sort())
				this.walk(base, join(abs, name), out);
		} else if (st.isFile()) {
			out.add(rel);
		}
	}

	private excluded(rel: string, isDir: boolean): boolean {
		const key = isDir ? `${rel}/` : rel;
		return this.manifest.exclude.some((e) =>
			e.endsWith("/") ? key.startsWith(e) : rel === e,
		);
	}

	private safeRel(p: string): string {
		const clean = p.endsWith("/") ? p.slice(0, -1) : p;
		if (
			clean === "" ||
			clean.startsWith("/") ||
			clean.includes("\\") ||
			clean.split("/").includes("..") ||
			/^[a-z]:/i.test(clean)
		) {
			throw new ReleaseError([
				{
					path: p,
					rule: "manifest paths must be relative and inside the repo",
				},
			]);
		}
		return clean;
	}
}

/** Reads the optional local deny list: one term per line, # comments. */
export function readDenyList(file: string): string[] {
	if (!existsSync(file)) return [];
	return readFileSync(file, "utf8")
		.split(/\r?\n/)
		.map((l) => l.trim())
		.filter((l) => l !== "" && !l.startsWith("#"));
}
