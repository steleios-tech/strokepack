import { readFileSync, statSync } from "node:fs";

/** Service settings from environment variables, all checked at start-up (fail closed). */
export interface Config {
	port: number;
	host: string;
	dbPath: string;
	migrationsDir: string;
	origin: string;
	siteDir: string;
	geoipCsv: string;
	downloadsDir: string;
	githubRepo: string;
	secret: Uint8Array;
	trustProxy: boolean;
	logLevel: "debug" | "info" | "warn" | "error";
}

type Env = Record<string, string | undefined>;

function need(env: Env, key: string): string {
	const v = env[key];
	if (v === undefined || v.trim() === "") throw new Error(`${key} is required`);
	return v.trim();
}

/** Reads the visitor-hash secret: at least 32 random bytes, hex-encoded, from a file only its owner can read. */
export function readSecret(
	path: string,
	checkMode = process.platform !== "win32",
): Uint8Array {
	if (checkMode && (statSync(path).mode & 0o077) !== 0)
		throw new Error(
			`${path} must not be readable by group or others (chmod 600)`,
		);
	const hex = readFileSync(path, "utf8").trim();
	if (!/^[0-9a-f]{64,256}$/.test(hex) || hex.length % 2 !== 0)
		throw new Error("secret file must hold 32 to 128 bytes as lowercase hex");
	return Uint8Array.from(hex.match(/../g) ?? [], (h) => Number.parseInt(h, 16));
}

export function loadConfig(
	env: Env,
	readSecretFile: (p: string) => Uint8Array = readSecret,
): Config {
	const port = Number(env.PORT ?? "8787");
	if (!Number.isInteger(port) || port < 1024 || port > 65535)
		throw new Error("PORT must be 1024 to 65535");
	const host = env.HOST ?? "127.0.0.1";
	if (!/^(127\.0\.0\.1|0\.0\.0\.0|::1?)$/.test(host))
		throw new Error("HOST must be 127.0.0.1, 0.0.0.0, :: or ::1");
	const origin = need(env, "ORIGIN");
	if (!/^(https:\/\/[a-z0-9.-]+|http:\/\/127\.0\.0\.1:\d{2,5})$/.test(origin))
		throw new Error(
			"ORIGIN must be https://host (or http://127.0.0.1:port for local testing)",
		);
	const trust = env.TRUST_PROXY ?? "false";
	if (trust !== "true" && trust !== "false")
		throw new Error("TRUST_PROXY must be true or false");
	const level = env.LOG_LEVEL ?? "info";
	if (!["debug", "info", "warn", "error"].includes(level))
		throw new Error("LOG_LEVEL must be debug, info, warn or error");
	return {
		port,
		host,
		dbPath: need(env, "DB_PATH"),
		migrationsDir: need(env, "MIGRATIONS_DIR"),
		origin,
		siteDir: need(env, "SITE_DIR"),
		geoipCsv: env.GEOIP_CSV ?? "",
		downloadsDir: env.DOWNLOADS_DIR ?? "",
		githubRepo: env.GITHUB_REPO ?? "",
		secret: readSecretFile(need(env, "VISITOR_SECRET_FILE")),
		trustProxy: trust === "true",
		logLevel: level as Config["logLevel"],
	};
}
