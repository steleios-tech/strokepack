import { existsSync } from "node:fs";
import { join } from "node:path";
import { codeFromExit, UpdateError } from "./ExitCodes.ts";

/**
 * What unlocks the packs. A key file (random 256-bit key) is the fast, safe
 * choice for a server: nothing to guess, so no slow derivation. A
 * passphrase still works but costs ~80 ms per pack, on purpose.
 */
export type PackSecret = { keyFile: string } | { passphrase: string };

/**
 * A hash suite: SHA-256 (the default), SHA-384 or SHA-512. A pack's suite
 * is its passphrase key derivation (PBKDF2-HMAC) and delta hash, and a
 * manifest uses its packs' suite.
 */
export type HashName = "sha256" | "sha384" | "sha512";
/** Weakest first. */
export const HASHES: readonly HashName[] = ["sha256", "sha384", "sha512"];

/** `h` as a hash name; anything else (including `null`) is refused. */
export function validHash(h: unknown, what = "hash"): HashName {
	const found = HASHES.find((x) => x === h);
	if (found === undefined) {
		throw new Error(`${what} must be sha256, sha384 or sha512`);
	}
	return found;
}

/** Whether `hash` meets the minimum `min`. */
export function hashAtLeast(hash: HashName, min: HashName): boolean {
	return HASHES.indexOf(hash) >= HASHES.indexOf(min);
}

export interface PackOptions {
	/** A full pack to store only the difference from. */
	base?: string;
	/** The pack's hash suite (default sha256). */
	hash?: HashName;
	/** Release number written into the (authenticated) header; from 1. */
	release?: number;
	/**
	 * Packed strokes: the same strokes, five per byte (~5.8x smaller than
	 * one character per stroke). unpack and --base read either form.
	 */
	packed?: boolean;
}

export interface UnpackOptions {
	base?: string;
	/** Refuse packs with an older release number (rollback protection). */
	minRelease?: number;
	/** Refuse packs of a weaker hash suite. */
	minHash?: HashName;
}

export interface Unpacked {
	data: Uint8Array;
	/** The pack's release number (0 = none), read after authentication. */
	release: number;
	/** "verified" (by the verify key), "unchecked" (signed, no key) or "none". */
	signature: SignatureStatus;
	/** Which signatures the pack carries. */
	signatureScheme: SignatureScheme;
	/** The hash suite of the pack (and, for a manifest, of the manifest). */
	hash: HashName;
}

export type SignatureStatus = "verified" | "unchecked" | "none";
/** Ed25519 only, or hybrid Ed25519 + ML-DSA-65 or ML-DSA-87 (post-quantum). */
export type SignatureScheme =
	| "ed25519"
	| "ed25519+ml-dsa-65"
	| "ed25519+ml-dsa-87"
	| "none";
const SCHEMES: readonly SignatureScheme[] = [
	"ed25519",
	"ed25519+ml-dsa-65",
	"ed25519+ml-dsa-87",
	"none",
];

/**
 * Whether a device whose verify key has scheme `key` may accept a pack or
 * manifest signed with `signed`: a hybrid key takes only its own scheme
 * (no downgrade, and no ML-DSA half it can't check).
 */
export function schemeAccepted(
	key: SignatureScheme,
	signed: SignatureScheme,
): boolean {
	if (key === "ed25519+ml-dsa-65" || key === "ed25519+ml-dsa-87")
		return signed === key;
	return true;
}

/** One pack listed in an update manifest, under the name a device asks for. */
export interface ManifestEntry {
	name: string;
	pack: string;
}

export interface ManifestOptions {
	/** Must be higher than the last manifest's: devices refuse older ones. */
	manifestVersion: number;
	/** Lifetime from now, 1 s to 366 days: devices refuse it afterwards. */
	expiresInSeconds: number;
	packed?: boolean;
	/**
	 * Merkle form: `output` is a folder; strokepack signs the tree root once
	 * and writes one small proof per pack, `<output>/<name>.spp`, so each
	 * device downloads only its own entry and the same fixed-size proof.
	 */
	merkle?: boolean;
}

/** What strokepack reports after writing a manifest. */
export interface ManifestWritten {
	form: "list" | "merkle";
	/** The suite of the manifest: that of the packs it lists. */
	hash: HashName;
	entries: number;
	manifestVersion: number;
	expires: number;
	/** Merkle form only: the signed root (hex) and the proof file sizes. */
	merkleRoot?: string;
	proofBytesMin?: number;
	proofBytesMax?: number;
}

export interface ManifestUnpackOptions {
	manifest: string;
	/** The name this device installs; the pack must be listed under it. */
	name: string;
	/**
	 * The device state file. strokepack keeps the last manifest version this
	 * device accepted (and a time floor) there and refuses older manifests;
	 * a missing file is a fresh device, a damaged one is refused.
	 */
	state: string;
	/**
	 * For devices without a reliable clock: a trusted start time, Unix
	 * seconds or "YYYY-MM-DD" (UTC). The device's time is the latest of its
	 * clock, this and the stored floor, so it can only expire manifests.
	 */
	startTime?: number | string;
	/** Refuse manifests older than this, on top of the stored version. */
	minManifestVersion?: number;
	minRelease?: number;
	/**
	 * Refuse manifests (and so packs) of a weaker hash suite. A trusted
	 * root's own suite is a minimum too.
	 */
	minHash?: HashName;
	/**
	 * The device's trusted root file (keys and roles), instead of a single
	 * verify key: the manifest must be signed by a key whose role covers
	 * `name`. Use a StrokepackCli without a verify key.
	 */
	trust?: string;
}

export interface ManifestUnpacked extends Unpacked {
	name: string;
	/** The manifest's version; strokepack has stored it in the state file. */
	manifestVersion: number;
	/** Unix seconds after which the manifest is refused. */
	manifestExpires: number;
	/** With `trust`: the trusted root's version and the role that signed. */
	trustRootVersion?: number;
	role?: string;
}

/** One delegated role: keys (public key files) and the names they cover. */
export interface TrustRole {
	name: string;
	keys: readonly string[];
	/** "planes/" covers every name under planes/; "a.env" only itself. */
	prefixes: readonly string[];
}

/** A trust root, as `strokepack root` builds it from a spec file. */
export interface TrustRootSpec {
	version: number;
	expiresInSeconds: number;
	/** How many root keys must sign this root (and the next one). */
	threshold: number;
	/** Public key files of the root keys (hybrid). */
	rootKeys: readonly string[];
	roles: readonly TrustRole[];
	/**
	 * Key ids, and the weakest suite devices accept under this root
	 * (default sha256). A newer root may not use a weaker one.
	 */
	hash?: HashName;
}

/** strokepack's limits for trust roots. */
export const MAX_TRUST_KEYS = 16;
export const MAX_TRUST_ROLES = 16;
export const MAX_ROOT_LIFETIME_SECONDS = 3 * 366 * 86_400;

/**
 * A file path handed to strokepack: a non-empty string, no NUL, and not
 * starting with "-" (so it can never be read as an option). `null` and
 * `undefined` from JavaScript callers fail here, not inside strokepack.
 */
export function validPath(path: unknown, what = "path"): string {
	if (typeof path !== "string" || path === "") {
		throw new Error(`${what} is empty or missing`);
	}
	if (path.includes("\0") || path.startsWith("-")) {
		throw new Error(`invalid ${what}: ${JSON.stringify(path)}`);
	}
	return path;
}

/**
 * An optional minimum (release or manifest version): undefined or 0 means
 * none; anything else must be a whole number. `null` is refused rather than
 * read as "no minimum", which would silently skip a rollback check.
 */
export function validMinimum(n: unknown, what: string): number {
	if (n === undefined) return 0;
	if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) {
		throw new Error(`${what} must be a whole number from 0, got ${n}`);
	}
	return n;
}

/** stderr text to scan; anything but a string fails closed. */
function logLines(stderr: unknown): string[] {
	if (typeof stderr !== "string") throw new Error("strokepack log is not text");
	return stderr.split("\n");
}

/** A key file path for a spec line: no spaces, '#' or line breaks. */
function specPath(path: unknown): string {
	if (
		typeof path !== "string" ||
		path === "" ||
		/[\s#]/.test(path) ||
		path.includes("\0")
	) {
		throw new Error(
			`invalid key path for a root spec: ${JSON.stringify(path)}`,
		);
	}
	return path;
}

/**
 * The spec file text for `strokepack root`, validated first (strokepack
 * checks everything again).
 */
export function trustRootSpecText(spec: TrustRootSpec): string {
	if (
		typeof spec !== "object" ||
		spec === null ||
		!Array.isArray(spec.rootKeys) ||
		!Array.isArray(spec.roles)
	) {
		throw new Error("a root spec needs rootKeys and roles lists");
	}
	const life = spec.expiresInSeconds;
	if (
		!Number.isSafeInteger(life) ||
		life < 1 ||
		life > MAX_ROOT_LIFETIME_SECONDS
	) {
		throw new Error(
			`expiresInSeconds must be 1 to ${MAX_ROOT_LIFETIME_SECONDS}, got ${life}`,
		);
	}
	if (spec.rootKeys.length < 1 || spec.rootKeys.length > MAX_TRUST_KEYS) {
		throw new Error(`a root lists 1 to ${MAX_TRUST_KEYS} root keys`);
	}
	if (
		!Number.isSafeInteger(spec.threshold) ||
		spec.threshold < 1 ||
		spec.threshold > spec.rootKeys.length
	) {
		throw new Error("threshold must be 1 to the number of root keys");
	}
	if (spec.roles.length > MAX_TRUST_ROLES) {
		throw new Error(`a root has at most ${MAX_TRUST_ROLES} roles`);
	}
	const lines = [
		`version ${validRelease(spec.version)}`,
		`expires-in ${life}`,
		`threshold ${spec.threshold}`,
		...spec.rootKeys.map((k) => `root-key ${specPath(k)}`),
	];
	if (spec.hash !== undefined) {
		lines.push(`hash ${validHash(spec.hash, "root hash")}`);
	}
	const names = new Set<string>();
	for (const role of spec.roles) {
		if (
			typeof role !== "object" ||
			role === null ||
			!Array.isArray(role.keys) ||
			!Array.isArray(role.prefixes)
		) {
			throw new Error("a role needs a name, keys and prefixes");
		}
		if (names.has(validPackName(role.name))) {
			throw new Error(`role defined twice: ${role.name}`);
		}
		names.add(role.name);
		if (role.keys.length < 1 || role.prefixes.length < 1) {
			throw new Error(`role ${role.name} needs keys and prefixes`);
		}
		lines.push(
			`role ${role.name} keys ${role.keys.map(specPath).join(" ")} prefixes ${role.prefixes.map(validPackName).join(" ")}`,
		);
	}
	return `${lines.join("\n")}\n`;
}

/** Most packs one manifest may list, and the longest lifetime (strokepack's). */
export const MAX_MANIFEST_ENTRIES = 1024;
export const MAX_MANIFEST_LIFETIME_SECONDS = 366 * 86_400;

/**
 * A pack name as strokepack accepts it: 1-64 bytes of A-Z a-z 0-9 . _ - /,
 * not starting with / or ., without .. or //.
 */
/** First second of 2026: earlier device times mean an unset clock. */
export const MIN_START_TIME = 1_767_225_600;

/**
 * A start time for `--start-time`: whole Unix seconds from 2026, or a
 * calendar date "YYYY-MM-DD" (strokepack checks the date itself).
 */
export function validStartTime(t: number | string): string {
	if (typeof t === "number") {
		if (!Number.isSafeInteger(t) || t < MIN_START_TIME) {
			throw new Error(`invalid start time: ${t}`);
		}
		return String(t);
	}
	if (!/^\d{4}-\d{2}-\d{2}$/.test(t) || t < "2026-01-01") {
		throw new Error(`invalid start time: ${JSON.stringify(t)}`);
	}
	return t;
}

/** A state file path: non-empty, no NUL, not an option. */
export function validStatePath(path: unknown): string {
	if (
		typeof path !== "string" ||
		path.length === 0 ||
		path.includes("\0") ||
		path.startsWith("-")
	) {
		throw new Error("invalid device state path");
	}
	return path;
}

export function validPackName(name: unknown): string {
	if (
		typeof name !== "string" ||
		!/^[A-Za-z0-9_-][A-Za-z0-9._/-]{0,63}$/.test(name) ||
		name.includes("..") ||
		name.includes("//")
	) {
		throw new Error(`invalid pack name: ${JSON.stringify(name)}`);
	}
	return name;
}

/**
 * Signing keys (files). The build server signs with the private key;
 * devices verify with the public key and then accept only signed packs.
 * `strokepack sign-keygen` makes hybrid Ed25519 + ML-DSA-65 keys
 * (`--ml-dsa-87` for ML-DSA-87): a device with a hybrid public key accepts
 * only packs carrying both signatures, at its own ML-DSA level.
 */
export interface SigningKeys {
	signKey?: string;
	verifyKey?: string;
}

/** Thin wrapper around the Rust `strokepack` binary. */
export class StrokepackCli {
	constructor(
		private readonly exe: string,
		private readonly secret: PackSecret,
		private readonly keys: SigningKeys = {},
	) {}

	static defaultExe(repoRoot: string): string {
		const name = process.platform === "win32" ? "strokepack.exe" : "strokepack";
		return join(repoRoot, "tools", "strokepack", "target", "release", name);
	}

	pack(input: string, output: string, opts: PackOptions = {}): void {
		const args = [
			"pack",
			validPath(input, "input path"),
			validPath(output, "output path"),
			"--encrypt",
			"--force",
		];
		if (opts.base !== undefined) {
			args.push("--base", validPath(opts.base, "base pack path"));
		}
		if (opts.release !== undefined) {
			args.push("--release", String(validRelease(opts.release)));
		}
		if (opts.packed === true) args.push("--packed");
		if (opts.hash !== undefined) {
			args.push("--hash", validHash(opts.hash));
		}
		this.run(args, 0);
	}

	/**
	 * Writes one signed manifest covering a batch of packs (made with a
	 * release number). Packs it covers need no signature of their own.
	 */
	manifest(
		output: string,
		entries: readonly ManifestEntry[],
		opts: ManifestOptions,
	): ManifestWritten {
		if (this.keys.signKey === undefined) {
			throw new Error("a manifest needs a signing key");
		}
		validPath(output, "manifest output path");
		if (
			!Array.isArray(entries) ||
			entries.length < 1 ||
			entries.length > MAX_MANIFEST_ENTRIES
		) {
			throw new Error(`a manifest lists 1 to ${MAX_MANIFEST_ENTRIES} packs`);
		}
		const names = new Set<string>();
		for (const e of entries) {
			if (typeof e !== "object" || e === null) {
				throw new Error("a manifest entry needs a name and a pack");
			}
			if (names.has(validPackName(e.name))) {
				throw new Error(`pack name listed twice: ${e.name}`);
			}
			names.add(e.name);
			validPath(e.pack, "pack path");
		}
		const life = opts.expiresInSeconds;
		if (
			!Number.isSafeInteger(life) ||
			life < 1 ||
			life > MAX_MANIFEST_LIFETIME_SECONDS
		) {
			throw new Error(
				`expiresInSeconds must be 1 to ${MAX_MANIFEST_LIFETIME_SECONDS}, got ${life}`,
			);
		}
		const args = [
			"manifest",
			output,
			...entries.map((e) => `${e.name}=${e.pack}`),
			"--manifest-version",
			String(validRelease(opts.manifestVersion)),
			"--expires-in",
			String(life),
			"--force",
		];
		if (opts.packed === true) args.push("--packed");
		if (opts.merkle === true) args.push("--merkle");
		const { stderr } = this.run(args, 0);
		const written = manifestWrittenFromLog(stderr);
		if (written.form !== (opts.merkle === true ? "merkle" : "list")) {
			throw new Error("strokepack wrote a different manifest form");
		}
		return written;
	}

	/**
	 * Writes an unsigned trust root (`spec` is a spec file, see
	 * trustRootSpecText). Root key holders then sign it with rootSign.
	 */
	trustRoot(output: string, spec: string): { version: number } {
		validPath(output, "root output path");
		validPath(spec, "root spec path");
		const { stderr } = this.run(["root", output, spec, "--force"], 0);
		return { version: logNumber(stderr, "trust root written", "root_version") };
	}

	/** Adds this signing key's signature to a trust root. */
	rootSign(input: string, output: string): { signatures: number } {
		if (this.keys.signKey === undefined) {
			throw new Error("signing a root needs a signing key");
		}
		validPath(input, "root path");
		validPath(output, "root output path");
		const { stderr } = this.run(["root-sign", input, output, "--force"], 0);
		return {
			signatures: logNumber(stderr, "trust root signed", "signatures"),
		};
	}

	/**
	 * Moves a device's trusted root forward through `newer` (oldest first).
	 * Each step needs the threshold of the root before it; nothing changes
	 * unless all pass.
	 */
	trust(
		trusted: string,
		newer: readonly string[],
	): { fromVersion: number; rootVersion: number; changed: boolean } {
		if (!Array.isArray(newer) || newer.length < 1 || newer.length > 64) {
			throw new Error("trust takes 1 to 64 newer roots");
		}
		for (const p of [trusted, ...newer]) validPath(p, "root path");
		const { stderr } = this.run(["trust", trusted, ...newer], 0);
		const msg = "trust updated";
		const from = logNumber(stderr, msg, "from_version");
		const to = logNumber(stderr, msg, "root_version");
		return { fromVersion: from, rootVersion: to, changed: to > from };
	}

	/**
	 * Unpacks a pack covered by a manifest (list file or Merkle proof): strokepack checks the manifest's
	 * signature (hybrid if the verify key is), expiry and version, then that
	 * the pack's bytes are listed under `name`. Fails closed if its report
	 * says otherwise.
	 */
	unpackWithManifest(
		input: string,
		maxBytes: number,
		opts: ManifestUnpackOptions,
	): ManifestUnpacked {
		if (typeof opts !== "object" || opts === null) {
			throw new Error("unpackWithManifest needs options");
		}
		if ((this.keys.verifyKey === undefined) === (opts.trust === undefined)) {
			throw new UpdateError(
				"signature_failed",
				"a manifest needs a verify key or a trusted root (not both)",
			);
		}
		const args = [
			"unpack",
			validPath(input, "pack path"),
			"-",
			"--manifest",
			validPath(opts.manifest, "manifest path"),
			"--name",
			validPackName(opts.name),
			"--state",
			validStatePath(opts.state),
		];
		if (opts.startTime !== undefined) {
			args.push("--start-time", validStartTime(opts.startTime));
		}
		if (opts.trust !== undefined) {
			args.push("--trust", validPath(opts.trust, "trusted root path"));
		}
		const minVersion = validMinimum(
			opts.minManifestVersion,
			"minManifestVersion",
		);
		if (minVersion > 0) {
			args.push("--min-manifest-version", String(validRelease(minVersion)));
		}
		const minRelease = validMinimum(opts.minRelease, "minRelease");
		if (minRelease > 0) {
			args.push("--min-release", String(validRelease(minRelease)));
		}
		const minHash =
			opts.minHash === undefined
				? undefined
				: validHash(opts.minHash, "minHash");
		if (minHash !== undefined) args.push("--min-hash", minHash);
		const { stdout, stderr } = this.run(args, maxBytes);
		const report = manifestFromLog(stderr);
		const hash = checkedHash(stderr, minHash);
		const { pack, key } = signatureSchemesFromLog(stderr);
		if (signatureFromLog(stderr) !== "verified" || report.name !== opts.name) {
			throw new UpdateError(
				"signature_failed",
				"pack not covered by the manifest",
			);
		}
		if (!schemeAccepted(key, pack)) {
			throw new UpdateError(
				"signature_failed",
				"manifest lacks the post-quantum signature this device requires",
			);
		}
		const release = releaseFromLog(stderr);
		if (opts.minRelease !== undefined && release < opts.minRelease) {
			throw new UpdateError("rollback_refused", "release older than allowed");
		}
		if (
			opts.minManifestVersion !== undefined &&
			report.manifestVersion < opts.minManifestVersion
		) {
			throw new UpdateError("rollback_refused", "manifest older than allowed");
		}
		const trusted = trustFromLog(stderr);
		if ((opts.trust !== undefined) !== (trusted !== undefined)) {
			throw new UpdateError(
				"signature_failed",
				"strokepack did not report the trust root it used",
			);
		}
		return {
			data: stdout,
			release,
			signature: "verified",
			signatureScheme: pack,
			hash,
			...report,
			...(trusted ?? {}),
		};
	}

	/**
	 * Rewrites a pack's strokes in the other form (text or packed). The pack
	 * bytes, and so their MAC and signatures, are unchanged; no key is used.
	 */
	convert(input: string, output: string, packed: boolean): void {
		const args = [
			"convert",
			validPath(input, "input path"),
			validPath(output, "output path"),
			"--force",
		];
		if (packed) args.push("--packed");
		this.run(args, 0);
	}

	/**
	 * Unpacks to memory (strokepack writes to stdout), so the plain bytes
	 * never touch the disk as one file. More than `maxBytes` of output fails.
	 */
	unpackToBytes(
		input: string,
		maxBytes: number,
		opts: UnpackOptions = {},
	): Unpacked {
		const args = ["unpack", validPath(input, "pack path"), "-"];
		if (opts.base !== undefined) {
			args.push("--base", validPath(opts.base, "base pack path"));
		}
		const minRelease = validMinimum(opts.minRelease, "minRelease");
		if (minRelease > 0) {
			args.push("--min-release", String(validRelease(minRelease)));
		}
		const minHash =
			opts.minHash === undefined
				? undefined
				: validHash(opts.minHash, "minHash");
		if (minHash !== undefined) args.push("--min-hash", minHash);
		const { stdout, stderr } = this.run(args, maxBytes);
		const hash = checkedHash(stderr, minHash);
		const signature = signatureFromLog(stderr);
		const { pack, key } = signatureSchemesFromLog(stderr);
		// strokepack enforces both rules itself; check its report as well.
		if (this.keys.verifyKey !== undefined && signature !== "verified") {
			throw new UpdateError("signature_failed", "pack signature not verified");
		}
		if (!schemeAccepted(key, pack)) {
			throw new UpdateError(
				"signature_failed",
				"pack lacks the post-quantum signature this device requires",
			);
		}
		return {
			data: stdout,
			release: releaseFromLog(stderr),
			signature,
			signatureScheme: pack,
			hash,
		};
	}

	/** Runs strokepack; `maxOut` > 0 captures stdout up to that many bytes. */
	private run(
		args: string[],
		maxOut: number,
	): { stdout: Uint8Array; stderr: string } {
		// Every argument a real, non-empty string: a null that slipped past
		// a method's checks must never reach strokepack as "null".
		for (const a of args) {
			if (typeof a !== "string" || a === "" || a.includes("\0")) {
				throw new Error("invalid strokepack argument");
			}
		}
		const capture = maxOut > 0;
		const result = Bun.spawnSync([this.exe, ...args], {
			env: this.childEnv(),
			stdout: capture ? "pipe" : "ignore",
			stderr: "pipe",
			...(capture ? { maxBuffer: maxOut + 1 } : {}),
		});
		const stderr = result.stderr.toString();
		// Past the limit Bun stops the child, so there is no exit code to read:
		// check the size first.
		const overLimit =
			capture &&
			((result as { exitedDueToMaxBuffer?: boolean }).exitedDueToMaxBuffer ===
				true ||
				(result.stdout?.length ?? 0) > maxOut);
		if (overLimit) {
			throw new UpdateError(
				"too_large",
				`strokepack ${args[0]} output is over ${maxOut} bytes`,
			);
		}
		if (result.exitCode !== 0) {
			throw new UpdateError(
				codeFromExit(result.exitCode),
				`strokepack ${args[0]} failed: ${lastError(stderr)}`,
			);
		}
		if (!capture) return { stdout: new Uint8Array(), stderr };
		const out = new Uint8Array(result.stdout ?? new Uint8Array());
		if (out.length > maxOut) {
			throw new UpdateError(
				"too_large",
				`strokepack ${args[0]} output is over ${maxOut} bytes`,
			);
		}
		return { stdout: out, stderr };
	}

	/** Secrets only via the environment, never the command line; exactly one. */
	private childEnv(): Record<string, string | undefined> {
		const env: Record<string, string | undefined> = { ...process.env };
		delete env.STROKEPACK_PASSPHRASE;
		delete env.STROKEPACK_KEY_FILE;
		delete env.STROKEPACK_SIGN_KEY;
		delete env.STROKEPACK_VERIFY_KEY;
		if ("keyFile" in this.secret) env.STROKEPACK_KEY_FILE = this.secret.keyFile;
		else env.STROKEPACK_PASSPHRASE = this.secret.passphrase;
		if (this.keys.signKey !== undefined) {
			env.STROKEPACK_SIGN_KEY = this.keys.signKey;
		}
		if (this.keys.verifyKey !== undefined) {
			env.STROKEPACK_VERIFY_KEY = this.keys.verifyKey;
		}
		return env;
	}
}

/** Release numbers are whole numbers from 1 that JavaScript holds exactly. */
export function validRelease(n: number): number {
	if (!Number.isSafeInteger(n) || n < 1) {
		throw new Error(`release must be a whole number from 1, got ${n}`);
	}
	return n;
}

/**
 * Reads the release from strokepack's JSON "unpacked" log line. Missing or
 * malformed means the pack can't be trusted to be current: fail closed.
 */
/** The "signature" field of strokepack's unpacked log line; fail closed. */
export function signatureFromLog(stderr: string): SignatureStatus {
	for (const line of logLines(stderr)) {
		let entry: unknown;
		try {
			entry = JSON.parse(line);
		} catch {
			continue;
		}
		if (
			typeof entry === "object" &&
			entry !== null &&
			(entry as { msg?: unknown }).msg === "unpacked"
		) {
			const s = (entry as { signature?: unknown }).signature;
			if (s === "verified" || s === "unchecked" || s === "none") return s;
			break;
		}
	}
	throw new Error("strokepack did not report a signature status");
}

/** The hash suite from the first log line with this msg; missing fails closed. */
export function hashFromLog(stderr: string, msg = "unpacked"): HashName {
	for (const line of logLines(stderr)) {
		let e: unknown;
		try {
			e = JSON.parse(line);
		} catch {
			continue;
		}
		if (typeof e !== "object" || e === null) continue;
		const rec = e as Record<string, unknown>;
		if (rec.msg !== msg) continue;
		const found = HASHES.find((h) => h === rec.hash);
		if (found !== undefined) return found;
		break;
	}
	throw new Error("strokepack did not report a hash suite");
}

/**
 * The reported suite, checked against `minHash` as well (strokepack
 * enforces it itself; a report below it fails closed).
 */
function checkedHash(stderr: string, minHash: HashName | undefined): HashName {
	const hash = hashFromLog(stderr);
	if (minHash !== undefined && !hashAtLeast(hash, minHash)) {
		throw new UpdateError(
			"auth_failed",
			`hash suite ${hash} is weaker than the required ${minHash}`,
		);
	}
	return hash;
}

/**
 * The pack's signature scheme and the verify key's scheme, from the
 * unpacked log line. Missing or unknown values fail closed.
 */
export function signatureSchemesFromLog(stderr: string): {
	pack: SignatureScheme;
	key: SignatureScheme;
} {
	for (const line of logLines(stderr)) {
		let entry: unknown;
		try {
			entry = JSON.parse(line);
		} catch {
			continue;
		}
		if (
			typeof entry === "object" &&
			entry !== null &&
			(entry as { msg?: unknown }).msg === "unpacked"
		) {
			const e = entry as {
				signature_scheme?: unknown;
				verify_key_scheme?: unknown;
			};
			const pack = SCHEMES.find((s) => s === e.signature_scheme);
			const key = SCHEMES.find((s) => s === e.verify_key_scheme);
			if (pack !== undefined && key !== undefined) return { pack, key };
			break;
		}
	}
	throw new Error("strokepack did not report signature schemes");
}

/** A whole number (≥ 0) from the first log line with this msg. */
function logNumber(stderr: string, msg: string, field: string): number {
	for (const line of logLines(stderr)) {
		let e: unknown;
		try {
			e = JSON.parse(line);
		} catch {
			continue;
		}
		if (typeof e === "object" && e !== null) {
			const rec = e as Record<string, unknown>;
			if (rec.msg !== msg) continue;
			const n = rec[field];
			if (typeof n === "number" && Number.isSafeInteger(n) && n >= 0) {
				return n;
			}
			break;
		}
	}
	throw new Error(`strokepack did not report ${field}`);
}

/**
 * The trust root fields of strokepack's unpacked log line, if it used one:
 * a version from 1 and a valid role name, or nothing.
 */
export function trustFromLog(
	stderr: string,
): { trustRootVersion: number; role: string } | undefined {
	for (const line of logLines(stderr)) {
		let e: unknown;
		try {
			e = JSON.parse(line);
		} catch {
			continue;
		}
		if (typeof e !== "object" || e === null) continue;
		const rec = e as Record<string, unknown>;
		if (rec.msg !== "unpacked") continue;
		const v = rec.trust_root_version;
		const role = rec.role;
		if (v === undefined && role === undefined) return undefined;
		if (
			typeof v === "number" &&
			Number.isSafeInteger(v) &&
			v >= 1 &&
			typeof role === "string"
		) {
			return { trustRootVersion: v, role: validPackName(role) };
		}
		throw new Error("strokepack reported a malformed trust root");
	}
	return undefined;
}

/**
 * The fields of strokepack's "manifest written" log line. Anything but sane
 * numbers, a known hash suite (and, for the Merkle form, a hex root of
 * that suite's length) fails closed.
 */
export function manifestWrittenFromLog(stderr: string): ManifestWritten {
	const whole = (n: unknown): n is number =>
		typeof n === "number" && Number.isSafeInteger(n) && n >= 1;
	for (const line of logLines(stderr)) {
		let e: Record<string, unknown>;
		try {
			const parsed: unknown = JSON.parse(line);
			if (typeof parsed !== "object" || parsed === null) continue;
			e = parsed as Record<string, unknown>;
		} catch {
			continue;
		}
		if (e.msg !== "manifest written") continue;
		if (!whole(e.entries) || !whole(e.manifest_version) || !whole(e.expires)) {
			break;
		}
		const hash = HASHES.find((h) => h === e.hash);
		if (hash === undefined) break;
		const base = {
			hash,
			entries: e.entries,
			manifestVersion: e.manifest_version,
			expires: e.expires,
		};
		if (e.manifest_form === undefined) return { form: "list", ...base };
		// The root is one hash of the manifest's suite: 32, 48 or 64 bytes.
		const rootHex = { sha256: 64, sha384: 96, sha512: 128 }[hash];
		if (
			e.manifest_form === "merkle" &&
			typeof e.merkle_root === "string" &&
			e.merkle_root.length === rootHex &&
			/^[0-9a-f]+$/.test(e.merkle_root) &&
			whole(e.proof_out_bytes_min) &&
			whole(e.proof_out_bytes_max)
		) {
			return {
				form: "merkle",
				...base,
				merkleRoot: e.merkle_root,
				proofBytesMin: e.proof_out_bytes_min,
				proofBytesMax: e.proof_out_bytes_max,
			};
		}
		break;
	}
	throw new Error("strokepack did not report a written manifest");
}

/**
 * The manifest fields of strokepack's unpacked log line. Anything but a
 * manifest-authenticated report with sane numbers fails closed.
 */
export function manifestFromLog(stderr: string): {
	name: string;
	manifestVersion: number;
	manifestExpires: number;
} {
	for (const line of logLines(stderr)) {
		let entry: unknown;
		try {
			entry = JSON.parse(line);
		} catch {
			continue;
		}
		if (
			typeof entry === "object" &&
			entry !== null &&
			(entry as { msg?: unknown }).msg === "unpacked"
		) {
			const e = entry as {
				authenticated_by?: unknown;
				name?: unknown;
				manifest_version?: unknown;
				manifest_expires?: unknown;
			};
			const whole = (n: unknown): n is number =>
				typeof n === "number" && Number.isSafeInteger(n) && n >= 1;
			if (
				e.authenticated_by === "manifest" &&
				typeof e.name === "string" &&
				whole(e.manifest_version) &&
				whole(e.manifest_expires)
			) {
				return {
					name: e.name,
					manifestVersion: e.manifest_version,
					manifestExpires: e.manifest_expires,
				};
			}
			break;
		}
	}
	throw new Error("strokepack did not report a manifest-covered unpack");
}

/** Signing keys named in the environment (unset or empty means none). */
export function signingKeysFromEnv(
	env: Record<string, string | undefined> = process.env,
): SigningKeys {
	const keys: SigningKeys = {};
	for (const [name, field] of [
		["STROKEPACK_SIGN_KEY", "signKey"],
		["STROKEPACK_VERIFY_KEY", "verifyKey"],
	] as const) {
		const path = env[name];
		if (path === undefined || path === "") continue;
		if (!existsSync(path)) throw new Error(`${name} points to a missing file`);
		keys[field] = path;
	}
	return keys;
}

export function releaseFromLog(stderr: string): number {
	for (const line of logLines(stderr)) {
		let entry: unknown;
		try {
			entry = JSON.parse(line);
		} catch {
			continue;
		}
		if (
			typeof entry === "object" &&
			entry !== null &&
			(entry as { msg?: unknown }).msg === "unpacked"
		) {
			const release = (entry as { release?: unknown }).release;
			if (
				typeof release === "number" &&
				Number.isSafeInteger(release) &&
				release >= 0
			) {
				return release;
			}
			break;
		}
	}
	throw new Error("strokepack did not report a valid release number");
}

/**
 * The secret from the environment, failing closed: STROKEPACK_KEY_FILE (must
 * exist) wins; otherwise STROKEPACK_PASSPHRASE (at least 12 characters).
 */
export function secretFromEnv(
	env: Record<string, string | undefined> = process.env,
): PackSecret {
	const keyFile = env.STROKEPACK_KEY_FILE;
	if (keyFile) {
		if (!existsSync(keyFile)) {
			throw new Error(`STROKEPACK_KEY_FILE points to a missing file`);
		}
		return { keyFile };
	}
	const p = env.STROKEPACK_PASSPHRASE;
	if (!p || [...p].length < 12) {
		throw new Error(
			"set STROKEPACK_KEY_FILE (recommended) or STROKEPACK_PASSPHRASE (at least 12 characters)",
		);
	}
	return { passphrase: p };
}

/** The message of strokepack's last JSON log line (or the raw line). */
export function lastError(stderr: string): string {
	const line = stderr.trim().split("\n").at(-1) ?? "";
	try {
		const parsed: unknown = JSON.parse(line);
		if (
			typeof parsed === "object" &&
			parsed !== null &&
			typeof (parsed as { error?: unknown }).error === "string"
		) {
			return (parsed as { error: string }).error;
		}
	} catch {
		// not JSON: fall through to the raw line
	}
	return line;
}
