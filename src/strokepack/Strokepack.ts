import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { codeFromExit, EXIT, UpdateError } from "./ExitCodes.ts";

/**
 * What unlocks the packs. A key file (random 256-bit key) is the fast, safe
 * choice for a server: nothing to guess, so no slow derivation. A
 * passphrase still works but costs ~80 ms per pack, on purpose.
 */
export type PackSecret = { keyFile: string } | { passphrase: string };

/**
 * A hash suite: SHA-384 (the default, and the weakest strokepack accepts
 * unless minHash lowers it to read older files), SHA-512, or SHA-256 (only
 * for files made before SHA-384 became the base). A pack's suite is its
 * passphrase key derivation (PBKDF2-HMAC) and delta hash, and a manifest
 * uses its packs' suite.
 */
export type HashName = "sha256" | "sha384" | "sha512";
/** Weakest first. */
export const HASHES: readonly HashName[] = ["sha256", "sha384", "sha512"];
/** strokepack's minimum suite when no --min-hash is given. */
export const DEFAULT_MIN_HASH: HashName = "sha384";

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
	/** The pack's hash suite (default sha384). */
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
/**
 * Ed25519 only; hybrid Ed25519 + ML-DSA-65 or ML-DSA-87; or ML-DSA-87 alone
 * (pure, the form CNSA 2.0 specifies).
 */
export type SignatureScheme =
	| "ed25519"
	| "ed25519+ml-dsa-65"
	| "ed25519+ml-dsa-87"
	| "ml-dsa-87"
	| "none";
const SCHEMES: readonly SignatureScheme[] = [
	"ed25519",
	"ed25519+ml-dsa-65",
	"ed25519+ml-dsa-87",
	"ml-dsa-87",
	"none",
];
/** Schemes with an ML-DSA part: a key of one takes only its own scheme. */
const PQ_SCHEMES: readonly SignatureScheme[] = [
	"ed25519+ml-dsa-65",
	"ed25519+ml-dsa-87",
	"ml-dsa-87",
];

/**
 * Whether a device whose verify key has scheme `key` may accept a pack or
 * manifest signed with `signed` (the rule strokepack enforces): a
 * post-quantum key takes only its own scheme (no downgrade, and no ML-DSA
 * part it can't check); an Ed25519 key can't check a pure ML-DSA-87
 * signature, which has no Ed25519 part.
 */
export function schemeAccepted(
	key: SignatureScheme,
	signed: SignatureScheme,
): boolean {
	if (PQ_SCHEMES.includes(key)) return signed === key;
	if (key === "ed25519") return signed !== "ml-dsa-87";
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

/** Most starts one A/B trial may get (strokepack's limit). */
export const MAX_SLOT_ATTEMPTS = 10;

export type SlotName = "a" | "b";

/**
 * slotInstall: every option of unpackWithManifest, plus the slots folder and
 * how many starts the trial gets (1 to MAX_SLOT_ATTEMPTS; strokepack's
 * default is 3).
 */
export interface SlotInstallOptions extends ManifestUnpackOptions {
	slots: string;
	attempts?: number;
}

export interface SlotInstalled {
	/** The slot the pack went into: never the committed one. */
	slot: SlotName;
	release: number;
	manifestVersion: number;
	attempts: number;
	generation: number;
}

export interface SlotStarted {
	/** The verified, unpacked data of the slot that runs. */
	data: Uint8Array;
	slot: SlotName;
	/** True for a trial start; false for the committed slot. */
	trial: boolean;
	release: number;
	generation: number;
}

export interface SlotInfo {
	status: "empty" | "installed" | "failed";
	release: number;
	manifestVersion: number;
	/** SHA-384 of the encrypted pack in the slot (hex). */
	packSha384: string;
}

/** strokepack slot-status, checked field by field. */
export interface SlotStatus {
	generation: number;
	committed: SlotName | null;
	/** The committed release: nothing older is ever installed or run. */
	floor: number;
	trial: { slot: SlotName; attemptsLeft: number; attemptsUsed: number } | null;
	slots: { a: SlotInfo; b: SlotInfo };
}

/** One slot's result in a pre-flight check. */
export interface SlotCheck {
	slot: SlotName;
	release: number;
	ok: boolean;
	/** When not ok: the exit-code name of what failed (e.g. auth_failed). */
	code?: string;
}

/** strokepack slot-verify: the device's pre-flight check (changes nothing). */
export interface SlotVerdict {
	/** A committed slot exists, and it and any trial pass every check. */
	clean: boolean;
	generation: number;
	floor: number;
	committed: SlotCheck | null;
	trial: SlotCheck | null;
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
	 * (default sha384). A newer root may not use a weaker one.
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
 * (`--ml-dsa-87` for hybrid ML-DSA-87, `--pure-ml-dsa-87` for ML-DSA-87
 * alone): a device with a post-quantum public key accepts only packs signed
 * with exactly its own scheme, every part valid.
 */
export interface SigningKeys {
	signKey?: string;
	verifyKey?: string;
}

/**
 * Device binding (see strokepack's `binding` module): a key held by this
 * one device, so its slot record and state file can't be copied from
 * another device, and optionally a monotonic counter, so an older copy of
 * its own files is refused.
 *
 * The device key is either `deviceKey`, a key file, or `deviceKeyHelper`,
 * an absolute path to a program that computes HMAC-SHA-384 with a key kept
 * in hardware (a TPM HMAC key or a secure element): the key never leaves
 * the hardware. `counter` is a counter file (only as safe as the storage it
 * sits on); `counterHelper` is an absolute path to a program that keeps a
 * hardware counter (TPM, eMMC RPMB, secure element). A device is converted
 * once with `seal()`.
 *
 * `profile` refuses weaker combinations (see strokepack's `profile` module):
 * "hardware" (production) needs `deviceKeyHelper` and `counterHelper`;
 * "keyfile" (devices without a TPM) needs any device key and
 * `counterHelper`; "dev" (the default) takes anything, a counter file
 * included. `seal()` records the profile in the device's files, so later
 * runs must meet it even without `profile`.
 */
export interface DeviceBinding {
	deviceKey?: string;
	deviceKeyHelper?: string;
	counter?: string;
	counterHelper?: string;
	profile?: BindingProfile;
}

/** Binding profiles, weakest first. */
export const BINDING_PROFILES = ["dev", "keyfile", "hardware"] as const;
export type BindingProfile = (typeof BINDING_PROFILES)[number];

/** The rank of a profile (higher is stricter); -1 for anything else. */
export function profileRank(p: unknown): number {
	return BINDING_PROFILES.indexOf(p as BindingProfile);
}

/** What strokepack reports in its `binding` log field. */
export type BindingMode =
	| "none"
	| "device_key"
	| "device_key+file"
	| "device_key+helper"
	| "hardware_key"
	| "hardware_key+file"
	| "hardware_key+helper";

/** An absolute path for a helper program (no PATH search). */
function validHelper(path: unknown, what: string): string {
	const h = validPath(path, what);
	if (!isAbsolute(h)) throw new Error(`${what} needs an absolute path`);
	return h;
}

/**
 * A binding, checked: one device key (a file or a hardware helper), at
 * most one counter kind, and what its profile needs.
 */
export function validBinding(b: unknown): DeviceBinding {
	if (typeof b !== "object" || b === null) {
		throw new Error("binding must be an object");
	}
	const o = b as Record<string, unknown>;
	for (const k of Object.keys(o)) {
		if (
			![
				"deviceKey",
				"deviceKeyHelper",
				"counter",
				"counterHelper",
				"profile",
			].includes(k)
		) {
			throw new Error(`unknown binding option ${JSON.stringify(k)}`);
		}
	}
	if ((o.deviceKey === undefined) === (o.deviceKeyHelper === undefined)) {
		throw new Error("give deviceKey or deviceKeyHelper (one of them)");
	}
	const out: DeviceBinding =
		o.deviceKey !== undefined
			? { deviceKey: validPath(o.deviceKey, "device key path") }
			: {
					deviceKeyHelper: validHelper(
						o.deviceKeyHelper,
						"device key helper path",
					),
				};
	if (o.counter !== undefined && o.counterHelper !== undefined) {
		throw new Error("give counter or counterHelper, not both");
	}
	if (o.counter !== undefined) {
		out.counter = validPath(o.counter, "counter path");
	}
	if (o.counterHelper !== undefined) {
		out.counterHelper = validHelper(o.counterHelper, "counterHelper");
	}
	if (o.profile !== undefined) {
		if (profileRank(o.profile) < 0) {
			throw new Error("profile must be hardware, keyfile or dev");
		}
		const p = o.profile as BindingProfile;
		if (p !== "dev") {
			if (out.counterHelper === undefined) {
				throw new Error(
					`profile ${p} needs counterHelper (a counter file is for development)`,
				);
			}
			if (p === "hardware" && out.deviceKeyHelper === undefined) {
				throw new Error("profile hardware needs deviceKeyHelper");
			}
		}
		out.profile = p;
	}
	return out;
}

/** The mode strokepack reports for a binding. */
export function bindingMode(b: DeviceBinding | undefined): BindingMode {
	if (b === undefined) return "none";
	const key = b.deviceKeyHelper !== undefined ? "hardware_key" : "device_key";
	if (b.counter !== undefined) return `${key}+file`;
	if (b.counterHelper !== undefined) return `${key}+helper`;
	return key;
}

/** What `seal()` did to one file. */
export interface SealedFile {
	/** "resealed": moved from the old key file to the hardware key. */
	result:
		| "created"
		| "sealed"
		| "resealed"
		| "already sealed"
		| "profile raised";
	generation: number;
}

export interface SealResult {
	binding: BindingMode;
	/** The profile the device is sealed at now (never below the declared). */
	profile: BindingProfile;
	/** A counter file was created (only `seal` creates one). */
	counterCreated: boolean;
	/** A counter file was moved from the old key file to the hardware key. */
	counterResealed: boolean;
	state?: SealedFile;
	slots?: SealedFile;
}

/** Thin wrapper around the Rust `strokepack` binary. */
export class StrokepackCli {
	private readonly binding: DeviceBinding | undefined;

	constructor(
		private readonly exe: string,
		private readonly secret: PackSecret,
		private readonly keys: SigningKeys = {},
		binding?: DeviceBinding,
	) {
		this.binding = binding === undefined ? undefined : validBinding(binding);
	}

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
			...this.bindingArgs(),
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
		this.checkBinding(logRecord(stderr, "unpacked"));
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

	/**
	 * A/B install: every check of unpackWithManifest, then the pack, still
	 * encrypted, goes into the slot that is not committed and becomes a
	 * trial. Needs a key-file secret: a slot is re-checked with it at every
	 * start, and the slot record is authenticated with a key derived from it.
	 */
	slotInstall(input: string, opts: SlotInstallOptions): SlotInstalled {
		if (typeof opts !== "object" || opts === null) {
			throw new Error("slotInstall needs options");
		}
		this.needKeyFile();
		if ((this.keys.verifyKey === undefined) === (opts.trust === undefined)) {
			throw new UpdateError(
				"signature_failed",
				"a manifest needs a verify key or a trusted root (not both)",
			);
		}
		const args = [
			"slot-install",
			validPath(input, "pack path"),
			"--slots",
			validPath(opts.slots, "slots folder"),
			"--manifest",
			validPath(opts.manifest, "manifest path"),
			"--name",
			validPackName(opts.name),
			"--state",
			validStatePath(opts.state),
			...this.bindingArgs(),
		];
		if (opts.startTime !== undefined) {
			args.push("--start-time", validStartTime(opts.startTime));
		}
		if (opts.trust !== undefined) {
			args.push("--trust", validPath(opts.trust, "trusted root path"));
		}
		if (opts.attempts !== undefined) {
			args.push("--attempts", String(validAttempts(opts.attempts)));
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
		const { stderr } = this.run(args, 0);
		const msg = "slot installed";
		const rec = logRecord(stderr, msg);
		this.checkBinding(rec);
		// strokepack enforces these itself; its report is checked as well,
		// exactly as for unpackWithManifest.
		checkedHash(stderr, minHash, msg);
		const { pack, key } = signatureSchemesFromLog(stderr, msg);
		if (rec.signature !== "verified" || rec.name !== opts.name) {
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
		const release = logNumber(stderr, msg, "release");
		if (release < minRelease) {
			throw new UpdateError("rollback_refused", "release older than allowed");
		}
		return {
			slot: slotName(rec.slot),
			release,
			manifestVersion: logNumber(stderr, msg, "manifest_version"),
			attempts: logNumber(stderr, msg, "attempts"),
			generation: logNumber(stderr, msg, "generation"),
		};
	}

	/**
	 * Picks the slot to run (the trial while it has starts, else the
	 * committed one), re-checks it and returns its data in memory. A trial
	 * that fails its check falls back to the committed slot; if no slot is
	 * valid this throws no_valid_slot and nothing is returned.
	 */
	slotStart(slots: string, maxBytes: number): SlotStarted {
		this.needKeyFile();
		const { stdout, stderr } = this.run(
			[
				"slot-start",
				"-",
				"--slots",
				validPath(slots, "slots folder"),
				...this.bindingArgs(),
			],
			maxBytes,
		);
		const msg = "slot started";
		const rec = logRecord(stderr, msg);
		if (typeof rec.trial !== "boolean") {
			throw new Error("strokepack did not report trial");
		}
		if (logNumber(stderr, msg, "out_bytes") !== stdout.length) {
			throw new UpdateError("io_error", "slot data was cut short");
		}
		return {
			data: stdout,
			slot: slotName(rec.slot),
			trial: rec.trial,
			release: logNumber(stderr, msg, "release"),
			generation: logNumber(stderr, msg, "generation"),
		};
	}

	/** The trial passed its health check: it becomes the committed slot. */
	slotCommit(slots: string): { slot: SlotName; floor: number } {
		this.needKeyFile();
		const { stderr } = this.run(
			[
				"slot-commit",
				"--slots",
				validPath(slots, "slots folder"),
				...this.bindingArgs(),
			],
			0,
		);
		const msg = "slot committed";
		return {
			slot: slotName(logRecord(stderr, msg).slot),
			floor: logNumber(stderr, msg, "floor"),
		};
	}

	/** The trial failed its health check: the committed slot runs next. */
	slotAbort(slots: string): { slot: SlotName; floor: number } {
		this.needKeyFile();
		const { stderr } = this.run(
			[
				"slot-abort",
				"--slots",
				validPath(slots, "slots folder"),
				...this.bindingArgs(),
			],
			0,
		);
		const msg = "slot trial aborted";
		return {
			slot: slotName(logRecord(stderr, msg).slot),
			floor: logNumber(stderr, msg, "floor"),
		};
	}

	/** The slot record (authenticated by strokepack), checked field by field. */
	slotStatus(slots: string): SlotStatus {
		this.needKeyFile();
		const { stdout } = this.run(
			[
				"slot-status",
				"--slots",
				validPath(slots, "slots folder"),
				...this.bindingArgs(),
			],
			64 * 1024,
		);
		return slotStatusFromJson(new TextDecoder().decode(stdout));
	}

	/**
	 * Pre-flight: re-proves the committed slot and any trial, exactly as a
	 * start would, without using a start or changing any file. Returns the
	 * verdict for a clean and an unclean device alike; a record that can't
	 * be read (damaged, wrong key) throws its code.
	 */
	slotVerify(slots: string): SlotVerdict {
		this.needKeyFile();
		const { stdout, stderr } = this.run(
			[
				"slot-verify",
				"--slots",
				validPath(slots, "slots folder"),
				...this.bindingArgs(),
			],
			16 * 1024,
			[EXIT.no_valid_slot],
		);
		const verdict = slotVerdictFromJson(new TextDecoder().decode(stdout));
		if (logRecord(stderr, "slots verified").clean !== verdict.clean) {
			throw new Error("strokepack's verdict and log disagree");
		}
		return verdict;
	}

	/**
	 * Converts this device to its binding once: re-seals the state file and
	 * the slot record under the device key and sets the counter (creating a
	 * counter file). A file already sealed is checked and left alone; there
	 * is no unseal. Sealing the slots needs the key-file secret.
	 * `fromDeviceKey`, with a hardware binding: the key file the device
	 * used before; files sealed under it are moved to the hardware key.
	 */
	seal(opts: {
		state?: string;
		slots?: string;
		fromDeviceKey?: string;
	}): SealResult {
		if (typeof opts !== "object" || opts === null) {
			throw new Error("seal needs options");
		}
		if (this.binding === undefined) {
			throw new UpdateError("key_missing", "seal needs a device binding");
		}
		if (opts.state === undefined && opts.slots === undefined) {
			throw new Error("seal needs a state file, a slots folder, or both");
		}
		const args = ["seal"];
		if (opts.state !== undefined) {
			args.push("--state", validStatePath(opts.state));
		}
		if (opts.slots !== undefined) {
			this.needKeyFile();
			args.push("--slots", validPath(opts.slots, "slots folder"));
		}
		args.push(...this.bindingArgs());
		if (opts.fromDeviceKey !== undefined) {
			if (this.binding.deviceKeyHelper === undefined) {
				throw new Error("fromDeviceKey moves a device to a hardware key");
			}
			args.push(
				"--device-key",
				validPath(opts.fromDeviceKey, "old device key path"),
			);
		}
		const { stderr } = this.run(args, 0);
		const msg = "device sealed";
		const rec = logRecord(stderr, msg);
		this.checkBinding(rec);
		if (
			typeof rec.counter_created !== "boolean" ||
			typeof rec.counter_resealed !== "boolean"
		) {
			throw new Error("strokepack did not report its counter");
		}
		const file = (key: "state" | "slots"): SealedFile => {
			const result = rec[key];
			if (
				result !== "created" &&
				result !== "sealed" &&
				result !== "resealed" &&
				result !== "already sealed" &&
				result !== "profile raised"
			) {
				throw new Error(`strokepack did not report ${key}`);
			}
			return {
				result,
				generation: logNumber(stderr, msg, `${key}_generation`),
			};
		};
		const out: SealResult = {
			binding: bindingMode(this.binding),
			profile: rec.profile as BindingProfile,
			counterCreated: rec.counter_created,
			counterResealed: rec.counter_resealed,
		};
		if (opts.state !== undefined) out.state = file("state");
		if (opts.slots !== undefined) out.slots = file("slots");
		return out;
	}

	/** The binding options for strokepack (none without a binding). */
	private bindingArgs(): string[] {
		const b = this.binding;
		if (b === undefined) return [];
		const args =
			b.deviceKeyHelper !== undefined
				? ["--device-key-helper", b.deviceKeyHelper]
				: ["--device-key", b.deviceKey ?? ""];
		if (b.counter !== undefined) args.push("--counter", b.counter);
		if (b.counterHelper !== undefined) {
			args.push("--counter-helper", b.counterHelper);
		}
		if (b.profile !== undefined) args.push("--profile", b.profile);
		return args;
	}

	/**
	 * strokepack's report must name this wrapper's binding, and a profile at
	 * least as strict as the declared one: fail closed.
	 */
	private checkBinding(rec: Record<string, unknown>): void {
		if (rec.binding !== bindingMode(this.binding)) {
			throw new UpdateError(
				"auth_failed",
				`strokepack reported binding ${JSON.stringify(rec.binding)}, expected ${bindingMode(this.binding)}`,
			);
		}
		const want = this.binding?.profile ?? "dev";
		if (profileRank(rec.profile) < profileRank(want)) {
			throw new UpdateError(
				"auth_failed",
				`strokepack reported profile ${JSON.stringify(rec.profile)}, expected at least ${want}`,
			);
		}
	}

	private needKeyFile(): void {
		if (!("keyFile" in this.secret)) {
			throw new UpdateError(
				"key_missing",
				"A/B slots need a key file (a passphrase can't re-check a slot)",
			);
		}
	}

	/** Runs strokepack; `maxOut` > 0 captures stdout up to that many bytes. */
	private run(
		args: string[],
		maxOut: number,
		/** Exit codes besides 0 whose output is still read (slot-verify). */
		alsoOk: readonly number[] = [],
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
		if (result.exitCode !== 0 && !alsoOk.includes(result.exitCode ?? -1)) {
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
		// The binding is passed as options only: an inherited device key
		// must not bind (or fail to bind) a run behind the caller's back.
		delete env.STROKEPACK_DEVICE_KEY;
		// STROKEPACK_PROFILE is kept: it is the device image's floor, and it
		// can only make a run stricter.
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
function checkedHash(
	stderr: string,
	minHash: HashName | undefined,
	msg = "unpacked",
): HashName {
	const hash = hashFromLog(stderr, msg);
	const floor = minHash ?? DEFAULT_MIN_HASH;
	if (!hashAtLeast(hash, floor)) {
		throw new UpdateError(
			"auth_failed",
			`hash suite ${hash} is weaker than the required ${floor}`,
		);
	}
	return hash;
}

/**
 * The pack's signature scheme and the verify key's scheme, from the
 * unpacked log line. Missing or unknown values fail closed.
 */
export function signatureSchemesFromLog(
	stderr: string,
	msg = "unpacked",
): {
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
			(entry as { msg?: unknown }).msg === msg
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
/** The JSON log line with this msg; fail closed if there is none. */
function logRecord(stderr: string, msg: string): Record<string, unknown> {
	for (const line of logLines(stderr)) {
		let e: unknown;
		try {
			e = JSON.parse(line);
		} catch {
			continue;
		}
		if (typeof e === "object" && e !== null && !Array.isArray(e)) {
			const rec = e as Record<string, unknown>;
			if (rec.msg === msg) return rec;
		}
	}
	throw new Error(`strokepack did not report ${msg}`);
}

/** --attempts: 1 to MAX_SLOT_ATTEMPTS. */
export function validAttempts(n: unknown): number {
	if (
		typeof n !== "number" ||
		!Number.isSafeInteger(n) ||
		n < 1 ||
		n > MAX_SLOT_ATTEMPTS
	) {
		throw new Error(`attempts must be 1 to ${MAX_SLOT_ATTEMPTS}, got ${n}`);
	}
	return n;
}

function slotName(v: unknown): SlotName {
	if (v === "a" || v === "b") return v;
	throw new Error(`strokepack reported an unknown slot: ${JSON.stringify(v)}`);
}

function count(
	v: unknown,
	what: string,
	max = Number.MAX_SAFE_INTEGER,
): number {
	if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0 || v > max) {
		throw new Error(`slot status: invalid ${what}`);
	}
	return v;
}

function exactKeys(v: unknown, keys: readonly string[], what: string) {
	if (typeof v !== "object" || v === null || Array.isArray(v)) {
		throw new Error(`slot status: ${what} is not an object`);
	}
	const got = Object.keys(v).sort();
	if (got.join() !== [...keys].sort().join()) {
		throw new Error(`slot status: unexpected fields in ${what}`);
	}
	return v as Record<string, unknown>;
}

function slotInfo(v: unknown, what: string): SlotInfo {
	const r = exactKeys(
		v,
		["status", "release", "manifest_version", "pack_sha384"],
		what,
	);
	if (
		r.status !== "empty" &&
		r.status !== "installed" &&
		r.status !== "failed"
	) {
		throw new Error(`slot status: invalid status of ${what}`);
	}
	if (
		typeof r.pack_sha384 !== "string" ||
		!/^[0-9a-f]{96}$/.test(r.pack_sha384)
	) {
		throw new Error(`slot status: invalid hash of ${what}`);
	}
	return {
		status: r.status,
		release: count(r.release, `release of ${what}`),
		manifestVersion: count(r.manifest_version, `manifest version of ${what}`),
		packSha384: r.pack_sha384,
	};
}

function slotCheck(v: unknown, what: string): SlotCheck | null {
	if (v === null) return null;
	const r = v as Record<string, unknown>;
	const keys =
		r.ok === true
			? ["slot", "release", "ok"]
			: ["slot", "release", "ok", "code", "error"];
	exactKeys(v, keys, what);
	if (typeof r.ok !== "boolean") throw new Error(`slot verdict: bad ${what}`);
	const check: SlotCheck = {
		slot: slotName(r.slot),
		release: count(r.release, `release of ${what}`),
		ok: r.ok,
	};
	if (!r.ok) {
		if (typeof r.code !== "string" || !/^[a-z_]{1,32}$/.test(r.code)) {
			throw new Error(`slot verdict: bad code of ${what}`);
		}
		check.code = r.code;
	}
	return check;
}

/** Parses `strokepack slot-verify` output; strict, fails closed. */
export function slotVerdictFromJson(text: string): SlotVerdict {
	let v: unknown;
	try {
		v = JSON.parse(text);
	} catch {
		throw new Error("slot verdict is not JSON");
	}
	const r = exactKeys(
		v,
		["format", "clean", "generation", "floor", "committed", "trial"],
		"verdict",
	);
	if (r.format !== 1 || typeof r.clean !== "boolean") {
		throw new Error("slot verdict: unknown format");
	}
	const verdict: SlotVerdict = {
		clean: r.clean,
		generation: count(r.generation, "generation"),
		floor: count(r.floor, "floor"),
		committed: slotCheck(r.committed, "committed"),
		trial: slotCheck(r.trial, "trial"),
	};
	const allOk =
		verdict.committed?.ok === true &&
		(verdict.trial === null || verdict.trial.ok);
	if (verdict.clean !== allOk) {
		throw new Error("slot verdict: clean does not match the checks");
	}
	return verdict;
}

/**
 * Parses `strokepack slot-status` output. Strict: exactly the known fields,
 * each of the right type, and the rules a record keeps; anything else fails.
 */
export function slotStatusFromJson(text: string): SlotStatus {
	let v: unknown;
	try {
		v = JSON.parse(text);
	} catch {
		throw new Error("slot status is not JSON");
	}
	const r = exactKeys(
		v,
		["format", "generation", "committed", "floor", "trial", "slots"],
		"record",
	);
	if (r.format !== 1) throw new Error("slot status: unknown format");
	const committed = r.committed === null ? null : slotName(r.committed);
	let trial: SlotStatus["trial"] = null;
	if (r.trial !== null) {
		const t = exactKeys(
			r.trial,
			["slot", "attempts_left", "attempts_used"],
			"trial",
		);
		trial = {
			slot: slotName(t.slot),
			attemptsLeft: count(t.attempts_left, "attempts", MAX_SLOT_ATTEMPTS),
			attemptsUsed: count(t.attempts_used, "attempts", MAX_SLOT_ATTEMPTS),
		};
		if (trial.slot === committed) {
			throw new Error("slot status: the trial is the committed slot");
		}
	}
	const slots = exactKeys(r.slots, ["a", "b"], "slots");
	const status: SlotStatus = {
		generation: count(r.generation, "generation"),
		committed,
		floor: count(r.floor, "floor"),
		trial,
		slots: { a: slotInfo(slots.a, "slot a"), b: slotInfo(slots.b, "slot b") },
	};
	if ((committed === null) !== (status.floor === 0)) {
		throw new Error("slot status: floor and committed slot disagree");
	}
	return status;
}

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
