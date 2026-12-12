/**
 * Home page content. Every strength names its evidence: a test, a proof or a
 * measured number in the repo. Keep it that way: no claim without a source.
 */
export interface Strength {
	title: string;
	body: string;
	evidence: string;
	link: string;
}

export interface CodeSample {
	lang: string;
	title: string;
	code: string;
}

export const HERO = {
	eyebrow: "For IoT, embedded and edge devices",
	title: "Over-the-air updates for IoT devices that prove themselves.",
	lead:
		"strokepack delivers signed, encrypted updates to IoT and embedded fleets: hybrid post-quantum " +
		"signatures, rollback protection on every device, and one small Merkle proof per device " +
		"instead of the whole manifest. Its core rules are proved in the {{lean}} proof assistant.",
	badges: ["Apache-2.0", "Open source"],
	primary: { label: "Get started", out: "docs/getting-started.html" },
	secondary: { label: "Why it's different", out: "compare.html" },
};

/** IoT strengths shown in the hero; each one is backed on the linked page. */
export const IOT_POINTS: { title: string; body: string; icon: IotIcon }[] = [
	{
		title: "Small download per device",
		body: "One signed root and the device's own Merkle proof: 6.0 KiB instead of 11.7 KiB at 100 releases.",
		icon: "signal",
	},
	{
		title: "Verifies offline",
		body: "Check a pack on the device with no network: USB, radio or air-gapped sites.",
		icon: "offline",
	},
	{
		title: "Rollback-proof",
		body: "Release counters and device state refuse old or replayed firmware with a fixed exit code.",
		icon: "shield",
	},
	{
		title: "Built for long lifetimes",
		body: "Post-quantum hybrid signatures and threshold key rotation for devices in the field for years.",
		icon: "clock",
	},
];

export type IotIcon = "signal" | "offline" | "shield" | "clock";

export const STRENGTHS: Strength[] = [
	{
		title: "Post-quantum signatures, today",
		body: "Every pack and manifest can carry a hybrid Ed25519 + ML-DSA signature, at ML-DSA-65 or the stronger ML-DSA-87. Both halves must verify, so a flaw in either algorithm alone does not break you. Hashes can be SHA-384 or SHA-512: with ML-DSA-87 and SHA-512, every security property rests on a NIST level 5 primitive.",
		evidence:
			"Checked against 140 official NIST ACVP test vectors for both levels, plus malformed-signature edge cases.",
		link: "docs/security.html",
	},
	{
		title: "A formally verified core",
		body: "The encoding is exact, packing is lossless and canonical, Merkle proofs are sound and complete, and a thief holding fewer than the threshold of root keys cannot rotate the trust root.",
		evidence:
			"Machine-checked Lean 4 proofs with no sorry and only the standard axioms.",
		link: "docs/proofs.html",
	},
	{
		title: "Each device downloads only its own proof",
		body: "Merkle manifests (RFC 6962) let one signed root cover a whole fleet. A device fetches the root and a short path, not the full list.",
		evidence:
			"6.0 KiB per device instead of 11.7 KiB at a batch of 100 releases (measured).",
		link: "docs/manifests.html",
	},
	{
		title: "Key rotation and delegated roles",
		body: "Trust roots are threshold-signed by the previous root's keys. Roles can sign only the names under their prefix, and root keys can never sign packs.",
		evidence:
			"Rotation and delegation rules proved in Lean (Trust.lean) and tested in Rust and TypeScript.",
		link: "docs/trust-roots.html",
	},
	{
		title: "Rollback and freeze protection",
		body: "Release counters, a minimum release, manifest versions and expiry stop old or stale updates. An empty or corrupt device-state file is refused, never treated as a fresh device.",
		evidence:
			"Tamper, rollback and empty-state tests refuse each attack with a fixed exit code.",
		link: "docs/manifests.html",
	},
	{
		title: "Sealed indexes readable in six languages",
		body: "Encrypted word indexes (the SFI format) open in TypeScript, Python, Go, Rust, PHP and Java. Every reader checks the tag before decrypting and agrees byte for byte.",
		evidence:
			"All six readers pass one shared set of conformance vectors, for all four cipher suites.",
		link: "docs/readers.html",
	},
	{
		title: "Encrypted, compressed, delta-aware",
		body: "Packs are compressed and sealed with authenticated encryption. Delta packs ship only what changed against a base, and a pack can run from memory without touching disk.",
		evidence:
			"Round-trip and tamper tests on every form: text, packed, delta, signed.",
		link: "docs/pack-format.html",
	},
	{
		title: "Fails closed, by design",
		body: "Strict canonical parsing, refusal of empty or null input, secrets never on the command line, and fixed exit codes for every failure so devices report exactly why.",
		evidence:
			"Dedicated null-input and edge-case test suites in Rust and TypeScript.",
		link: "docs/exit-codes.html",
	},
];

export const QUICKSTART: CodeSample = {
	lang: "bash",
	title: "Five commands from key to verified unpack",
	code: `# Build the tool (Rust stable)
cargo build --release --manifest-path tools/strokepack/Cargo.toml

# One encryption key and one hybrid signing key pair
strokepack keygen ./keys/release.key
strokepack sign-keygen ./keys/sign.key ./keys/sign.pub

# Build server: encrypt, sign and number the release
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_SIGN_KEY=./keys/sign.key \\
  strokepack pack ./app.tar ./app-v1.spk --encrypt --release 1

# Device: verify the signature, refuse anything older than release 1
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_VERIFY_KEY=./keys/sign.pub \\
  strokepack unpack ./app-v1.spk ./app.tar --min-release 1`,
};

export const STEPS: { title: string; body: string }[] = [
	{
		title: "Pack",
		body: "Compress, encrypt and sign a release on your build server. Add a release number so devices can refuse older ones.",
	},
	{
		title: "Publish",
		body: "Sign a manifest for many packs at once, or a Merkle root, under a trust root that you can rotate.",
	},
	{
		title: "Verify on the device",
		body: "The device checks the signature chain, its own Merkle proof and its stored release counter before a single byte is unpacked.",
	},
];

export const NUMBERS: { value: string; label: string }[] = [
	{ value: "6", label: "languages that read the sealed index format" },
	{ value: "140", label: "NIST ML-DSA test vectors checked" },
	{ value: "46", label: "Unicode language planes round-tripped" },
	{ value: "0", label: "sorry in the Lean proofs" },
];

/** Short teaser on the home page; the full list is site/content/use-cases.md. */
export const USE_CASES_TEASER: { title: string; body: string }[] = [
	{
		title: "Firmware and embedded OTA",
		body: "Signed, rollback-protected updates for devices that must stay trustworthy for a decade or more.",
	},
	{
		title: "Air-gapped and offline delivery",
		body: "A pack carries its own signature and release number, so it can travel by USB, radio or courier and still be verified.",
	},
	{
		title: "Low-bandwidth fleets",
		body: "Per-device Merkle proofs keep the download small for satellite, cellular and LPWAN links.",
	},
	{
		title: "Models, plugins and content packs",
		body: "Ship ML models, plugins or language packs with the same signing, encryption and delta rules as code.",
	},
];

/** Shown on the home page, unsoftened: what strokepack does not do (yet). */
export const LIMITS: string[] = [
	"No independent security audit yet. The ML-DSA library it uses (RustCrypto ml-dsa 0.1.3) is not audited either; the hybrid rule means Ed25519 must also verify.",
	"No fleet server, dashboard or A/B installer. strokepack secures the package; pair it with your device agent.",
	"No transparency log. Pair it with Sigstore Rekor if you need a public record.",
	"CNSA 2.0 ready, not certified: it implements ML-DSA-87, SHA-384 or SHA-512 and AES-256, but its modules are not FIPS 140-3 validated. To meet CNSA 2.0 requirements, run these algorithms in validated modules.",
	"The Lean proofs cover the rules and formats, not the compiled Rust code; signatures are assumed secure in the proofs.",
	"One manifest version is shared by all roles on a device, so a stolen role key can block that device's later manifests until its state is reset.",
];
