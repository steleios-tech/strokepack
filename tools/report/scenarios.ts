/**
 * The scenario catalogue for the test report. Each scenario says what it
 * shows, step by step, and names the tests that show it: the report marks
 * a scenario as passed on a platform only when every one of those tests
 * ran there and passed. A statement here that no listed test checks does
 * not belong here.
 *
 * Evidence patterns match test ids as `collect.ts` records them
 * (`<suite group>::<test name>`); a pattern matches every id containing it.
 */

export interface Evidence {
	/** Substring of the test ids. */
	pattern: string;
	/** What the matched tests are, for the reader. */
	label: string;
}

export interface Scenario {
	id: string;
	group: string;
	title: string;
	summary: string;
	steps: string[];
	edgeCases: string[];
	/** The property every refusal is checked for. */
	failClosed?: string;
	proofs?: string[];
	evidence: Evidence[];
}

export const GROUPS = [
	"Update lifecycle on devices",
	"Rollback and replay protection",
	"Signatures and post-quantum cryptography",
	"Device binding",
	"Fleet management",
	"Robustness and conformance",
] as const;

export const SCENARIOS: Scenario[] = [
	{
		id: "S1",
		group: "Update lifecycle on devices",
		title: "A device offline for six months catches up",
		summary:
			"While a device is offline for 180 days, the publisher ships a manifest every month, rotates the trust root three times, retires a root key and loses it to a thief. On return the device catches up in one step and refuses everything stale or forged.",
		steps: [
			"Provisioning: root 1 (valid 30 days), manifest 1 installed.",
			"Offline: monthly manifests 2–6 (each valid 30 days); roots 2 and 3 (valid 45 days); root 4 retires root key A and is valid for a year; the current manifest 7.",
			"Day 180: the device's own root expired 150 days earlier, so every update is refused.",
			"A chain missing a rotation, a root signed by the thief with key A alone, and the thief's root appended after the real chain are refused and change nothing.",
			"The full chain of three rotations is accepted although roots 2 and 3 expired long ago; the thief's root is still refused on top of root 4.",
			"Every monthly manifest the device missed is refused as expired.",
			"Manifest 7 installs, skipping releases 2–6.",
			"An older manifest that is still valid is refused as a rollback, at day 180 and with the clock set back to day 0; with the clock back, the stored time floor keeps the expired manifests expired; older roots never replace root 4.",
		],
		edgeCases: [
			"expired trusted root",
			"expired intermediate roots in a valid chain",
			"chain with a gap",
			"retired and stolen root key",
			"forged root appended to a genuine chain",
			"device clock set back",
			"genuine, unexpired, older manifest",
		],
		failClosed:
			"After every refusal the trusted root, the device state and the installed file are byte-for-byte unchanged.",
		proofs: ["Device.lean", "Trust.lean", "Manifest.lean"],
		evidence: [
			{
				pattern:
					"strokepack/offline_catch_up::a_device_offline_for_six_months_catches_up_fail_closed",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S2",
		group: "Update lifecycle on devices",
		title: "A device offline for weeks: root rotations and a dropped role key",
		summary:
			"Three weeks offline while the root rotates twice (root 2 adds a role key, root 3 drops the old one) and the device's own root expires.",
		steps: [
			"The expired root refuses every update until a newer root is installed.",
			"A chain with a gap and a root signed by fewer than the threshold of root keys are refused.",
			"The full chain is accepted although root 2 expired meanwhile.",
			"A manifest that expired while the device was away is refused.",
			"A manifest signed by the dropped role key is refused; signature is checked before expiry.",
			"The newest manifest installs; an older genuine manifest is then refused, also with the clock back at the real time.",
			"Older roots are skipped; the device stays on root 3; a failed install can be retried.",
		],
		edgeCases: [
			"threshold not met",
			"revoked role key",
			"expired and revoked at once (signature first)",
		],
		failClosed:
			"Every refusal leaves the trusted root, the device state and the output untouched.",
		proofs: ["Device.lean", "Trust.lean"],
		evidence: [
			{
				pattern:
					"strokepack/offline_catch_up::a_device_offline_for_weeks_catches_up_fail_closed",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S3",
		group: "Update lifecycle on devices",
		title: "A mixed fleet with devices at different stages",
		summary:
			"One publisher; devices on four signature schemes, and trust-root devices that are offline, stepping through each rotation, newly provisioned, or under attack, across a rotation from hybrid ML-DSA-65 (SHA-256) to hybrid ML-DSA-87 (SHA-384) to pure ML-DSA-87.",
		steps: [
			"Verify-key devices (Ed25519, hybrid ML-DSA-65, hybrid ML-DSA-87, pure ML-DSA-87) each take only the pack of their own scheme.",
			"t-offline stays on root 1, then catches up through roots 2 and 3 in one step.",
			"t-step follows every rotation; t-new is provisioned on root 3.",
			"t-attacked is offered a chain with a gap, a thief's root and a self-signed root before the real chain.",
			"All trust-root devices end on root 3 and release 3.",
		],
		edgeCases: [
			"replayed manifest and older release (rollback)",
			"dropped role key; manifest by a key in no root",
			"expired manifest; pack below the root's hash floor; root that lowers the hash suite",
			"wrong pack name; manifest and pack from different releases",
			"unsigned, tampered, truncated and empty packs and manifests",
		],
		failClosed: "After every refusal the device's files are exactly as before.",
		proofs: ["FleetScenario.lean"],
		evidence: [
			{
				pattern:
					"strokepack/fleet_stages::a_mixed_fleet_at_different_stages_updates_and_fails_closed",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S4",
		group: "Update lifecycle on devices",
		title: "A/B install: trial, commit, automatic fallback and abort",
		summary:
			"Two slots hold verified, still-encrypted packs; a new release runs as a trial and is committed, falls back by itself, or is aborted.",
		steps: [
			"Provisioning: release 1 installed, started and committed.",
			"Release 2 runs as a trial and is committed.",
			"Release 3 is started without a commit until its starts run out: the device falls back to release 2 by itself.",
			"Release 4 fails its health check and is aborted.",
			"A device on a pure ML-DSA-87 key commits a good trial, aborts a bad one and keeps the last good release.",
		],
		edgeCases: [
			"release below the floor; replayed manifest",
			"delta pack and passphrase pack refused for slots",
			"commit or abort without a trial",
			"changed trial pack (falls back); changed committed pack, changed record, swapped slots, deleted record, wrong key, concurrent command (refused)",
		],
		failClosed: "After every refusal the device's files are exactly as before.",
		proofs: ["Slots.lean"],
		evidence: [
			{ pattern: "strokepack/ab_install::", label: "Rust, real CLI binary" },
			{
				pattern:
					"strokepack/fleet_stages::an_ab_device_commits_good_trials_and_aborts_bad_ones",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S5",
		group: "Rollback and replay protection",
		title: "Rollback, replay and clock attacks",
		summary:
			"Versions only move forward: older manifests, older releases, older roots, older copies of a device's own files and a device clock set back are all refused.",
		steps: [
			"An older genuine manifest is refused after a newer one installed (exit 12).",
			"A replayed manifest is refused; retrying the same version is allowed, so a failed install is never stuck.",
			"Older trust roots are skipped; the trusted root never moves back.",
			"A stored time floor keeps the device's time from moving back: a manifest that expired stays expired.",
			"With a monotonic counter, an older copy of a device's own state or slot record is refused, and a deleted counter or state file is refused.",
			"`--min-release` refuses a pack below the floor.",
		],
		edgeCases: [
			"genuine but older",
			"clock rollback",
			"file restore from backup",
			"deleted state",
		],
		failClosed: "Each refusal leaves the device unchanged.",
		proofs: ["Manifest.lean", "Device.lean", "Slots.lean", "Trust.lean"],
		evidence: [
			{
				pattern: "strokepack/offline_catch_up::",
				label: "offline catch-up (weeks and months)",
			},
			{
				pattern: "strokepack/fleet_stages::",
				label: "mixed fleet and A/B device",
			},
			{ pattern: "strokepack/ab_install::", label: "A/B install" },
			{
				pattern: "strokepack/device_binding::device_binding_across_a_fleet",
				label: "monotonic counters",
			},
		],
	},
	{
		id: "S6",
		group: "Signatures and post-quantum cryptography",
		title: "Pure ML-DSA-87 (the CNSA 2.0 form) from key to rotation",
		summary:
			"Keys, packs, manifests and trust roots signed with ML-DSA-87 alone, with no Ed25519 part, and a fleet rotating from hybrid keys to pure ones.",
		steps: [
			"`sign-keygen --pure-ml-dsa-87` writes key files under their own header.",
			"A pure pack unpacks with the pure verify key; hybrid and Ed25519 keys refuse it, and the pure key refuses every other scheme.",
			"Trust roots mark pure keys with their own level byte; a root rotates from hybrid to pure keys.",
			"OpenSSL independently verifies a pure ML-DSA-87 pack signature.",
		],
		edgeCases: [
			"hybrid key file with its Ed25519 line removed",
			"cross-scheme downgrade attempts",
		],
		proofs: ["Schemes.lean"],
		evidence: [
			{
				pattern: "strokepack/pure_ml_dsa_87::",
				label: "Rust, real CLI binary",
			},
			{
				pattern: "pure ML-DSA-87 signing (no Ed25519) > ",
				label: "TypeScript wrapper, with the OpenSSL cross-check",
			},
			{
				pattern: "strokepack/unit::signing::tests::pure_",
				label: "Rust unit tests",
			},
		],
	},
	{
		id: "S7",
		group: "Device binding",
		title:
			"Device binding across a fleet: per-device keys and monotonic counters",
		summary:
			"Six devices share the fleet's pack and signing keys; each has its own device key and counter. Files copied between devices or restored from an older copy are refused.",
		steps: [
			"Provisioning with `seal`; release 1 installed and committed fleet-wide; every counter matches its file's generation.",
			"Release 2 fleet-wide.",
			"Refused: an older copy of a device's own files, another device's files, a deleted counter, a deleted state file, a run without the device key, a sealed device's old unbound backup, a lying counter helper.",
			"Hardware device keys: the key stays in a helper (stand-in for a TPM or secure element); a key-file device migrates to a hardware key.",
		],
		edgeCases: [
			"counter without a device key; pack key reused as device key; both counter kinds; relative helper path",
			"documented limit: with a device key but no counter, an older copy of the device's own files is still accepted",
		],
		failClosed: "Each refusal leaves the device exactly as it was.",
		proofs: ["Slots.lean"],
		evidence: [
			{
				pattern: "strokepack/device_binding::",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S8",
		group: "Device binding",
		title: "Binding profiles in a mixed fleet (hardware, keyfile, dev)",
		summary:
			"One release stream to devices at different binding profiles and hash floors; the profile is recorded in each device's files and can only be raised.",
		steps: [
			"Each device is sealed at its profile; releases go out without repeating `--profile`.",
			"Misconfigurations are refused with key_missing: a hardware device run with a counter file, without its counter, or with a key file; a key-file device with a counter file; a dev device under a STROKEPACK_PROFILE floor.",
			"A dev device is raised to keyfile; lowering a hardware device is refused.",
			"A SHA-384 release is refused by the device that requires SHA-512 and installed by the others.",
		],
		edgeCases: [
			"invalid profile value (fails closed)",
			"option combinations no environment can fix (usage error)",
		],
		failClosed: "Each refusal leaves the device exactly as it was.",
		evidence: [
			{
				pattern: "strokepack/binding_profiles::",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S9",
		group: "Fleet management",
		title: "Device lifecycle: enrol, serve, report, recover, revoke",
		summary:
			"The fleet module (TypeScript, in-process) registers devices, serves each the pack it can take, accepts signed reports, recovers lost report sequence numbers, and revokes devices.",
		steps: [
			"Enrol, update and revoke, each logged with its operator; a revoked key leaves the live view at once.",
			"An id or key is never enrolled twice, not even after revocation; a production fleet refuses weaker profiles.",
			"Each device is offered only the pack it takes; a mixed fleet is served by one release.",
			"A lost report count is recovered from the server with a signed answer; forgeries are not accepted.",
			"A revoked device is shut out at once.",
		],
		edgeCases: [
			"edited registry log",
			"rate-limited sequence recovery",
			"Ed25519 (v1) reports refused",
		],
		evidence: [
			{
				pattern: "fleet/tests/Enrolment.test.ts::",
				label: "enrolment and inventory",
			},
			{
				pattern: "fleet/tests/FleetServer.test.ts::",
				label: "server: CNSA 2.0 gate and rollout control",
			},
			{
				pattern: "fleet/tests/SeqRecovery.test.ts::",
				label: "report sequence recovery",
			},
		],
	},
	{
		id: "S10",
		group: "Fleet management",
		title: "Operator commands, rollouts and audit",
		summary:
			"State-changing operator commands are signed with ML-DSA-87; revocation needs two administrators; rollouts start with two operators and can be stopped by one; every log is tamper-evident.",
		steps: [
			"Two admins revoke a device; one admin is not enough.",
			"One operator can always stop or pause a rollout; stop is final.",
			"A signature over another command, or an edited command, fails; operators sign with ML-DSA-87 only.",
			"An edited command log, report log or registry log no longer verifies.",
		],
		edgeCases: [
			"weaker server key refused at start",
			"dev profile only when a test or demo asks",
		],
		evidence: [
			{
				pattern: "fleet/tests/OperatorCommands.test.ts::",
				label: "operator commands",
			},
			{
				pattern: "fleet/tests/Fleet.test.ts::",
				label: "reports, rollout planning and audit chain",
			},
		],
	},
	{
		id: "S11",
		group: "Fleet management",
		title: "Device agent: install, health check and recovery",
		summary:
			"The agent on a device takes its strongest pack, retries a damaged download once, and aborts a failed trial.",
		steps: [
			"A mixed fleet takes one release, each device its strongest pack.",
			"No pack the device can verify: offer_unsupported, nothing installed.",
			"A damaged download is fetched once more; damaged twice installs nothing.",
			"A failed health check or start aborts back to the committed release.",
			"Report sequence numbers survive a restart; a damaged store fails loudly.",
		],
		edgeCases: [
			"one flipped stroke is download_corrupt, not signature_failed",
			"malformed or weak offered hash",
		],
		evidence: [
			{ pattern: "fleet/tests/DeviceAgent.test.ts::", label: "device agent" },
			{ pattern: "fleet/tests/Download.test.ts::", label: "download checks" },
			{
				pattern: "fleet/tests/FleetSlots.test.ts::",
				label: "agent with A/B slots",
			},
		],
	},
	{
		id: "S12",
		group: "Robustness and conformance",
		title: "The CLI never falters",
		summary:
			"Every command is run with good inputs and fed over a thousand bad ones, plus 400 random command lines from a fixed seed.",
		steps: [
			"Each of the 17 commands succeeds once with good inputs; a command added to the usage text without a test fails the suite.",
			"Bad inputs: missing, empty, random, truncated, bit-flipped and wrong-kind files, folders, oversized keys, usage errors and environment misconfigurations.",
			"Every run must exit with a documented code, never panic, log only structured JSON (plus the usage text after a usage error), write nothing on a usage error, and leave every existing file unchanged when it refuses.",
		],
		edgeCases: [
			"empty and 30 KB arguments",
			"invalid STROKEPACK_PROFILE (fails closed)",
			"key file named in the environment but missing",
		],
		failClosed: "A refused command changes no file that existed before it ran.",
		evidence: [
			{
				pattern: "strokepack/cli_robustness::",
				label: "Rust, real CLI binary",
			},
		],
	},
	{
		id: "S13",
		group: "Robustness and conformance",
		title: "Exact names, exact text: case and Unicode in every language",
		summary:
			"Commands, options, values and language codes are exact; text keeps its exact case in every script.",
		steps: [
			"Case variants of every command, option and value (PACK, --Key-File, SHA384) are refused with a usage error.",
			"Language codes are exact: EN, RU, zero-width characters and Cyrillic, Greek or full-width lookalikes are refused.",
			"Text round-trips unchanged on all 46 language planes, including Turkish İ and ı, German ß and ẞ, Greek final sigma, Cyrillic, Armenian, Georgian, Cherokee, Adlam and Deseret; no Unicode normalisation is applied.",
		],
		edgeCases: [
			"composed and decomposed é stay distinct",
			"caseless scripts unchanged",
		],
		evidence: [
			{
				pattern:
					"strokepack/cli_robustness::commands_and_options_are_case_sensitive",
				label: "Rust, real CLI binary",
			},
			{
				pattern: "tests/CaseAcrossLanguages.test.ts::",
				label: "TypeScript, all language planes",
			},
		],
	},
	{
		id: "S14",
		group: "Robustness and conformance",
		title: "One rule in seven implementations: shared conformance vectors",
		summary:
			"The TypeScript, Go, Rust, Python, PHP and Java readers and the strokepack CLI run the same published vectors: sealed index files on several language planes, and 30 key-file cases.",
		steps: [
			"Every reader opens the published index files to the published words and search results, on Latin and non-Latin planes.",
			"Key files: ASCII hex in either case decodes to the same key; Cyrillic, Greek and full-width lookalikes, Arabic-Indic and Devanagari digits, a byte order mark, a 0x prefix, spaces, NUL bytes, invalid UTF-8 and wrong line endings are refused in every language.",
		],
		edgeCases: [
			"cases that keep the right length, so only the per-byte check can refuse them",
		],
		evidence: [
			{
				pattern: "strokepack/key_file_vectors::",
				label: "strokepack CLI (Rust)",
			},
			{ pattern: "sfi-rust/key_files::", label: "Rust reader" },
			{ pattern: "go::TestSharedKeyFileVectors", label: "Go reader" },
			{ pattern: "test_shared_key_file_cases", label: "Python reader" },
			{ pattern: "testSharedKeyFileCase", label: "PHP reader" },
			{ pattern: "sharedKeyFileCase", label: "Java reader" },
			{
				pattern: "key-file conformance (every reader runs these cases) > ",
				label: "TypeScript reader",
			},
			{
				pattern: "SFI conformance vectors > ",
				label: "TypeScript reader: index vectors",
			},
			{ pattern: "go::TestOpenVectors", label: "Go reader: index vectors" },
		],
	},
];

/**
 * Why the behaviour each scenario tests is designed the way it is: the
 * threat or failure it answers, and why this answer over the alternatives.
 * Every point describes behaviour the scenario's tests check.
 */
export const RATIONALE: Record<string, string[]> = {
	S1: [
		"`trust` checks signatures, not expiry; installing checks expiry. A device can stay offline longer than any root's lifetime. If `trust` refused expired roots, such a device could never rejoin without being reprovisioned by hand. A rotation is authorised by a threshold of the previous root's keys, which does not age; expiry limits harm where it matters, when something is installed.",
		"A stored time floor. Device clocks are often battery-less or can be set by whoever holds the device. The latest time a device has seen is kept in its state file and never goes back, so setting the clock back cannot revive an expired manifest.",
		"A retired root key can sign nothing once the device trusts a root without it. Rotating a key out is how a fleet recovers from a key leak, so a stolen retired key must be useless against a device that has caught up.",
	],
	S2: [
		"Signature before expiry. Nothing in a manifest is acted on before its signature verifies; the expiry field is part of what is signed. A manifest by a dropped key is therefore refused as unauthenticated (17), even when it has also expired.",
		"A threshold of root keys, not one. A single stolen root key cannot rotate a device to an attacker's root.",
	],
	S3: [
		"Every release ships in every scheme a device may hold. Keys on devices in the field cannot all change at the same moment, and each device can verify only with the key it holds. Serving each device its own scheme lets a fleet move from Ed25519 to post-quantum signatures one device at a time.",
		"A post-quantum key accepts only its own scheme. If it also accepted a weaker one, breaking the weakest scheme would be enough to attack every device: a downgrade. The rule is proved in `Schemes.lean` and `FleetScenario.lean`.",
		"Hash floors per root. A root states the weakest hash suite it accepts, and a rotation cannot lower it, so a fleet that has moved to SHA-384 cannot be moved back to SHA-256 by a later root.",
	],
	S4: [
		"The committed release is never touched by an install. An update that leaves a remote device unable to boot needs someone on site. The new release goes to the other slot and runs as a trial; the device keeps a known-good release it can always return to.",
		"Limited starts without a commit. A release that crashes before it can report anything still falls back by itself, without the network or an operator.",
		"The release floor rises only at commit. An aborted trial can be retried, but no install can go below a release the device committed.",
	],
	S5: [
		"Signatures alone do not stop rollback: an old, vulnerable release is genuinely signed. The device therefore keeps the highest manifest version it accepted and refuses anything older.",
		"Retrying the same version is allowed, so an interrupted install never leaves a device stuck.",
		"A monotonic counter for restore attacks. An authentication code shows a file is the device's own, not that it is current; an older copy of the device's own files carries a valid code. A counter that only goes up, outside the files, tells the two apart.",
	],
	S6: [
		"Pure ML-DSA-87 is the signature form CNSA 2.0 specifies for software and firmware signing. Hybrid Ed25519 + ML-DSA remains for fleets in transition and for defence in depth while ML-DSA implementations mature.",
		"Pure key files have their own header. A hybrid key file with its Ed25519 line removed is refused instead of being read as a pure key, so editing a file cannot change which scheme a device enforces.",
		"An independent implementation (OpenSSL) verifies a pure signature, so the encoding is checked against code that shares nothing with strokepack's.",
	],
	S7: [
		"A fleet runs identical images, so without binding a state file or slot record copied from one device would be accepted by another. Each device's files carry an HMAC-SHA-384 under that device's own key.",
		"A hardware key never leaves the hardware: strokepack asks a helper for each tag. A copy of the device's storage, or one read of its files, gives nothing to forge with.",
		"Without a counter, an older copy of a device's own files still verifies. This limit is stated, and the test checks that it behaves as documented.",
	],
	S8: [
		"Misconfiguration is the realistic way protection is lost: a production device started with development options. The profile is recorded in the device's sealed files, so every later run must meet it without being told again.",
		"Profiles only go up. Lowering one would turn a configuration mistake, or an attacker with shell access, into a silent downgrade.",
	],
	S9: [
		"A revoked key leaves the live view at once, and an id or key is never enrolled twice. Re-enrolling a revoked identity would undo the revocation.",
		"A lost report count is recovered by a signed answer from the server, not by trusting the device's guess. A forged answer could otherwise make the server accept replayed reports.",
	],
	S10: [
		"Two administrators to revoke a device or start a rollout. One stolen operator credential is then not enough to take devices out of service or push a release.",
		"One operator can always stop or pause. Stopping moves towards safety, so it is never blocked waiting for a second person; stop is final so a stopped rollout cannot be resumed by mistake.",
		"Every log is hash-chained, so an edit anywhere in it is detected when the chain is verified.",
	],
	S11: [
		"A damaged download (its hash does not match the offer) is retried once and reported as `download_corrupt`, not as a signature failure. Transient network damage and an attack call for different responses, so they have different codes.",
		"Report sequence numbers survive a restart, and a damaged store fails loudly: silently restarting the count would let old reports be replayed.",
	],
	S12: [
		"Devices run unattended and act on the exit code. A crash, or a code outside the documented set, is a decision the device agent cannot make correctly.",
		"Input files are the attack surface: packs, manifests and roots arrive from outside. Every parser must refuse malformed input without side effects, which is why each refusal is checked against a byte-for-byte snapshot of the files.",
	],
	S13: [
		"Names are exact. Folding case or accepting lookalike characters would give one command several spellings and let a script or log appear to do something it does not; refusing removes the ambiguity.",
		"Text is not normalised. The stroke encoding is lossless and one-to-one (proved in `Proofs.lean`); folding case or normalising Unicode would lose information and change what is signed and hashed.",
	],
	S14: [
		"When implementations disagree on what is valid, an input can be crafted that one component accepts and another refuses: a parser differential. One published set of cases, run by every implementation, prevents that.",
		"This suite found such a difference: the TypeScript reader accepted a key file that starts with a byte order mark, which every other reader refused. It now checks bytes as they are, like the others.",
	],
};
