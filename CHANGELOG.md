# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/); see [RELEASING.md](RELEASING.md) for the release schedule. The release notes for each version, with its verification results, are in [docs/releases](docs/releases/).

## Unreleased

Nothing yet.

## 0.1.2 (2026-12-16)

A search for mistyped words, and faster opening of index files. Nothing from 0.1.1 is removed, and no file format changes. [Release notes](docs/releases/0.1.2.md), with measurements.

### Added

- Search for mistyped words in the word index: `typed` on the command line, and `searchTyped`, `SearchTyped` or `search_typed` in all six libraries ([docs/word-index.md](docs/word-index.md#how-typed-ranks-words)). It ranks by the fewest mistakes (letters missing, extra or wrong, and neighbours swapped). It works on existing files, and `search` gives the same results as before. `tests/typed-vectors.json`, made by a separate Python script, pins the results for every library.
- `formal/Formal/Mistakes.lean`, which proves that the fast mistake counter gives the textbook count, and that the words the search skips are never results.
- Packages: `strokepack-sfi`, the word index, for crates.io, PyPI and npm, and `strokepack`, the update tool, for crates.io. CI makes each package, installs it in an empty folder and checks that they open each other's files. `.github/workflows/publish.yml` uploads later versions without stored tokens.
- A JavaScript build of the word index, for Node.js 22 or newer, with a small public API (`src/sfi/index.ts`).
- The README has a command to try the word index, and says how it fits with updates.

### Changed

- Opening a word index file is faster in every library: 5.7 times in TypeScript and 1.4 to 1.8 times in the others, for 370,089 words. Every check on the file is still made.
- The TypeScript word index uses the same table of characters as the other libraries, not the Unicode data of the runtime, so a new version of Bun or Node.js cannot change its results.
- The Rust crate and the Python package in `tools/sfi-v3` are now named `strokepack-sfi`. Code still uses them as `sfi`; see [Upgrading](docs/releases/0.1.2.md#upgrading) if you use them from their folders.
- The Rust and Python libraries accept newer compatible versions of their dependencies, so that programs using them can take security fixes. The lock files still pin the versions that are tested.

## 0.1.1 (2026-12-16)

A better stroke model for word search: languages are fully aligned, one index holds every language, and searches are faster. Nothing from 0.1.0 is removed, and no existing file format changes. [Release notes](docs/releases/0.1.1.md), with measurements.

### Added

- The word index: similarity search over any mix of the 46 languages, emoji, math and special characters (`src/services/donut/`, `bun run index build|search|info`, [docs/word-index.md](docs/word-index.md)). The same word scores exactly 1 in every language, and results are ranked with whole numbers only.
- Hilbert order and block skipping in the word index. Results are identical with and without them.
- SFI format version 3 for word index files ([docs/index-format.md](docs/index-format.md)): AES-256-CTR with HKDF and HMAC over SHA-384 (default) or SHA-512. Version 2 files, `bun run flat` and `tools/sfi/` are unchanged; the two versions do not read each other's files.
- Word index libraries in Rust, Go, Python, PHP and Java (`tools/sfi-v3/`). Each builds, encrypts, opens and searches index files on its own, without TypeScript, with Hilbert order and block skipping. They are tested with shared vectors (`tests/index-vectors.json`, `tests/search-vectors.json`, `tests/build-vectors.json`): with the nonce fixed, all of them write the same file, byte for byte. Each holds the same table of character planes, `planes.txt`, so none depends on its language's Unicode version.
- Lean proofs for the word index, with 96 theorems checked for axioms at build time (`formal/Formal/Audit.lean`): language alignment, exact ranking, the stroke arithmetic of the file format, and that skipping blocks never changes the results.
- CI and `tools/report/` run the new libraries' checks.

## 0.1.0 (2026-12-14)

The first public release. [Release notes](docs/releases/0.1.0.md), with the verification results. It is built on the base described under [Initial version](#initial-version). The entries below list what was added and changed since that base, and are kept as one list so the history of formats and defaults stays visible.

### Added

- Shared key-file cases in `docs/sfi/vectors.json` (`keyFiles`), run by every implementation: the TypeScript, Go, Rust, Python, PHP and Java SFI readers and the strokepack CLI. Key files hold ASCII hex in either case, and nothing else: Cyrillic, Greek and full-width lookalike letters, Arabic-Indic and Devanagari digits, a byte order mark, a `0x` prefix, spaces, NUL bytes, invalid UTF-8 and wrong line endings are refused in every language. `docs/sfi/README.md` §5 states the rule.
- `tests/CaseAcrossLanguages.test.ts`: text keeps its exact case in every script and on all 46 language planes (Turkish İ and ı, German ß and ẞ, Greek final sigma, Cyrillic, Armenian, Georgian, Cherokee, Adlam and Deseret pairs; caseless scripts unchanged; no Unicode normalisation), while language codes and CLI modes are exact: case variants, zero-width characters and Cyrillic, Greek or full-width lookalikes are refused.
- `tools/strokepack/tests/fleet_stages.rs`, an end-to-end test of a mixed fleet at different stages: devices on Ed25519, hybrid ML-DSA-65, hybrid ML-DSA-87 and pure ML-DSA-87 keys, and trust-root devices that are offline, one step behind, new or under attack, update through three root rotations. Rollbacks, weaker hash suites, unsigned, tampered, truncated, expired, replayed and wrongly named packs and manifests, and roots from a thief or a self-signer, are refused, and every refusal leaves the device unchanged. An A/B device commits good trials and aborts bad ones.
- `formal/Formal/FleetScenario.lean`, which proves the fleet rules (a full offer serves every device, a post-quantum device takes only its own scheme, hash floors hold, replays are refused) and runs the same fleet scenario through the model.
- `tools/strokepack/tests/delta_hash_floor.rs`: delta packs under the hash floor, for `pack --base` and `unpack --base`.
- `docs/library-tools.md`: the TypeScript library's tools: the word list, every `bun run` script and the web demo. `.env.example` lists `FLAT_INDEX_KEY_FILE`.
- `tools/report/`: runs every gate and suite (Rust, TypeScript, Go, Python, PHP, Java and Lean), records each runner's own results with a fingerprint of the tested files, and renders one HTML report of scenarios, evidence, design rationale, proofs and limits for Windows and Linux runs side by side.
- `tools/strokepack/tests/cli_robustness.rs`: every command runs once with good inputs, and the test fails if the usage text gains a command it doesn't run. Every command is fed missing, empty, random, truncated, bit-flipped and wrong-kind files, folders, usage errors, environment misconfigurations, case variants of commands, options and values, and 400 random command lines from a fixed seed. Each run must exit with a documented code, never panic, log only JSON lines (plus usage text on exit 2), write nothing on a usage error, and leave every existing file unchanged when it refuses.
- Pure ML-DSA-87 signatures, with no Ed25519 part (the form CNSA 2.0 specifies): `strokepack sign-keygen <private> <public> --pure-ml-dsa-87`. Key files have their own header (`strokepack pq-sign-key v1`, `strokepack pq-verify-key v1`), so a hybrid file that loses its Ed25519 line is refused rather than read as a pure key. Packs set flag bits 5 and 7 without bit 6, manifests and Merkle roots flag value 2, and trust roots mark pure keys and signatures with level byte 187 (format 2 or later), so a fleet can rotate from hybrid keys to pure ones. A pure key accepts only pure signatures; hybrid and Ed25519 keys refuse them. Builds that predate this refuse pure packs, manifests and roots. `formal/Formal/Schemes.lean` now covers all four schemes; OpenSSL independently verifies a pure pack signature in the tests. The TypeScript wrapper's `SignatureScheme` adds `"ml-dsa-87"`.
- Hybrid Ed25519 + ML-DSA-87 signatures (NIST security category 5): `strokepack sign-keygen <private> <public> --ml-dsa-87`. Packs set flag bit 7, manifests and Merkle roots flag value 3, and trust roots that list an ML-DSA-87 key use format 2, which can mix levels so a fleet can rotate from ML-DSA-65 keys. A hybrid key accepts only signatures of its own level. Existing ML-DSA-65 and Ed25519 keys, packs, manifests and roots are unchanged.
- NIST ACVP known-answer tests for ML-DSA-87, and `formal/Formal/Schemes.lean`, which proves the flag encodings canonical and the acceptance rule free of downgrades.
- SHA-384 and SHA-512 hash suites: `strokepack pack --hash sha384|sha512`. The suite is stored in the version byte of packs, deltas, manifests, Merkle roots and proofs (`1` SHA-256, `2` SHA-384, `3` SHA-512) and sets PBKDF2-HMAC for passphrase packs. A manifest takes its packs' suite and can't mix suites. `unpack --min-hash` refuses weaker suites before any signature check or key derivation. SHA-256 files are unchanged.
- Trust root formats 3 (SHA-384 key ids) and 4 (SHA-512 key ids), set by a `hash` line in the root spec. A root's suite is a minimum for everything verified under it, and a rotation can't lower it.
- `formal/Formal/Hashes.lean`, which proves the suite encodings canonical, the minimum-suite rules monotone, and that a chain of root rotations never lowers the suite.
- `formal/Formal/Delta.lean`, which proves that a delta rebuilds its target, that the delta operation encoding is canonical, and that whatever `apply` accepts has the recorded hashes and length and is the target its header names (given a collision-resistant hash).
- `tools/strokepack/tests/offline_catch_up.rs`, an end-to-end test of a device that catches up after weeks offline: an expired root, two root rotations with a dropped role key, missed and expired manifests, rollback and a clock that falls back, all fail closed. A second test takes a device offline for six months, through monthly manifests and three root rotations, one of which retires a root key. The device refuses its expired root and every broken chain, accepts the full chain, and then refuses every missed manifest as expired and an older long-lived one as a rollback, whether its clock is right or reset.
- `formal/Formal/Device.lean`, which proves the offline catch-up over any sequence of root chains and manifests: refusals change nothing, an expired root stops updates but not the catch-up through the chain, and after catching up every older or meanwhile-expired manifest is refused.
- A test that `MAX_FILE_BYTES` keeps delta inputs below the `u32` fields of `diff`, and a check in `offline_catch_up.rs` that a dropped key's expired manifest is refused for its signature first.
- SFI cipher suites 3 (`aes-256-ctr-sha384`) and 4 (`aes-256-ctr-sha512`): HKDF and HMAC with SHA-384 or SHA-512 and a 48- or 64-byte tag, in all six readers, with new conformance vectors.
- The TypeScript wrapper and `StrokeCipher` take `hash` and `minHash` options.
- A/B install: `strokepack slot-install`, `slot-start`, `slot-commit`, `slot-abort`, `slot-status` and `slot-verify`. Two slots hold verified, still-encrypted packs. A new release runs as a trial with a limited number of starts (`--attempts`, default 3) and falls back to the committed slot when its starts run out, its check fails or it is aborted. A HMAC-SHA-384 record keeps a release floor that only rises at commit.
- Device binding (opt-in): `--device-key <file>` (or `STROKEPACK_DEVICE_KEY`) on `unpack --manifest` and the `slot-*` commands ties the slot record's MAC to a key held by one device, and seals the device state file (format 3, HMAC-SHA-384). Records and state files copied from another device of the fleet are refused.
- Monotonic counters (opt-in, need a device key): `--counter <file>`, or `--counter-helper <absolute path>` for a hardware counter (TPM 2.0 NV counter, eMMC RPMB, secure element). An older copy of a device's own record or state file is refused as a rollback, and so is a deleted counter file or state file. A helper runs without a shell, within 30 seconds and without strokepack's secrets, and must print one decimal number.
- Hardware device keys (opt-in): `--device-key-helper <absolute path>` instead of `--device-key`. The device key stays in hardware (a TPM 2.0 HMAC key or a secure element), and strokepack asks a helper for each HMAC-SHA-384 tag. A copy of the device's storage, or one read of its files, gives nothing to forge with. Every message carries a fixed prefix and its purpose (`slots`, `state`, `counter`). A helper that fails, times out or prints anything but 96 lowercase hex digits is refused as `key_missing`. `seal --device-key-helper <h> --device-key <old>` moves a device from its key file to hardware, re-sealing the state file, the slot record and the counter file. The TypeScript wrapper takes `deviceKeyHelper` and `seal({ fromDeviceKey })`. `docs/device-binding.md` describes the helper protocols.
- `strokepack seal`: converts a device to binding once (state file, slot record, counter). A missing file is created empty, and refused if its counter is already above 0. Running it again at the same profile changes nothing. There is no unseal: with a device key, an unsealed file is refused.
- Binding profiles: `--profile hardware|keyfile|dev` and `STROKEPACK_PROFILE` (the stricter wins) refuse weaker bindings. `hardware` (production) needs a key helper and a counter helper. `keyfile` (devices without a TPM) needs any device key and a counter helper. `dev` (the default) is the only profile that takes a counter file. `seal --profile` records the profile in the sealed state file (format 3, now 77 bytes) and the slot record (one byte more), so later runs must meet it without `--profile`. The profile only goes up. Refusals are `key_missing`, and log lines carry `"profile"`. The TypeScript wrapper takes `profile` and checks the reported one. `tools/strokepack/tests/binding_profiles.rs` runs a mixed fleet (hardware, keyfile and dev devices; SHA-512 and SHA-384 floors) through provisioning, updates, misconfigurations, raising and an attempted lowering.
- The TypeScript wrapper takes a device binding (`new StrokepackCli(exe, secret, keys, { deviceKey, counter | counterHelper })`), passes it to every command that reads the device state or slot record, adds `seal()`, and refuses a run whose reported binding differs. An inherited `STROKEPACK_DEVICE_KEY` is never passed on.
- `formal/Formal/Slots.lean`, which proves the A/B record rules and the counter. The floor never goes down, and every change raises the generation. Nothing below the floor is installed, and an install never touches the committed slot. Only a started trial is committed, within its starts, and only an installed slot at or above the floor runs. With a counter, older copies of the record stay refused through any later commands, a deleted record is refused, and power loss between the two writes leaves a working device.
- `tools/strokepack/tests/device_binding.rs`: device binding end to end across a fleet of six devices (counter files, a counter helper, and a legacy device converted with `seal`), including copied, older and deleted files and a counter helper that never raises its counter.

### Changed

- The SFI writers' default cipher suite is `aes-256-ctr-sha384` (AES-256 with SHA-384, as CNSA 2.0 names), in the TypeScript library and `bun run flat build`, and as the default parameter of the Python and PHP surface ciphers. Every suite stays available by name (`--cipher`, `suite`), and readers still take the suite from each file, so existing files read as before.
- SHA-384 is the default hash suite and the weakest one accepted (CNSA 2.0). `pack --hash sha512` asks for SHA-512. SHA-256 packs, manifests and proofs are read only with an explicit `--min-hash sha256`.
- The device state file is format 2, with a SHA-384 checksum (68 bytes). Format-1 files are still read and are rewritten as format 2 at the next update.
- Toolchains are pinned: Rust 1.99.1 (`rust-toolchain.toml` in both Rust crates), Bun 1.4.4, and Python 3.12.3, the Python of Ubuntu 24.04, on which CI now runs.
- The `manifest` command's log field `manifest_sha256` is now `manifest_hash`, and `pack`, `unpack`, `manifest` and `root` log the suite as `hash`.

### Removed

- The PostgreSQL word database: the `migrate`, `seed`, `seed:words` and `similar` scripts, `migrations/`, the pgvector repositories and `DATABASE_URL`. The flat word index (`bun run flat build` and `flat search`) answers the same nearest-word queries exactly, where the database's HNSW index was approximate, keeps its data encrypted, and needs no server. Nothing in the repository needs a database any more.

### Fixed

- `detect`, `path` and `neighbors` print their usage (exit code 2) when run without arguments or with `--help`, instead of a validation error about an empty word.
- The web demo no longer loads Google Fonts: it uses system fonts and makes no outside requests. `web:serve` refuses a `PORT` that is not a whole number from 1 to 65535, and logs through the library's structured logger.
- `pack --base` read the base at the default minimum suite even when `--hash sha256` was asked for, so a SHA-256 delta for older devices could not be built. The base must now be at least SHA-384, or SHA-256 when the new pack is SHA-256 itself.
- The TypeScript wrapper's `slotInstall` now checks strokepack's report of the hash suite and the signature scheme, as `unpackWithManifest` does. When no `minHash` is set, the wrapper checks every reported suite against strokepack's default, SHA-384.
- The TypeScript SFI reader accepted a key file that starts with a UTF-8 byte order mark, and a header language code with one, because its text decoder dropped the mark before checking; the other readers refuse both. It now checks the key file's bytes as they are, and decodes the language code strictly with the mark kept, so every reader accepts exactly the same files.

## Initial version

The base of 0.1.0: the strokepack CLI (Rust), stroke-form packs with hybrid post-quantum signatures, signed manifests with per-device Merkle proofs, trust roots with threshold rotation, SFI readers in six languages, the Lean 4 proofs and the documentation in `docs/`.
