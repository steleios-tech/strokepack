<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo-light.png" alt="strokepack" width="380">
  </picture>
</h1>

<p align="center"><strong>Signed, encrypted, post-quantum software updates for device fleets, with its core rules machine-checked in Lean 4.</strong></p>

<p align="center">
  <a href="https://github.com/steleios-tech/strokepack/actions/workflows/ci.yml"><img src="https://github.com/steleios-tech/strokepack/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

<p align="center">
  <a href="https://strokepack.io">Website</a> ·
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="docs/cli.md">CLI reference</a> ·
  <a href="docs/releases/0.1.2.md">Release notes</a> ·
  <a href="docs/security.md">Security model</a> ·
  <a href="LICENSE">Apache-2.0</a>
</p>

<p align="center">
  <img src="docs/assets/banner.png" alt="strokepack: over-the-air updates that prove themselves. Signed, encrypted, post-quantum updates for fleets of drones, chips and cars: CNSA 2.0 ready with ML-DSA-87, core rules proved in Lean 4, mixed fleets updated from one release, verifies offline, built in Rust." width="100%">
</p>

strokepack packs a release into an archive written as base-3 "strokes" (`\` `|` `/`), compresses and encrypts it (AES-256-GCM), signs it, and numbers it so a device can refuse older releases. It verifies offline, on the device, with no server in the loop.

- <img src="docs/assets/icons/key.svg" width="18" height="18" alt=""> **Signatures:** pure ML-DSA-87 (`sign-keygen --pure-ml-dsa-87`, the form CNSA 2.0 specifies), hybrid Ed25519 + ML-DSA-87 or Ed25519 + ML-DSA-65, or Ed25519 alone for older devices.
- <img src="docs/assets/icons/hash.svg" width="18" height="18" alt=""> **Hashes:** SHA-384 by default, or SHA-512; SHA-256 only to serve older devices.
- <img src="docs/assets/icons/fleet.svg" width="18" height="18" alt=""> **Fleets:** one signed manifest covers many packs; with Merkle manifests each device checks only its own short proof. Trust roots rotate keys under a threshold of root keys, and roles limit what each signing key may install.
- <img src="docs/assets/icons/device.svg" width="18" height="18" alt=""> **On the device:** rollback protection with a stored version and time floor, A/B slots with trial starts and automatic fallback, and opt-in device binding with per-device keys and monotonic counters (hardware keys and counters through helper programs).

Open source under the Apache License 2.0. Built in Rust.

## What's new in 0.1.2

- **Find mistyped words.** The [word index](docs/word-index.md) has a new search, `typed`, for words that people type. For real misspellings from Wikipedia, the right word is in the first 10 results 98% of the time, against 27% with the search in 0.1.1.
- **Index files open faster:** 5.7 times in TypeScript, and 1.4 to 1.8 times in Rust, Go, Python, PHP and Java.
- **Install it with one command:** from crates.io, PyPI or npm.

Nothing from 0.1.1 is removed, and its files still work. The [release notes](docs/releases/0.1.2.md) have the measurements, the costs and the limits.

## Word lists on devices

Devices in the field often need to look things up without a network: part names, fault codes, place names in many languages. strokepack keeps such a list in one encrypted file, and can update it over a slow link by sending only the words that changed. Adding 100 words to 100,000 took a signed, encrypted update of 7,109 bytes, instead of 754,318 for the whole index.

One index can mix 46 languages with emoji, math and special characters. TypeScript, Rust, Go, Python, PHP and Java each build, encrypt, open and search index files on their own. The search compares spelling, not meaning.

| Language | Install |
| --- | --- |
| Python | `pip install strokepack-sfi` |
| Rust | `cargo add strokepack-sfi`, or `cargo install strokepack-sfi --locked` for the command |
| JavaScript and TypeScript | `npm install strokepack-sfi` |
| Go, PHP, Java | [copy the folder](docs/word-index.md#libraries) |

Try it with Python and OpenSSL, in Bash:

```bash
python3 -m venv sfi-demo && . sfi-demo/bin/activate && pip install -q strokepack-sfi &&
printf 'receive\nreceipt\nrecipe\ncafé\tfr\nशांति\thi\nмир\tru\n🚀\n' > words.txt &&
(umask 077 && openssl rand -hex 32 > index.key) && export INDEX_KEY_FILE=index.key &&
sfi build words.sfi words.txt &&
sfi typed words.sfi recieve en 3
```

It builds an encrypted index and finds "receive" from the misspelling "recieve", which has 1 mistake.

## Quick start

```bash
# Install with `cargo install strokepack --locked`, or build it here
# (Rust 1.99.1, pinned; rustup installs it):
cargo build --release --manifest-path tools/strokepack/Cargo.toml
alias strokepack="$PWD/tools/strokepack/target/release/strokepack"

# Keys: one for encryption, one signing pair (pure ML-DSA-87)
strokepack keygen ./keys/release.key
strokepack sign-keygen ./keys/sign.key ./keys/sign.pub --pure-ml-dsa-87

# Build server: encrypt, sign and number the release
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_SIGN_KEY=./keys/sign.key \
  strokepack pack ./app.tar ./app-v1.spk --encrypt --release 1

# Device: verify, then refuse anything older than release 1
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_VERIFY_KEY=./keys/sign.pub \
  strokepack unpack ./app-v1.spk ./app.tar --min-release 1
```

strokepack needs no database or server: it is one binary and files on disk. Nothing in the repository needs a database.

Secrets are never passed on the command line: key files and passphrases come from files or environment variables. [Getting started](docs/getting-started.md) continues with manifests, trust roots and A/B installs.

## How it is tested

Every behaviour below is checked by tests that drive the real `strokepack` binary as a device would, and compare the device's files byte for byte after every refused step:

| Scenario | Test |
|---|---|
| A device offline for six months catches up through three root rotations; expired, forged and older updates are refused | `tools/strokepack/tests/offline_catch_up.rs` |
| A mixed fleet: devices on four signature schemes and trust-root devices at different stages, one of them under attack | `tools/strokepack/tests/fleet_stages.rs` |
| A/B install: trial, commit, automatic fallback, abort, tampering | `tools/strokepack/tests/ab_install.rs` |
| Device binding and binding profiles across a fleet | `tools/strokepack/tests/device_binding.rs`, `binding_profiles.rs` |
| Every command fed missing, malformed and random input: documented exit codes only, no panic, no file changed on refusal | `tools/strokepack/tests/cli_robustness.rs` |
| One set of conformance vectors run by the readers in six languages and the CLI | `docs/sfi/vectors.json` |

The Lean 4 models prove the core rules (exact encoding, lossless packing, sound Merkle proofs, threshold key rotation, rollback and A/B rules, no signature downgrade); [formal proofs](docs/proofs.md) states each theorem and its scope. The proofs are about models of the code: the Rust code is tested against the same cases, not extracted from the proofs.

To run every suite and gate and produce a test and verification report with per-scenario results:

```bash
bun install --frozen-lockfile
bun run tools/report/collect.ts && bun run tools/report/render.ts   # writes reports/test-report.html
```

## What's in the repository

| Path | What it is |
|---|---|
| `tools/strokepack/` | The strokepack CLI (Rust) and its end-to-end scenario tests |
| `src/strokepack/` | TypeScript wrapper around the CLI |
| `fleet/` | Device agent, fleet server core (a library: no network server yet) and a read-only dashboard page |
| `src/services/`, `src/cli/`, `config/` | The stroke script, the 46 language planes and the sealed word index (TypeScript) |
| `web/` | A browser viewer for the language sphere and the stroke script (`bun run web:serve`) |
| `tools/sfi-v3/` | Libraries that build and search the word index (all languages in one file), in Rust, Go, Python, PHP and Java |
| `tools/sfi/` | Readers for the 0.1.0 index (one language per file) in the same languages |
| `formal/` | Lean 4 models and proofs |
| `tools/report/` | Runs every suite and renders the test and verification report |
| `docs/` | Documentation |

## Documentation

- [Getting started](docs/getting-started.md), [CLI reference](docs/cli.md), [exit codes](docs/exit-codes.md)
- [Pack format](docs/pack-format.md), [manifests and Merkle proofs](docs/manifests.md), [trust roots and roles](docs/trust-roots.md), [device binding](docs/device-binding.md)
- [Security model](docs/security.md) and [formal proofs](docs/proofs.md)
- [TypeScript API](docs/typescript-api.md), [readers in six languages](docs/readers.md) and the [sealed index format](docs/sfi/README.md)
- [Word index](docs/word-index.md): similarity search across languages, and its [file format](docs/index-format.md)
- [The stroke script](docs/stroke-script.md), [language planes](docs/language-planes.md) and [Hilbert-ordered search](docs/hilbert-order.md)
- [TypeScript library tools](docs/library-tools.md): the word list, every `bun run` script and the web demo

## Status and limits

strokepack is at version 0.1. Before you rely on it, know what it does not do:

- **It has had no independent security audit,** and neither has the ML-DSA library it uses. NIST ACVP known-answer tests run in the test suite; tests are not an audit.
- **Its cryptographic modules are not FIPS 140-3 validated.** strokepack implements the CNSA 2.0 algorithms its functions use (ML-DSA-87, SHA-384 or SHA-512, AES-256) and is CNSA 2.0 ready: to meet CNSA 2.0 requirements, run these algorithms in FIPS 140-3 validated modules.
- **The fleet module has no network server yet:** no HTTP/TLS transport, database or operator sign-in. The device agent and the fleet server core are tested in-process.
- **It has no transparency log.**

The [security model](docs/security.md) has the full list, including the documented protocol limits.

## Checks

The main gates, as CI runs them (lint → types → tests → audit):

```bash
bunx biome ci . && bunx tsc --noEmit                         # lint, types
cargo test --locked --manifest-path tools/strokepack/Cargo.toml
bun test && (cd fleet && bun test)                           # TypeScript, fleet module
```

CI also runs the index library suites in every language, the Lean proofs and the dependency audits; see `.github/workflows/ci.yml` and [CONTRIBUTING.md](CONTRIBUTING.md). `tools/report/collect.ts` runs every gate and suite except the dependency audits, which need network access to the advisory databases.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## AI tools

Claude is being used as an AI tool in this project, which includes support with Lean 4 testing and research on mathematical modelling.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
