# strokepack

**Signed, encrypted, post-quantum software updates with a formally verified core.**

strokepack packs a release into an archive written as base-3 "strokes" (`\` `|` `/`). It compresses and encrypts the archive, signs it with hybrid Ed25519 + ML-DSA-65 signatures (or ML-DSA-87, `sign-keygen --ml-dsa-87`), and numbers it so a device can refuse older releases. Hashes use SHA-256 by default, or SHA-384 or SHA-512 (`pack --hash`). One signed Merkle manifest can cover a whole fleet, and each device checks only its own short proof. The core rules (exact encoding, lossless packing, sound Merkle proofs, threshold key rotation) are machine-checked in Lean 4.

Open source under the Apache License 2.0. Built in Rust. Source and issues: <https://github.com/steleios-tech/strokepack>

## Quick start

```bash
# Build (Rust stable)
cargo build --release --manifest-path tools/strokepack/Cargo.toml
alias strokepack="$PWD/tools/strokepack/target/release/strokepack"

# Keys: one for encryption, one hybrid signing pair
strokepack keygen ./keys/release.key
strokepack sign-keygen ./keys/sign.key ./keys/sign.pub

# Build server: encrypt, sign and number the release
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_SIGN_KEY=./keys/sign.key \
  strokepack pack ./app.tar ./app-v1.spk --encrypt --release 1

# Device: verify, then refuse anything older than release 1
STROKEPACK_KEY_FILE=./keys/release.key STROKEPACK_VERIFY_KEY=./keys/sign.pub \
  strokepack unpack ./app-v1.spk ./app.tar --min-release 1
```

Secrets are never passed on the command line: key files and passphrases come from files or environment variables.

## What's in the repository

| Path | What it is |
|---|---|
| `tools/strokepack/` | The strokepack CLI (Rust) |
| `src/strokepack/` | TypeScript wrapper around the CLI |
| `src/services/`, `config/` | The stroke script, the 46 language planes and the sealed word index (TypeScript) |
| `tools/sfi/` | Sealed-index readers in Python, Go, Rust, PHP and Java |
| `formal/` | Lean 4 proofs |
| `docs/` | Documentation (also built into the website) |
| `site/` | The static website generator |

## Documentation

Build the website locally and open it in a browser:

```bash
bun install
bun run site:serve        # http://127.0.0.1:4321/
```

Or read the Markdown directly:

- [Getting started](docs/getting-started.md), [CLI reference](docs/cli.md), [exit codes](docs/exit-codes.md)
- [Pack format](docs/pack-format.md), [manifests and Merkle proofs](docs/manifests.md), [trust roots and roles](docs/trust-roots.md)
- [Security model](docs/security.md) and [formal proofs](docs/proofs.md)
- [TypeScript API](docs/typescript-api.md) and [readers in six languages](docs/readers.md)

## Status and limits

strokepack is at version 0.1. Before you rely on it, know what it does not do:

- **It has had no independent security audit,** and neither has the ML-DSA library it uses. The hybrid rule means Ed25519 must verify too.
- **It has no fleet server, dashboard or A/B installer.** It secures the package; pair it with your device agent.
- **It has no transparency log.**
- **Its cryptographic modules are not FIPS 140-3 validated.** strokepack implements the CNSA 2.0 algorithms its functions use (ML-DSA-87, SHA-384 or SHA-512, AES-256). It is CNSA 2.0 ready: to meet CNSA 2.0 requirements, run these algorithms in FIPS 140-3 validated modules. With `--ml-dsa-87`, `--hash sha512` and a key file, every security property rests on a NIST security level 5 primitive.

The [security model](docs/security.md) has the full list.

## Checks

```bash
bunx biome ci . && bunx tsc --noEmit                                   # lint, types
cargo test --release --manifest-path tools/strokepack/Cargo.toml       # Rust
bun test                                                               # TypeScript
```

CI runs these gates in order (lint → types → tests → audit), plus the reader suites in every language and the Lean proofs. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
