# Contributing

Thank you for helping. strokepack is open source under the Apache License 2.0, and it is maintained by one person: Stephen Williams, who holds the copyright in all of its code and runs the official repository, the release schedule and the roadmap.

## How to help

- **Findings, bugs and ideas:** open an issue using one of the templates. Include the version, the command you ran, what you expected and what happened. Clear findings with a way to reproduce them are the most valuable help.
- **Security problems:** never in a public issue. Use a private advisory, as described in [SECURITY.md](SECURITY.md).
- **Code:** this repository does not accept outside code. Pull requests are closed without being merged, so that the copyright stays with one holder. If you have a fix, describe it in an issue instead: the maintainer writes and tests every change. Reporters are thanked in [AUTHORS](AUTHORS) with their permission.

## Your own copy

The Apache License 2.0 lets you use, change and redistribute strokepack, including in your own fork, under its terms: keep the LICENSE and NOTICE files and mark the files you changed. A fork is not the official project and must not use the strokepack name in a way that suggests it is (section 6 of the license).

## Set up

You need Rust stable, Bun, and, for the readers, Python 3, Go, PHP 8.3 with Composer, and JDK 24. The [getting-started guide](docs/getting-started.md) and the [readers guide](docs/readers.md) list the exact commands.

## Checks

To reproduce a finding or check your own copy, run the same gates as CI, in the same order:

```bash
# 1. Lint and format
bunx biome ci .
cargo fmt --check --manifest-path tools/strokepack/Cargo.toml
cargo clippy --release --all-targets --manifest-path tools/strokepack/Cargo.toml -- -D warnings

# 2. Type check
bunx tsc --noEmit

# 3. Tests
cargo test --release --manifest-path tools/strokepack/Cargo.toml
bun test

# 4. Dependency audit
cargo audit
bun audit
```

## Reporting security problems

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
