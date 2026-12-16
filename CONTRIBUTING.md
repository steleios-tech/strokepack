# Contributing

Thank you for helping. strokepack is open source under the Apache License 2.0, and it is maintained by one person: Stephen Williams, who holds the copyright in all of its code and runs the official repository, the release schedule and the roadmap.

## How to help

- **Findings, bugs and ideas:** open an issue using one of the templates. Include the version, the command you ran, what you expected and what happened. Clear findings with a way to reproduce them are the most valuable help.
- **Security problems:** never in a public issue. Use a private advisory, as described in [SECURITY.md](SECURITY.md).
- **Code:** this repository does not accept outside code. Pull requests are closed without being merged, so that the copyright stays with one holder. If you have a fix, describe it in an issue instead: the maintainer writes and tests every change. Reporters are thanked in [AUTHORS](AUTHORS) with their permission.

## Your own copy

The Apache License 2.0 lets you use, change and redistribute strokepack, including in your own fork, under its terms: keep the LICENSE and NOTICE files and mark the files you changed. A fork is not the official project and must not use the strokepack name in a way that suggests it is (section 6 of the license).

## Set up

The versions CI uses (`.github/workflows/ci.yml`):

| Tool | Version |
| --- | --- |
| Rust | 1.99.1, pinned in `rust-toolchain.toml` (rustup installs it on first use) |
| Bun | 1.4.4 |
| Node.js | 26.13.1 (OpenSSL 3.5+), only for the independent ML-DSA check in the tests; set `STROKEPACK_REQUIRE_OPENSSL_CHECK=1` to make that check mandatory, as CI does |
| Go | 1.27.5 |
| Python | 3.12.3 |
| PHP | 8.3 or later, with Composer |
| JDK | 24 (Temurin) |
| Lean | as pinned in `formal/lean-toolchain`, installed with elan |

The [getting-started guide](docs/getting-started.md) and the [readers guide](docs/readers.md) list the exact commands.

## Checks

To reproduce a finding or check your own copy, run the same gates as CI, in the same order (from the repository root, on Linux or macOS):

```bash
# 1. Lint and format
bunx biome ci .
for c in tools/strokepack tools/sfi/rust tools/sfi-v3/rust; do
  (cd "$c" && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings)
done
for m in tools/sfi/go tools/sfi-v3/go; do (cd "$m" && test -z "$(gofmt -l .)" && go vet ./...); done

# 2. Type check
bunx tsc --noEmit

# 3. Tests (the TypeScript tests drive the release binary)
for c in tools/strokepack tools/sfi/rust tools/sfi-v3/rust; do (cd "$c" && cargo test --locked); done
for m in tools/sfi/go tools/sfi-v3/go; do (cd "$m" && go test ./...); done
(cd tools/strokepack && cargo build --release --locked)
bun test
(cd fleet && bun test)
python3 -m venv /tmp/sfi-py
/tmp/sfi-py/bin/pip install --require-hashes --only-binary :all: -r tools/sfi/python/requirements.txt
/tmp/sfi-py/bin/python -m unittest discover -s tools/sfi/python
(cd tools/sfi/php && composer install && php vendor/bin/phpunit)
(cd tools/sfi/java && ./mvnw -B -q test && ./gradlew -q test)
python3 -m venv /tmp/sfi-py3
/tmp/sfi-py3/bin/pip install --require-hashes --only-binary :all: -r tools/sfi-v3/python/requirements.txt -r tools/sfi-v3/python/requirements-test.txt
(cd tools/sfi-v3/python && /tmp/sfi-py3/bin/python -m pytest -q)
(cd tools/sfi-v3/php && composer install && php vendor/bin/phpstan analyse && php vendor/bin/phpunit)
(cd tools/sfi-v3/java && sh ./mvnw -B -q verify)

# 4. Proofs
(cd formal && lake build Formal)

# 5. Dependency audit
for c in tools/strokepack tools/sfi/rust tools/sfi-v3/rust; do (cd "$c" && cargo audit --deny warnings); done
for m in tools/sfi/go tools/sfi-v3/go; do (cd "$m" && govulncheck ./...); done
bun audit
for p in tools/sfi/php tools/sfi-v3/php; do (cd "$p" && composer audit --locked); done
for r in sfi/python/requirements.txt sfi-v3/python/requirements.txt sfi-v3/python/requirements-test.txt; do
  pip-audit --strict --require-hashes --disable-pip -r "tools/$r"
done
```

`bun run tools/report/collect.ts` runs the lint, type, test and proof gates (not the audits) and records the results in `reports/results-<windows|linux>.json`; `bun run tools/report/render.ts` turns the records of one or both platforms into `reports/test-report.html`. On Windows without the MSVC build tools, set `REPORT_CARGO_TOOLCHAIN=1.99.1-x86_64-pc-windows-gnu` so every cargo call uses the GNU toolchain, with MinGW-w64 (`gcc`, `dlltool`) on the PATH.

## Reporting security problems

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
