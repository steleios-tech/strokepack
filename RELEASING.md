# Releasing

strokepack is released on a fixed schedule by the maintainer. Merging a pull request into `main` does **not** release it: `main` collects reviewed changes, and only tagged releases are versions that devices should run.

## Schedule

| Kind | When | Contents |
| --- | --- | --- |
| Regular release | Once a month | Everything merged into `main` since the last release |
| Security release | As soon as a fix is ready | Only the security fix, announced with a GitHub security advisory |

A regular release can be skipped when nothing has been merged.

## Steps (maintainer only)

1. Check that CI on `main` is green.
2. Move the entries under **Unreleased** in `CHANGELOG.md` to a new version heading.
3. Bump the version in `tools/strokepack/Cargo.toml` and run `cargo build` so `Cargo.lock` follows.
4. Commit, then create a signed tag: `git tag -s vX.Y.Z -m "strokepack X.Y.Z"`.
5. Push the tag and publish a GitHub release from it with the changelog entry.

## Versions

Versions follow Semantic Versioning. Before 1.0, a minor version (0.x) may change the pack or manifest format; the changelog says so explicitly when it does.
