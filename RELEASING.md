# Releasing

strokepack is released on a fixed schedule by the maintainer. A commit to `main` does **not** release it: `main` collects tested changes, and only tagged releases are versions that devices should run.

## Schedule

| Kind | When | Contents |
| --- | --- | --- |
| Regular release | Once a month | Everything committed to `main` since the last release |
| Security release | As soon as a fix is ready | Only the security fix, announced with a GitHub security advisory |

A regular release can be skipped when nothing has changed.

## Steps (maintainer only)

1. Check that CI on `main` is green.
2. Move the entries under **Unreleased** in `CHANGELOG.md` to a new version heading.
3. Bump the version in `tools/strokepack/Cargo.toml` and run `cargo build` so `Cargo.lock` follows.
4. Write the release notes in `docs/releases/X.Y.Z.md`, with the verification numbers from `tools/report` run on Windows and Linux on the tree you will tag.
5. Commit, then create a signed tag: `git tag -s vX.Y.Z -m "strokepack X.Y.Z"`.
6. Push the tag and publish a GitHub release from it, with the release notes as its text.

## Versions

Versions follow Semantic Versioning. Before 1.0, a minor version (0.x) may change the pack or manifest format; the changelog says so explicitly when it does.
