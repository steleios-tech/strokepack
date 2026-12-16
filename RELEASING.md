# Releasing

strokepack is normally released once a month by the maintainer. A commit to `main` does **not** release it: `main` collects tested changes, and only tagged releases are versions that devices should run.

## Schedule

| Kind | When | Contents |
| --- | --- | --- |
| Regular release | Once a month | Everything committed to `main` since the last release |
| Early release | When a large improvement is finished before the month is over | The same as a regular release, after the same steps |
| Security release | As soon as a fix is ready | Only the security fix, announced with a GitHub security advisory |

A regular release can be skipped when nothing has changed.

## Steps (maintainer only)

1. Check that CI on `main` is green.
2. Move the entries under **Unreleased** in `CHANGELOG.md` to a new version heading.
3. Bump the version in `tools/strokepack/Cargo.toml`, and in `tools/sfi-v3` in the Rust, Python, TypeScript and Java packages. Run `cargo build` so each `Cargo.lock` follows. `tests/packages.test.ts` fails if one is missed.
4. Write the release notes in `docs/releases/X.Y.Z.md`, with the verification numbers from `tools/report` run on Windows and Linux on the tree you will tag.
5. Commit, merge to `main`, and check that CI on the merge commit is green. Everything the release should contain, including README changes, must be merged before the next step.
6. Create a signed tag on that commit, as described in [Signing the tag](#signing-the-tag).
7. Push the tag and check that GitHub shows it as **Verified**. Only then publish a GitHub release from it, with the release notes as its text. Links in the notes must be full URLs that point to the tag, because relative links do not work on a release page.

8. Publish the packages, as described in [Packages](#packages), and install each one once from its registry.

Never move or replace a tag that has been pushed. If something is wrong, release a new version.

## Packages

| Registry | Package | Folder |
| --- | --- | --- |
| crates.io | `strokepack` | `tools/strokepack` |
| crates.io | `strokepack-sfi` | `tools/sfi-v3/rust` |
| PyPI | `strokepack-sfi` | `tools/sfi-v3/python` |
| npm | `strokepack-sfi` | `tools/sfi-v3/typescript` |

`bun run tools/packages/check.ts <folder>` makes all of them, installs each in an empty folder, checks them against each other and leaves the finished files in `<folder>`. It uploads nothing.

Publishing a GitHub release starts `.github/workflows/publish.yml`. It checks the tag's signature, makes and tests the packages, and uploads the versions that a registry does not have yet. No token is stored: each registry is told to trust that workflow (trusted publishing). Each upload waits for approval in its GitHub environment: `crates-io`, `pypi` or `npm`. npm only stages the version: it goes live when you approve it under **Staged Packages** on npmjs.com, with your security key. The trusted publisher on npm allows staging only, so a stolen GitHub login cannot publish to npm.

crates.io and npm accept trusted publishing only for a package that already exists, so the **first** version of each is uploaded by hand, from a clean checkout of the signed tag, before the GitHub release is published:

```bash
(cd tools/strokepack && cargo publish --locked)
(cd tools/sfi-v3/rust && cargo publish --locked)
npm publish ./packages/strokepack-sfi-X.Y.Z.tgz --access public
```

Then add the trusted publisher in each package's settings: repository `steleios-tech/strokepack`, workflow `publish.yml`, and the environment above. On npm, leave **Allow npm publish** and **Allow npm dist-tag** unticked. PyPI accepts this before the first version, as a pending publisher. npm drops a new trusted publisher that has not been used within 2 days; if that happens, delete it and add it again just before the release.

- Turn on two-factor login for every registry account. Delete any token used for a first upload. Tokens never go into the repository, chat or email.
- A published version is permanent. It can be yanked or deprecated, but its number cannot be used again.

## Signing the tag

Tags are signed with an SSH key that is used for nothing else. Create it once, and give it a passphrase:

```bash
ssh-keygen -t ed25519 -C "strokepack release signing" -f ~/.ssh/strokepack_signing
```

Add `strokepack_signing.pub` to the `steleios-tech` GitHub account with the key type **Signing Key**. Then, for each release:

```bash
git -c gpg.format=ssh -c user.signingkey="$HOME/.ssh/strokepack_signing.pub" \
  tag -s vX.Y.Z <commit> -m "strokepack X.Y.Z"
git push origin refs/tags/vX.Y.Z
```

- The private key and its passphrase never go into the repository, CI, chat or email. Keep an offline backup of the key, and store the passphrase separately.
- Keep an old public key on GitHub after changing to a new one, or the tags it signed lose their Verified mark. If a private key may have been stolen, remove its public key from GitHub and announce it in a security advisory.

## Versions

Versions follow Semantic Versioning. Before 1.0, a minor version (0.x) may change the pack or manifest format; the changelog says so explicitly when it does.
