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
3. Bump the version in `tools/strokepack/Cargo.toml` and run `cargo build` so `Cargo.lock` follows.
4. Write the release notes in `docs/releases/X.Y.Z.md`, with the verification numbers from `tools/report` run on Windows and Linux on the tree you will tag.
5. Commit, merge to `main`, and check that CI on the merge commit is green. Everything the release should contain, including README changes, must be merged before the next step.
6. Create a signed tag on that commit, as described in [Signing the tag](#signing-the-tag).
7. Push the tag and check that GitHub shows it as **Verified**. Only then publish a GitHub release from it, with the release notes as its text. Links in the notes must be full URLs that point to the tag, because relative links do not work on a release page.

Never move or replace a tag that has been pushed. If something is wrong, release a new version.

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
