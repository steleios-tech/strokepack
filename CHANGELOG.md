# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/); see [RELEASING.md](RELEASING.md) for the release schedule.

## Unreleased

Merged into `main`, waiting for the next scheduled release.

### Added

- Hybrid Ed25519 + ML-DSA-87 signatures (NIST security category 5): `strokepack sign-keygen <private> <public> --ml-dsa-87`. Packs set flag bit 7, manifests and Merkle roots flag value 3, and trust roots that list an ML-DSA-87 key use format 2, which can mix levels so a fleet can rotate from ML-DSA-65 keys. A hybrid key accepts only signatures of its own level. Existing ML-DSA-65 and Ed25519 keys, packs, manifests and roots are unchanged.
- NIST ACVP known-answer tests for ML-DSA-87, and `formal/Formal/Schemes.lean`, which proves the flag encodings canonical and the acceptance rule free of downgrades.
- SHA-384 and SHA-512 hash suites: `strokepack pack --hash sha384|sha512`. The suite is stored in the version byte of packs, deltas, manifests, Merkle roots and proofs (`1` SHA-256, `2` SHA-384, `3` SHA-512) and sets PBKDF2-HMAC for passphrase packs. A manifest takes its packs' suite and can't mix suites. `unpack --min-hash` refuses weaker suites before any signature check or key derivation. SHA-256 stays the default, and SHA-256 files are unchanged.
- Trust root formats 3 (SHA-384 key ids) and 4 (SHA-512 key ids), set by a `hash` line in the root spec. A root's suite is a minimum for everything verified under it, and a rotation can't lower it.
- `formal/Formal/Hashes.lean`, which proves the suite encodings canonical, the minimum-suite rules monotone, and that a chain of root rotations never lowers the suite.
- SFI cipher suites 3 (`aes-256-ctr-sha384`) and 4 (`aes-256-ctr-sha512`): HKDF and HMAC with SHA-384 or SHA-512 and a 48- or 64-byte tag, in all six readers, with new conformance vectors.
- The TypeScript wrapper and `StrokeCipher` take `hash` and `minHash` options.

### Changed

- The device state file is format 2, with a SHA-384 checksum (68 bytes). Format-1 files are still read and are rewritten as format 2 at the next update.
- The `manifest` command's log field `manifest_sha256` is now `manifest_hash`, and `pack`, `unpack`, `manifest` and `root` log the suite as `hash`.

## 0.1.0

First public release: the strokepack CLI (Rust), stroke-form packs with hybrid post-quantum signatures, signed manifests with per-device Merkle proofs, trust roots with threshold rotation, SFI readers in six languages, the Lean 4 proofs and the documentation site.
