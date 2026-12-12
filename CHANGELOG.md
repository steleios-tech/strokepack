# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/); see [RELEASING.md](RELEASING.md) for the release schedule.

## Unreleased

Merged into `main`, waiting for the next scheduled release.

### Added

- Hybrid Ed25519 + ML-DSA-87 signatures (NIST security category 5): `strokepack sign-keygen <private> <public> --ml-dsa-87`. Packs set flag bit 7, manifests and Merkle roots flag value 3, and trust roots that list an ML-DSA-87 key use format 2, which can mix levels so a fleet can rotate from ML-DSA-65 keys. A hybrid key accepts only signatures of its own level. Existing ML-DSA-65 and Ed25519 keys, packs, manifests and roots are unchanged.
- NIST ACVP known-answer tests for ML-DSA-87, and `formal/Formal/Schemes.lean`, which proves the flag encodings canonical and the acceptance rule free of downgrades.

## 0.1.0

First public release: the strokepack CLI (Rust), stroke-form packs with hybrid post-quantum signatures, signed manifests with per-device Merkle proofs, trust roots with threshold rotation, SFI readers in six languages, the Lean 4 proofs and the documentation site.
