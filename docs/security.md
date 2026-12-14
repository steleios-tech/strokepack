# Security model

This page describes what strokepack protects, what it does not, and why. It covers the threat model, the cryptography and its review status, how keys are handled, the security rules for trust roots, and what the formal proofs do and do not cover. It is written for reviewers who need to decide whether strokepack fits their threat model. strokepack has not had an external security audit.

## What strokepack is

strokepack compresses a file, optionally encrypts it, optionally signs it, and writes the result as strokes (see [stroke-script.md](stroke-script.md)). A device reverses the steps. For updates, a signed manifest can cover many packs (see [manifests.md](manifests.md)), and a trust root can decide which keys may sign for which pack names (see [trust-roots.md](trust-roots.md)).

## Strokes are an encoding, not a cipher

The stroke alphabet and byte mode are fixed, public and fully documented. Anyone who sees a pack can decode the strokes back to bytes in a few lines of code. This follows Kerckhoffs's principle: the system must stay secure when everything except the key is known.

All protection comes from standard primitives: AES-256-GCM, PBKDF2-HMAC, SHA-256, SHA-384 or SHA-512, Ed25519, and ML-DSA-65 or ML-DSA-87 (hybrid with Ed25519, or ML-DSA-87 alone). An unencrypted pack is only compressed and re-encoded. Its content is readable by anyone.

## Threat model

### What the attacker can do

- Read and write the place packs and manifests are stored or served from (a download server, a shared folder, a stolen backup).
- Intercept and change data in transit.
- Replay old, genuine packs, manifests and trust roots, and withhold new ones.
- Capture a device, and so learn its encryption key and its public verify key.
- Steal one role signing key, or fewer root keys than the root threshold.

### What the attacker cannot do

- Change the strokepack binary, or the program that calls it, on the device.
- Write the device's trusted root file, device state file or verify key file. (With opt-in [device binding](device-binding.md), copies of the state file and slot record from another device, and older copies of the device's own files when a counter is used, are refused; see below.)
- Obtain the build server's signing key (for single-key setups) or a threshold of root keys (for trust roots).
- Break the hash in use (SHA-256, SHA-384 or SHA-512), AES-256-GCM, or both Ed25519 and the ML-DSA level in use at once.

If an attacker can do any of the second list, strokepack's guarantees do not hold.

## What is protected

| Property | Mechanism | Notes |
| --- | --- | --- |
| Confidentiality | AES-256-GCM | Only for packs made with `--encrypt`. |
| Integrity | GCM tag over header and payload; SHA-256, SHA-384 or SHA-512 in manifests | Any changed byte or stroke is refused. |
| Authenticity | Ed25519, hybrid Ed25519 + ML-DSA-65 or ML-DSA-87, or pure ML-DSA-87 signatures | Only when the device has a verify key or trust root. |
| Rollback | Authenticated release number; manifest version in the device state file | See the limits below. |
| Freeze | Manifest expiry, at most 366 days; trust-root expiry, at most about 3 years | Bounds the attack to the remaining lifetime; does not stop it. |
| Mix-and-match | Manifest entries bind name, release and pack hash | A genuine pack under another name is refused. |
| Signature downgrade | A post-quantum key (hybrid or pure) accepts only signatures of its own scheme | The hybrid and ML-DSA-87 flags are themselves signed. Proved in `formal/Formal/Schemes.lean`. |
| Cross-use of signatures | Separate ML-DSA contexts and magic bytes per purpose | A pack signature can't pass as a manifest or root signature. |
| Hash downgrade | The suite is in the version byte, which is signed and authenticated; `--min-hash`; a trust root's suite is a minimum; a new root can't lower it | Checked before any signature check or key derivation. Proved in `formal/Formal/Hashes.lean`. |
| Single key compromise | Trust roots: threshold root keys, scoped roles | A stolen role key signs only for its own names. |
| Delta tampering | Base and output hashes, bounds checks | A delta for another base, or out-of-range copies, is refused. |
| Resource exhaustion | Size caps on files, manifests, roots, outputs and PBKDF2 rounds | A crafted input can't make strokepack read or allocate without limit. |

### Encryption is not authorship

The encryption key is shared: every device that can unpack can also make a pack that unpacks. Encryption alone therefore proves only that the pack came from *some* holder of the key. Signatures split these powers. The build server holds the private signing key, devices hold only the public verify key, and a captured device can read packs but cannot make one the fleet accepts.

A device enforces signatures only when it is given a verify key (`--verify-key` or `STROKEPACK_VERIFY_KEY`) or a trust root (`--trust`). Without one, `unpack` accepts unsigned packs and reports a signed pack as `unchecked`. Configure the verify key on every device that must refuse unsigned updates.

## What is not protected

- **Plaintext after unpacking.** Once written to disk or memory, the output is as safe as that location.
- **Length.** Encryption hides content but not size. The size of a pack or delta shows roughly how much changed. Packs are compressed before encryption; strokepack does not pad.
- **Writers of device storage.** Anyone who can write the trusted root file, the device state file or the verify key file controls the device's update decisions. Without device binding, the state file's checksum detects damage; it is not a secret MAC. With `--device-key`, the state file and slot record carry an HMAC-SHA-384 under the device's own key, and a monotonic counter refuses older copies (see [device-binding.md](device-binding.md)).
- **Freeze within the lifetime.** An attacker can keep serving a still-valid manifest until it expires. Choose short lifetimes if freshness matters.
- **A wrong clock that runs ahead.** A device clock set far in the future expires manifests early (a denial of service). A clock that was never set is detected only if it reads before 2026-01-01.
- **Per-pack release floors on the manifest path.** The device state stores the manifest version, not each pack's release. `--min-release` comes from the caller.
- **Shared manifest counter.** One state file holds one manifest version. All signers that a device trusts share it. A role key that signs a very high version for its own names can make that device refuse every later manifest, from any role, until the state file is reset. Role scoping limits *what* a stolen role key can install, not this.
- **Passphrase strength.** PBKDF2 slows guessing but a weak passphrase is still weak. Prefer key files.
- **Side channels.** No constant-time or side-channel review of the dependencies has been done for this project.
- **Availability.** strokepack fails closed. An attacker who can change or delete files can always stop updates.
- **Code you run.** strokepack checks that an update is genuine. It does not check that the genuine update is safe.

## Cryptography

| Use | Choice | Details |
| --- | --- | --- |
| Encryption | AES-256-GCM | Random 96-bit IV per pack; the header (flags, release, encryption header) is associated data. |
| Key from a key file | Random 256-bit key | Used directly; nothing to guess, so no slow derivation. |
| Key from a passphrase | PBKDF2-HMAC with the pack's hash (SHA-384 by default) | 600,000 rounds by default, 16-byte random salt; unpack refuses fewer than 600,000 or more than 5,000,000 rounds. Passphrases are 12 to 1,024 characters, not only whitespace. |
| Signatures (classic) | Ed25519 (`ed25519-dalek`) | Strict verification; weak (small-order) public keys refused. |
| Signatures (hybrid) | Ed25519 + ML-DSA-65 (FIPS 204, category 3; the default) or Ed25519 + ML-DSA-87 (category 5, `sign-keygen --ml-dsa-87`) | Both signatures over the same bytes; **both** must verify. ML-DSA signing is hedged (randomized). |
| Signatures (pure) | ML-DSA-87 alone (category 5, `sign-keygen --pure-ml-dsa-87`) | The CNSA 2.0 form: no Ed25519 part. Hedged signing, same context strings. |
| Hashes | SHA-384 (default) or SHA-512; SHA-256 for older devices | Chosen per pack (`pack --hash`) and per trust root (`hash` line). Used for manifest entries, the Merkle tree (RFC 6962), key ids and delta checks. The device state checksum, and the device-binding and slot-record MACs (HMAC-SHA-384), are SHA-384. |
| Randomness | Operating system (`getrandom`) | Keys, salts, IVs, ML-DSA hedging. |

Decryption failures all report one error, "wrong passphrase or damaged pack", so a caller learns nothing about which part failed.

### Why hybrid signatures

A large quantum computer would break Ed25519 with Shor's algorithm, but not ML-DSA. ML-DSA, on the other hand, is young. A hybrid signature needs both to verify, so forging an update requires breaking both algorithms.

A device with a hybrid verify key refuses Ed25519-only packs, manifests and roots. A device with an Ed25519 key checks only the Ed25519 half of a hybrid signature. This lets a fleet move to hybrid keys one device at a time, after the build server has. Trust roots accept post-quantum keys only: hybrid, or pure ML-DSA-87.

### Choosing the ML-DSA level

| | ML-DSA-65 (default) | ML-DSA-87 (`--ml-dsa-87`) |
| --- | --- | --- |
| NIST security category | 3 (about AES-192) | 5 (about AES-256) |
| Public key | 1,952 bytes | 2,592 bytes |
| Hybrid signature (with Ed25519) | 3,373 bytes | 4,691 bytes |

ML-DSA-65 keeps signatures smaller, which matters for small packs on constrained links. ML-DSA-87 matches the 256-bit strength of the AES-256 encryption, and is the ML-DSA level that NSA's CNSA 2.0 specifies for signatures.

A key accepts only signatures of its own level. An ML-DSA-87 device refuses ML-DSA-65 and Ed25519-only signatures; an ML-DSA-65 device refuses ML-DSA-87 signatures, because it can't check their ML-DSA half. To move a fleet between levels, give devices the new verify key, or rotate the trust root to keys of the new level (see [trust-roots.md](trust-roots.md)).

### Choosing the hash suite

| Suite | Collision strength | Used by |
| --- | --- | --- |
| `sha256` | 128 bits (NIST category 2) | Older devices and files; read only with `--min-hash sha256`. |
| `sha384` (default) | 192 bits (category 4) | The hash CNSA 2.0 specifies. |
| `sha512` | 256 bits (category 5) | Level 5 for every primitive. |

A pack's suite is chosen with `pack --hash`. Manifests and Merkle proofs take the suite of the packs they list, and a manifest can't mix suites. A trust root's suite (`hash` line) is the weakest a device accepts for anything verified under it, and a later root can keep or raise it, never lower it. A device can also require a suite with `unpack --min-hash`. A larger hash costs 16 or 32 bytes per manifest entry, per Merkle sibling and per key id, and nothing else.

### CNSA 2.0 and NIST security level 5

strokepack implements the CNSA 2.0 algorithms its functions use: ML-DSA-87 for signatures (`sign-keygen --pure-ml-dsa-87` for ML-DSA-87 alone, as CNSA 2.0 specifies; `--ml-dsa-87` pairs it with Ed25519), SHA-384 or SHA-512 for hashing (`--hash`), and AES-256 for encryption. It does no key establishment, so ML-KEM-1024 does not apply. For software and firmware signing, CNSA 2.0 also lists the stateful hash-based schemes LMS and XMSS, which strokepack does not offer.

strokepack is **CNSA 2.0 ready**: to meet CNSA 2.0 requirements, run these algorithms in FIPS 140-3 validated modules. strokepack's own libraries (the RustCrypto crates and `ed25519-dalek`) are not validated, and strokepack has had no independent audit. Certification is a property of a deployment, not of the source code.

With `sign-keygen --pure-ml-dsa-87` (or `--ml-dsa-87`), `pack --hash sha512` and a trust root with `hash sha512`, the signatures, encryption and pack, manifest and root hashes rest on **NIST security level 5** primitives: ML-DSA-87 for signatures (a hybrid signature can be forged only by breaking ML-DSA-87 as well as Ed25519), AES-256 for encryption and SHA-512 for hashes. The device state file and the slot record use SHA-384 (HMAC-SHA-384 with device binding), at level 4. A key-file key is 256 random bits. A passphrase pack is only as strong as its passphrase, whatever the suite: PBKDF2 slows guessing but adds no entropy. The SFI cipher suite `aes-256-ctr-sha512` gives the same level for sealed indexes.

### Review status of the ML-DSA implementation

ML-DSA-65 and ML-DSA-87 come from the RustCrypto `ml-dsa` crate, version 0.1.3. **It has not been independently audited.** Two things contain that risk:

- **The hybrid rule.** A bug that made ML-DSA accept a forged signature would not be enough on its own, because Ed25519 must also verify.
- **Known-answer tests.** `tools/strokepack/src/nist_kat.rs` runs NIST's own ACVP test vectors, for both ML-DSA-65 and ML-DSA-87, through the same functions strokepack calls: key generation from a seed, hedged signing, and verification, including invalid signatures that must be refused. It also tests cases the vectors leave implicit: empty messages, the 255-byte context limit, wrong lengths, malformed hint encodings and a response value at its bound. A dependency upgrade that changes any answer fails these tests.

Tests are not an audit. If your threat model needs an audited post-quantum implementation, treat the ML-DSA half as defence in depth and rely on Ed25519 for the classical guarantee.

All cryptographic dependencies are pinned to exact versions in `tools/strokepack/Cargo.toml`.

## Key handling

- **Secrets never on the command line.** There is no passphrase option. Other users and shell history can see command lines.
- **Key files.** Encryption keys come from `--key-file <path>` or `STROKEPACK_KEY_FILE`. Signing keys come from `--sign-key <path>` or `STROKEPACK_SIGN_KEY`; verify keys from `--verify-key <path>` or `STROKEPACK_VERIFY_KEY`. The options and variables name a *file*, not the key itself.
- **Passphrases.** From `STROKEPACK_PASSPHRASE`, or a hidden prompt. An environment variable can be read by the same user and by anything that dumps the process environment; prefer key files on servers.
- **New keys never overwrite.** `keygen` and `sign-keygen` refuse to replace an existing file, because losing a key loses every pack made with it.
- **File permissions.** On Unix, new encryption keys and private signing keys are created with mode 0600. On Windows they inherit the folder's permissions, so keep them in a private folder. Private keys are stored unencrypted (hex text).
- **Validation.** Key files have exact formats and size limits. All-zero keys, wrong lengths, non-hex characters and weak Ed25519 public keys are refused.
- **Memory.** Keys and seeds are wiped from memory when dropped (best effort, using `zeroize` and volatile writes).
- **Logs.** strokepack logs structured JSON to stderr with sizes, versions, hashes, key ids and timings. It never logs keys or passphrases.
- **Separate machines.** The private signing key stays on the build server; root keys stay offline with their holders. Devices hold only public keys and the encryption key.

The TypeScript wrapper passes secrets to strokepack only through environment variables, and removes any inherited strokepack variables first (see [typescript-api.md](typescript-api.md)).

## Trust root security notes

See [trust-roots.md](trust-roots.md) for the full rules.

- **Write access to the trust-root file equals control of the device.** Anyone who can write it can install their own root. Protect it like the binary: filesystem permissions or read-only storage. strokepack cannot protect it.
- **The first root is trusted on installation.** The device has nothing to check its first root against. Install it during provisioning, over a channel you trust.
- **Root keys are separate from role keys.** A key can't be both. Root keys sign only trust roots, never manifests, so they can stay offline.
- **One bad signature refuses the whole root.** If a key the check uses has a signature on the root that does not verify, the root is refused, even if enough other signatures verify.
- **Roles have no threshold.** Any one key of a role can sign manifests for the role's names. Only the root role has a threshold.
- **Rotation is strict.** Root N+1 needs exactly version N+1, the threshold of root N's root keys, and the threshold of its own. A device never moves back.
- **Expiry is checked at use.** `trust` does not check expiry; `unpack --trust` does. An expired root stops all updates until a newer root is installed.

## Formal verification: scope and limits

Parts of strokepack are modelled and proved in Lean 4 (`formal/Formal/`). See [proofs.md](proofs.md).

Proved, on the model:

- Packing is lossless and the stroke forms are canonical.
- Manifest and state encodings round-trip and are canonical.
- A pack is accepted only under its listed name, hash and release.
- Accepted manifest versions never go down; a time floor never revives an expired manifest.
- Merkle proofs are complete and sound (given collision-free hashing).
- A delta rebuilds the target it was made for; an accepted delta output has the recorded hash and declared length, uses only lines inside the base, and (given collision-free hashing) is the target its header names, from that base only.
- A device that catches up after time offline: over any sequence of root chains and manifests, a refused step changes nothing, versions and the time floor never go down, an expired root stops updates while the chain itself ignores expiry, and after catching up every older or meanwhile-expired manifest is refused.
- A holder of fewer than the threshold of root keys cannot move a device to a new root through any chain; the trusted version never goes down; manifests are accepted only from a role that covers the name; root keys and keys in no role never sign.
- A/B slots: the release floor never goes down; nothing below the floor is installed; an install never touches the committed slot; only a started trial is committed; with a counter, older copies of the slot record stay refused.
- Signature schemes: the flag encodings are canonical, and a post-quantum key accepts only its own scheme (no downgrade).

Not proved:

- **Signatures are assumptions.** In every proof, "this signature verifies" is an input. The proofs show the rules are right *if* the signature schemes are secure.
- Compression, AES-GCM, PBKDF2 and the SHA-2 hashes are assumed or tested, not proved. Each hash is treated as an abstract function, assumed collision-free only where a theorem says so.
- The proofs are about mathematical models. The Rust and TypeScript code is linked to them by shared definitions and tests, not by verified compilation.
- File system behaviour (atomic rename, permissions) and the command-line parser are tested, not proved.

## Reporting a vulnerability

Please report security issues privately, as described in [SECURITY.md](../SECURITY.md). Do not open a public issue for a vulnerability.
