# Trust roots: key rotation and delegated roles

A device that trusts one fixed verify key must be reflashed to replace that key, and one stolen signing key can sign updates for every pack. A **trust root** fixes both: the device holds a signed file that names threshold-signed root keys, which approve the next root, and delegated roles, which say which keys may sign manifests for which pack names. This page explains the commands, the rules a device follows, the file format and the security notes.

## What a trust root holds

- **Root keys**, with a threshold (for example 2 of 3). They sign only the next trust root, never manifests, so they can stay offline.
- **Roles.** Each role lists signing keys and the pack names they may sign manifests for. A prefix ending in `/` covers every name under it: `planes/` covers `planes/ka` but not `planes/` itself. A prefix without a trailing `/` (such as `boot.env`) covers only that exact name.

All keys are post-quantum: Ed25519 + ML-DSA-65, Ed25519 + ML-DSA-87 (`sign-keygen --ml-dsa-87`), or ML-DSA-87 alone (`sign-keygen --pure-ml-dsa-87`, for CNSA 2.0). Ed25519-only keys are refused. One root may list keys of every kind, so a fleet can move to ML-DSA-87, hybrid or pure, by rotation: the current root keys sign a new root that lists the new keys. Each key verifies only signatures of its own level. The manifest formats (list and Merkle, see [manifests.md](manifests.md)) don't change: the device decides which keys may sign for the name it installs.

A root also sets a **hash suite** with an optional `hash` line in its spec: `sha384` (the default), `sha512`, or `sha256` for older devices. The suite hashes the key ids, and it is the weakest suite the device accepts for any manifest, proof or pack verified under the root. A later root can keep or raise the suite, never lower it, so a fleet can move from SHA-256 to SHA-384 by rotation the same way it moves to ML-DSA-87.

## Commands

On the build server, or on each root key holder's own machine:

```bash
strokepack sign-keygen ./keys/root-a.sign ./keys/root-a.pub   # once per key
strokepack root root-v1.spt root.spec                         # unsigned root
strokepack root-sign root-v1.spt root-v1.spt --sign-key ./keys/root-a.sign --force
strokepack root-sign root-v1.spt root-v1.spt --sign-key ./keys/root-b.sign --force
```

The spec file, `root.spec`:

```text
# fleet trust root
version 1
expires-in 31536000        # at most 3 x 366 days
threshold 2
root-key keys/root-a.pub
root-key keys/root-b.pub
root-key keys/root-c.pub
role planes keys keys/planes.pub prefixes planes/
role sensor keys keys/sensor.pub keys/sensor-2.pub prefixes sensor/ boot.env
hash sha384                # optional: sha384 (default), sha512 or sha256
```

Spec rules: `#` starts a comment; `version`, `expires-in`, `threshold` and `hash` are each given once, as whole numbers from 1; a root key may not be listed twice, nor a key or prefix twice within one role; a role name may not be defined twice. Expiry is the build machine's time plus `expires-in`, and the build machine's clock must be set (2026 or later).

On the device:

```bash
# Install the first root at provisioning (copy root-v1.spt to the device).
# Move forward: every newer root, oldest first; older ones are skipped.
strokepack trust ./device.spt root-v2.spt root-v3.spt

# Unpack with the trusted root instead of a verify key.
strokepack unpack pack.spk out --manifest m.spm --name planes/ka \
  --state ./device.state --trust ./device.spt
```

`trust` takes the trusted root and 1 to 64 newer roots. `--trust` works only with `unpack --manifest`, and not together with `--verify-key`.

The TypeScript wrapper has the same operations: `trustRootSpecText`, `StrokepackCli.trustRoot`, `rootSign`, `trust`, and `unpackWithManifest({ trust })`. See [typescript-api.md](typescript-api.md).

## Rules a device follows (fail closed)

- **Rotation.** Root N+1 is accepted only if its version is exactly N+1, its hash suite is at least root N's, it is signed by the threshold of root N's root keys, **and** by the threshold of its own. A thief needs the threshold of the keys the device trusts now. A key dropped from a root is no longer trusted once the device has moved on, and the device never moves back.
- **Distinct keys.** Keys in a root are distinct, and signatures are sorted by key id (the root's hash of the public key) with no repeats, so one key can't count twice towards a threshold.
- **Bad signatures.** A signature that the check uses and that doesn't verify refuses the root, even if enough others do. Signatures by keys the check doesn't use are ignored.
- **All or nothing.** `trust` writes the trusted root only if every step in the chain passes.
- **Hash suite.** A manifest, proof or pack whose suite is weaker than the root's is refused before its signature is checked.
- **Roles.** A manifest is accepted only if it verifies under a key whose role covers the requested name. Root keys can't be role keys. If no role covers the name, the update is refused.
- **Expiry.** At unpack, the trusted root must carry its own threshold of signatures, must not have expired by the device's time, and may expire at most 3 x 366 days ahead. The device's time is the latest of its clock, `--start-time` and the state file's time floor, as for manifests. A device whose time reads before 2026 refuses the root. `trust` itself doesn't check expiry. An expired root stops all updates until a newer root is installed.

## File format

```text
"SPT" | format 1, 2, 3 or 4 | root version u64 BE | expires u64 BE (Unix s)
  | key count u8 (1-16) | keys: [level u8] [Ed25519 public 32]
      | ML-DSA-65 public 1952 (or ML-DSA-87 public 2592)
      (pure ML-DSA-87 keys have no Ed25519 part)
  | threshold u8 | root key count u8 | root key indices u8 (ascending)
  | role count u8 (0-16) | roles, ascending by name:
      name length u8 | name | key count u8 | key indices u8 (ascending)
      | prefix count u8 (1-16) | prefixes: length u8 | prefix
  | signature count u8 (0-32) | signatures, ascending by key id:
      key id H | [level u8] | [Ed25519 signature 64]
      | ML-DSA-65 signature 3309 (or ML-DSA-87 signature 4627)
```

A root whose keys are all ML-DSA-65 is format 1, with no level bytes. A root that lists any ML-DSA-87 key is format 2: every key and every signature starts with its level byte: `65` or `87` (hybrid), or `187` (pure ML-DSA-87, no Ed25519 part). A format-1 root can't carry an ML-DSA-87 signature, so `root-sign` refuses an ML-DSA-87 key on an all-ML-DSA-65 root.

Formats 3 and 4 have the layout of format 2 (with level bytes) and SHA-384 or SHA-512 key ids. H, the key id length, is 32 in formats 1 and 2, 48 in format 3 and 64 in format 4.

| Format | Hash suite | Level bytes |
| --- | --- | --- |
| 1 | `sha256` | no (all keys ML-DSA-65) |
| 2 | `sha256` | yes |
| 3 | `sha384` | yes |
| 4 | `sha512` | yes |

The signatures cover every byte before the signature count, with their own ML-DSA context (`strokepack/root/v1`), so a root signature can never pass for a pack or manifest signature. Parsing is strict:

- the encoding must be canonical;
- no byte may follow the last signature;
- names and prefixes follow the pack-name rules;
- the threshold is 1 to the number of root keys;
- every key must be used by the root role or by some role.

A root file can be written in text or packed strokes. `trust` writes the newest accepted root from the verified copy in memory, in text stroke form, so the file on disk is always the root that was checked.

## Security notes

- **Writing the trusted root.** Anyone who can write the device's trusted root file can replace it with their own root. That is the same as replacing the binary or the verify key, so the file is protected like them: by filesystem permissions or read-only storage, not by strokepack.
- **The first root.** The device has nothing to check its first root against. Install it at provisioning over a channel you trust.
- **Role thresholds.** Delegated roles take any one of their keys. Only the root role has a threshold.
- **Shared manifest counter.** Every role's manifests share the one manifest version in the device state file. Coordinate versions across roles. A role key that signs a very high version for a name the device installs makes it refuse lower versions from every role.
- **Proofs.** The rotation and role rules are proved in `formal/Formal/Trust.lean`, and the hash-suite rules (a chain of roots never lowers its suite, and everything accepted under a root meets it) in `formal/Formal/Hashes.lean`. The signature schemes are assumed.

See [security.md](security.md) for the wider threat model.

## Proofs and tests

- `formal/Formal/Trust.lean`:
  - a thief with fewer than the threshold of keys can't move the device through any chain (`thief_cannot_rotate`, `thief_cannot_move`);
  - the trusted version never goes down (`update_version_mono`);
  - every move was approved by the threshold of the root before (`update_approved`);
  - duplicates can't inflate a threshold (`approvals_eq_card`);
  - accepted manifests come from a role that covers the name (`accepted_in_role`);
  - root keys and revoked keys never sign (`root_keys_never_sign`, `revoked_key_ignored`);
  - `planes/` covers only names strictly under it (`covers_folder`, `covers_exact`).
- Rust unit tests: `tools/strokepack/src/trust.rs` and the argument rules in `main.rs`.
- End-to-end tests: `tests/strokepack/Trust.test.ts` drives the real binary through rotation, revocation, out-of-role signing, skipped and repeated versions, tampering and expiry.
- Offline catch-up, proved: `formal/Formal/Device.lean` (`offline_catch_up`, and the test's 14 steps run through the model in `offline_catch_up_example`).
- Offline catch-up, tested: `tools/strokepack/tests/offline_catch_up.rs` follows one device through weeks offline. Its root expires and refuses every update; a chain with a gap and a root without the threshold are refused; the full chain is accepted through an expired middle root; a manifest that expired meanwhile, one signed by the dropped role key, and an older one after the newest installs are all refused, also when the clock falls back; every refusal leaves the root, the state and the output unchanged.
