# Update manifests

An update manifest lets one signature cover a whole batch of packs. A hybrid signature is 3,373 bytes (4,691 with ML-DSA-87), which is often larger than a small encrypted config pack. A manifest lists the hash (SHA-256, SHA-384 or SHA-512) and release number of each pack and is signed once, so the packs it covers need no signature of their own. This page explains the two manifest forms (a list, and a Merkle tree with one `.spp` proof per pack), the device state file, rollback and freeze protection, and the exact checks a device runs before it installs an update.

## What a manifest is

A manifest is a signed table. Each row says: "the pack the device installs under this **name** has this **release** and this **hash**". The device verifies the manifest's signature, then accepts a pack only if its bytes hash to the row listed under the name it asked for.

Each manifest also carries:

- a **manifest version** (from 1). Devices refuse versions lower than the last one they accepted.
- an **expiry** (Unix seconds, UTC). Devices refuse a manifest after it expires, so an attacker can't keep serving an old one forever.

Every pack in a manifest must have a release number. strokepack only writes a release into encrypted packs (`pack --encrypt --release <n>`), because an unencrypted header is not authenticated. So in practice every pack a manifest covers is encrypted.

The hash is over the decoded pack bytes: header, release, encryption header and ciphertext. It does not change when a pack is converted between text and packed strokes.

## Two forms

| Form | Build output | What a device downloads | Size per device |
| --- | --- | --- | --- |
| List (`.spm`) | one file listing every pack | the whole list | grows by one entry per pack |
| Merkle (`.spp`) | a folder with one proof file per pack | only its own proof | grows by one hash (32, 48 or 64 bytes) each time the batch doubles |

Both forms use the same entries, the same signing keys and the same device checks. strokepack recognises the form from the file's first bytes, so the device passes either one as `--manifest`.

### List manifests

```text
"SPM" | format (hash suite) | flags | manifest version u64 BE | expires u64 BE
  | count u16 BE | count x entry | signature
entry = name length u8 | name | release u64 BE | hash of the pack (H)
flags: bit 0 = hybrid signature (Ed25519 64 + ML-DSA-65 3309 bytes);
       without it, Ed25519 only. bit 1 (with bit 0) = the ML-DSA half
       is ML-DSA-87 (4627 bytes); bit 1 alone = ML-DSA-87 only, no
       Ed25519 (4627 bytes). Only 0, 1, 2 and 3 are accepted.
```

The signature covers every byte before it. Entries are sorted by name.

The format byte is the hash suite: `1` SHA-256 (H = 32), `2` SHA-384 (H = 48) or `3` SHA-512 (H = 64). A manifest takes the suite of its packs (`pack --hash`), so every pack it lists must use the same one. A device refuses a pack whose suite is not its entry's, and with `--min-hash` or a trust root it refuses a manifest whose suite is too weak. See [hash suites](pack-format.md#hash-suites).

### Merkle manifests (RFC 6962)

In a fleet, each device usually installs one pack. With a list it still has to download every entry. The Merkle form signs only the root of a hash tree over the entries. Each device gets a small proof file holding the signed root, the signature, its own entry and the sibling hashes on the path to the root.

```text
root  = "SPR" | format (hash suite) | flags | manifest version u64 | expires u64
      | count u16 | Merkle root H                      (23 + H bytes, signed)
proof = "SPP" | format (same suite) | root | signature | index u16 | entry
      | depth u8 | depth x sibling hash H
```

The tree is the one from RFC 6962 (Certificate Transparency):

- leaf hash = hash(0x00 ‖ entry)
- node hash = hash(0x01 ‖ left ‖ right), with the suite's hash
- a tree of n > 1 leaves splits at k, the largest power of two below n.

The 0x00 and 0x01 prefixes stop a leaf from passing as an inner node. Siblings are listed from the leaf up. A tree of at most 1,024 entries is at most 10 levels deep, so a proof holds at most 10 sibling hashes.

With the list form, what a device downloads grows with every pack in the batch; with the Merkle form it grows by one hash each time the batch doubles, so the Merkle form is smaller once a batch holds more than a few packs. [The pack format](pack-format.md) gives the exact sizes. A device also never sees other devices' entries.

## Limits

| Limit | Value |
| --- | --- |
| Packs per manifest | 1 to 1,024 |
| Pack name | 1 to 64 bytes of `A-Z a-z 0-9 . _ - /`; must not start with `/` or `.`; no `..` or `//` |
| Largest list manifest | at most 145,002 bytes, signature included (1,024 entries, SHA-512, hybrid ML-DSA-87) |
| Merkle depth | at most 10 |
| Lifetime | at most 366 days from signing, and at most 366 days ahead of the device's time |
| Versions, expiry, releases | start at 1 (0 is refused) |

Names are labels the device asks for, not paths, but they follow path-safe rules anyway. A Merkle proof is written to `<folder>/<name>.spp`, and the name rules keep every proof inside the folder.

> Names may start with `-` under the format rules, but the command line reads such a name as an option and refuses it. Start names with a letter, digit or `_`.

## Building a manifest

On the build server:

```bash
# Encrypted packs with release numbers.
strokepack pack a.env a.spk --encrypt --release 7 --packed --key-file ./keys/app.key
strokepack pack b.env b.spk --encrypt --release 3 --packed --key-file ./keys/app.key

# A list manifest: one file.
strokepack manifest update.spm sensor/a.env=a.spk sensor/b.env=b.spk \
  --manifest-version 5 --expires-in 86400 --packed --sign-key ./keys/build.sign

# Or a Merkle manifest: proofs/sensor/a.env.spp and proofs/sensor/b.env.spp.
strokepack manifest proofs sensor/a.env=a.spk sensor/b.env=b.spk \
  --manifest-version 5 --expires-in 86400 --packed --merkle --sign-key ./keys/build.sign
```

The signing key can also come from the `STROKEPACK_SIGN_KEY` environment variable. The build server applies the same rules as the device: it refuses to sign a manifest a device would refuse (duplicate names, the same pack listed twice, a pack without a release, a lifetime over 366 days).

## Device state

A device must remember some facts between updates, or an attacker could replay an old manifest. strokepack keeps them in the **device state file** (`--state`, required with `--manifest`):

```text
"SPD" | format 2 | last manifest version u64 BE | time floor u64 BE (Unix s)
      | SHA-384 of everything before it (48)
```

- **Last manifest version.** The highest manifest version this device has accepted. Lower versions are refused.
- **Time floor.** The latest trusted time the device has seen. It stops a device whose clock was reset from accepting an expired manifest.

How the file behaves:

- A missing file means a fresh device (version 0, no floor).
- A damaged file (wrong length, wrong magic, checksum mismatch) is refused. It is never treated as a fresh device.
- Writes are atomic: a temporary file, then a rename. A crash leaves either the old state or the new one.
- A format-1 file (a SHA-256 checksum, 52 bytes) from an earlier build is still read, and the next update rewrites it as format 2.
- Both fields only go up.

> Without device binding, the checksum detects damage; it is not a secret MAC. Anyone who can write the device's storage can reset the state file, just as they could replace the strokepack binary. Protect it with filesystem permissions or protected storage, or use [device binding](device-binding.md): with `--device-key` the state file carries an HMAC-SHA-384 under the device's own key, and a monotonic counter refuses older copies.

The state holds **one** manifest version for the whole device. If several publishers (or several trust-root roles) sign manifests for one device, they share that counter. Give each device a single, increasing sequence of manifest versions.

## Rollback protection

A rollback attack puts back an old, genuine update that has a known bug. strokepack refuses it at two levels.

- **Manifest version.** The device refuses a manifest whose version is lower than the larger of the stored version and `--min-manifest-version`. The same version is accepted again, so a failed install can be retried.
- **Release.** Each entry lists the pack's release. The device checks that the release in the pack's authenticated header equals the listed one, and refuses a release lower than `--min-release`.

The state file stores the manifest version, not per-pack releases. On the manifest path, `--min-release` comes from the caller. If you need a per-pack floor, keep the last installed release yourself and pass it, or install with the A/B slot commands: the slot record keeps a release floor that rises at each commit and refuses any install below it.

The device stores the new manifest version **before** it writes the unpacked output. If the write fails, the same manifest is still accepted next time, but an older one never is.

## Freeze protection and the device's time

A freeze attack keeps serving an old, still-valid manifest so the device never learns about a newer one. Expiry bounds how long that can last.

- The build server signs at most 366 days of lifetime.
- The device refuses a manifest that has expired, and one that expires more than 366 days after its own time. A mis-signed "never expires" manifest fails closed.
- The device's time is the latest of its clock, the stored time floor and `--start-time`.
- A device whose time reads earlier than 2026-01-01 refuses every manifest. An unset clock (for example no real-time clock after power loss) can't judge expiry.

`--start-time` is for devices without a reliable clock. It takes Unix seconds, `YYYY-MM-DD` (midnight UTC) or `YYYY-MM-DDTHH:MM:SSZ`, from 2026-01-01 up to the year 10000. Time only moves forward, so a start time can expire a manifest but never revive one. After an accepted update, the floor is raised to the device's time.

## How a device verifies an update

```bash
strokepack unpack a.spk ./app/a.env \
  --manifest proofs/sensor/a.env.spp --name sensor/a.env \
  --state ./device.state --verify-key ./keys/build.pub --key-file ./keys/app.key
```

Use `--trust <trusted-root>` instead of `--verify-key` to check against a trust root (see [trust-roots.md](trust-roots.md)). strokepack runs these steps in order and stops at the first failure:

1. **Load the state.** Missing means fresh; damaged is refused.
2. **Fix the time.** The device's time is the latest of its clock, the time floor and `--start-time`.
3. **Read the manifest.** Oversized files are refused before any work, and so is a hash suite below `--min-hash` or the trust root's suite.
4. **Choose the keys.** With `--verify-key`, that one key. With `--trust`, the trusted root must be signed by its own threshold, unexpired and expire at most 3 years ahead; then the keys of every role that covers `--name` are candidates. No covering role means refusal.
5. **Check the signature first.** Nothing after the signed part is read until the signature verifies. A hybrid key accepts only a signature of its own ML-DSA level: it refuses an Ed25519-only manifest (no downgrade), an ML-DSA-87 key refuses an ML-DSA-65 manifest, an ML-DSA-65 key refuses an ML-DSA-87 one, and a pure ML-DSA-87 key accepts only pure ML-DSA-87 manifests. Each signature type has its own ML-DSA context string (`strokepack/manifest/v1`, `strokepack/merkle-root/v1`), so a pack or trust-root signature can't pass as a manifest signature.
6. **Parse strictly.** Exact counts, names in strictly ascending order, no repeated hash, no trailing bytes. For a Merkle proof: the index is in range, the proof has exactly the leaf's depth, and the entry and siblings rebuild the signed root exactly.
7. **Check expiry, lifetime and version** against the device's time and the stored minimum.
8. **Match the pack.** The name must be listed, the pack must use the manifest's hash suite and its hash must equal the entry's, its header release must equal the entry's release, and the release must be at least `--min-release`. This stops mix-and-match: a genuine pack listed under another name is refused.
9. **Check any pack signature.** If the pack also carries its own signature, it must verify under the same key.
10. **Decrypt and decompress.** AES-256-GCM authenticates the header and ciphertext.
11. **Save the state**, then **write the output** atomically.

With several candidate keys (step 4), only a signature that doesn't verify moves on to the next key. Any other failure, such as expiry or a bad version, ends the attempt.

Every failure has a fixed exit code; see [exit-codes.md](exit-codes.md). The most common ones here:

| Exit | Name | Typical cause |
| --- | --- | --- |
| 10 | `auth_failed` | malformed manifest, state or pack; decryption failed |
| 12 | `rollback_refused` | manifest version or release too old |
| 17 | `signature_failed` | bad signature, downgrade, name not listed, hash mismatch, no role covers the name |
| 18 | `manifest_expired` | expired manifest or trust root, lifetime too long, clock not set |

## What is proved

The manifest and Merkle checks are modelled in Lean 4. See [proofs.md](proofs.md).

- `formal/Formal/Manifest.lean`: entries and the state file round-trip and are canonical; a pack is accepted only under its listed name, hash and release (`authorize_sound`, and `authorize_genuine` with a collision-resistant hash); an accepted manifest was signed, unexpired, within the lifetime and not older than the stored version (`accept_sound`); accepted versions never go down (`accepted_versions_monotone`); a time floor never revives an expired manifest (`floor_never_revives`, `floor_bounded`).
- `formal/Formal/Merkle.lean` mirrors `merkle.rs` function by function. Every honest proof verifies (`verify_complete`). If node hashing has no collisions, a proof that rebuilds the root has an in-range index and the publisher's path (`verify_sound`). With collision-free leaf hashing too, the accepted entry is the one the publisher listed at that position (`proof_gives_listed_entry`).

Signatures are an input to these proofs, not something they prove. The hash is an abstract function, assumed collision-free only where a theorem says so. The Rust code is tested against the same cases, but the proofs are about the model, not the compiled program.

## See also

- [trust-roots.md](trust-roots.md): key rotation and roles that decide which keys may sign for a name.
- [security.md](security.md): the threat model and what manifests do not protect.
- [typescript-api.md](typescript-api.md): `manifest` and `unpackWithManifest` in the TypeScript wrapper.
