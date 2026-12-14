# strokepack on-disk formats

This page describes, byte by byte, every file strokepack reads or writes: the two stroke forms, packs (`.spk`), delta payloads, key files, signatures, list manifests (`.spm`), Merkle proofs (`.spp`), trust roots (`.spt`), the device state file, the A/B slot files and the counter file. It describes what the Rust implementation in `tools/strokepack/src` does. All integers are unsigned and big-endian. SHA-256, SHA-384 and SHA-512 are the FIPS 180-4 hash functions. For the commands that make these files, see the [CLI reference](cli.md). For the reasoning behind them, see [security](security.md), [manifests](manifests.md) and [trust roots](trust-roots.md).

## Layers

Every binary structure below (a pack, a manifest, a proof, a trust root) is written to disk as **strokes**, in one of two interchangeable forms. Reading a file therefore takes two steps:

1. Decode the strokes into bytes. This step is an encoding only and hides nothing.
2. Parse the bytes by their magic: `SPK` (pack), `SPM` (list manifest), `SPP` (Merkle proof) or `SPT` (trust root).

The device state file, the A/B slot files, the counter file and key files are the only files that are not stroke-encoded.

| Magic | Structure | Stroke-encoded |
|---|---|---|
| `SPK` | pack | yes |
| `SPD` | delta payload (inside a pack) | inside a pack |
| `SPM` | list manifest | yes |
| `SPR` | Merkle root block (inside a proof) | inside a proof |
| `SPP` | Merkle proof | yes |
| `SPT` | trust root | yes |
| `SPD` | device state | no (raw bytes) |
| `SPA` | A/B slot record | no (raw bytes) |
| `SPC` | counter file | no (raw bytes) |
| `STRK` | packed stroke form | is the encoding |

> The delta payload and the device state file both start with `SPD`. They never appear in the same place: a delta is only ever found inside a decrypted pack body, and a state file is only ever read through `--state`.

## Hash suites

Every hash strokepack writes into a pack, delta, manifest, Merkle proof or trust root comes from one **hash suite**. The suite is chosen when the file is made (`pack --hash`, or the `hash` line of a root spec) and is stored in the byte that holds the format version:

| Suite | Version byte | Hash length | PBKDF2 |
|---|---|---|---|
| `sha256` | `1` | 32 | PBKDF2-HMAC-SHA256 |
| `sha384` | `2` | 48 | PBKDF2-HMAC-SHA384 |
| `sha512` | `3` | 64 | PBKDF2-HMAC-SHA512 |

`sha384` is the default, for packs and for root specs without a `hash` line. A `sha256` file is byte-for-byte what earlier builds wrote; a reader accepts it only when asked to with `--min-hash sha256`, and never under a trust root of a stronger suite. Readers that predate the other suites refuse them as an unknown version, so a SHA-384 pack never reaches a device that would check it with the wrong hash. Trust roots use their own format numbers (see below).

Every reader rule that follows applies in every suite:

- A reader takes the suite from the version byte and refuses any other value.
- A reader has a minimum suite: `sha384`, unless `--min-hash` (`unpack`, `slot-install`) sets another, raised to a trust root's suite. It checks this before it verifies a signature or derives a key. Order: `sha256` < `sha384` < `sha512`.
- One manifest or Merkle tree uses one suite for itself and for every pack it lists. A delta uses the suite of the pack it travels in.
- In the layouts below, **H** is the hash length of the file's suite: 32, 48 or 64.

`formal/Formal/Hashes.lean` proves the suite encodings injective and the minimum-suite rules monotone (see [proofs](proofs.md)).

## Stroke forms

There are three strokes. Each one is a base-3 digit:

- `\` (back slash) is 0;
- `|` (bar) is 1;
- `/` (slash) is 2.

### Text form

Each byte becomes a **glyph** of six strokes: its value in base 3, most significant digit first (3^6 = 729 ≥ 256). Glyphs are separated by one space. There is no space or newline at the end. An empty input gives an empty file.

For example, `S` (83 = 0·243 + 1·81 + 0·27 + 0·9 + 0·3 + 2) becomes `\|\\\/`. Byte 255 becomes `|\\||\`.

Decoding is strict about strokes and lenient about layout:

- Space, `\n`, `\r` and `\t` are ignored anywhere, so the text may be re-wrapped freely.
- Any other byte is an error.
- The stroke count must be a multiple of 6.
- A glyph whose value is above 255 is an error.

The text form takes 7 characters per byte, less one.

### Packed form

The same stroke sequence, stored five strokes per byte:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `STRK` |
| 4 | 1 | version, `1` |
| 5 | 8 | stroke count (u64) = 6 × the number of decoded bytes |
| 13 | ⌈count / 5⌉ | packed strokes |

Each packed byte is `s0·81 + s1·27 + s2·9 + s3·3 + s4`, first stroke most significant, so every byte is below 243. A short last group is padded with `\` (0). The file size is `13 + ⌈6n / 5⌉` for `n` decoded bytes, about 5.8 times smaller than the text form.

Decoding is strict, so each byte string has exactly one packed form. All of these fail:

- a byte of 243 or more;
- a non-zero padding stroke;
- a count that is not a multiple of 6;
- a glyph above 255;
- a body that is a byte too short or too long.

A file is in packed form if it starts with `STRK`. A text file can't start with it, because text holds only strokes and whitespace. Converting between the forms (`strokepack convert`) never changes the decoded bytes, so MACs, signatures and manifest hashes stay valid.

## Pack (`.spk`)

The decoded bytes of a pack:

```text
"SPK" | version (hash suite) | flags | [release u64] | [encryption header] | payload | [signature]
```

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPK` |
| 3 | 1 | format version: the hash suite, `1`, `2` or `3` |
| 4 | 1 | flags |
| 5 | 8 | release number (u64, not 0). Present only if flag bit 4 is set. |
| next | 4 + 16 + 12 or 12 | encryption header. Present only if flag bit 1 is set. |
| next | rest | payload |
| end − S | S | signature. Present only if flag bit 5 is set. S is 64, 3,373, 4,691 or 4,627 (see below). |

### Flags

| Bit | Value | Name | Meaning |
|---|---|---|---|
| 0 | `0x01` | compressed | The body is a gzip stream (level 9). |
| 1 | `0x02` | encrypted | An encryption header follows; the payload is AES-256-GCM ciphertext. |
| 2 | `0x04` | delta | The body is a delta against a base pack's content (see below). |
| 3 | `0x08` | keyed | Encrypted with a key file, not a passphrase. Requires bit 1. |
| 4 | `0x10` | released | An 8-byte release number follows the flags. |
| 5 | `0x20` | signed | A signature follows the payload. |
| 6 | `0x40` | hybrid | The signature is Ed25519 + ML-DSA, not Ed25519 alone. Requires bit 5. |
| 7 | `0x80` | ml-dsa-87 | The ML-DSA part is ML-DSA-87, not ML-DSA-65. With bit 6: hybrid ML-DSA-87. Without bit 6: ML-DSA-87 alone (pure). Requires bit 5. |

A reader refuses:

- an unknown version, or a suite below the minimum it was asked for;
- `keyed` without `encrypted`, or `hybrid` or `ml-dsa-87` without `signed`;
- a release number of 0;
- data that is too short for the fields its flags announce.

Of the eight settings of bits 5 to 7, exactly five are valid: unsigned (none set), Ed25519 (bit 5), hybrid ML-DSA-65 (bits 5 and 6), hybrid ML-DSA-87 (bits 5, 6 and 7) and pure ML-DSA-87 (bits 5 and 7). `formal/Formal/Schemes.lean` proves that the reader accepts only these and reads each as its own scheme.

The CLI writes `released` only together with `encrypted`. A pack with none of bits 2 to 7 set is byte-for-byte what earlier builds wrote. Readers that predate bit 7 refuse packs that set it, and readers that predate pure ML-DSA-87 refuse bits 5 and 7 without bit 6, so an ML-DSA-87 pack never reaches a device that can't check it.

### Encryption header

| Secret | Layout | Size |
|---|---|---|
| Passphrase | PBKDF2 iterations (u32), then salt (16 random bytes), then IV (12 random bytes) | 32 |
| Key file (bit 3) | IV (12 random bytes) | 12 |

- **Passphrase key:** PBKDF2-HMAC with the pack's suite hash (SHA-256, SHA-384 or SHA-512) over the passphrase's UTF-8 bytes with the salt, 32-byte output. strokepack writes 600,000 iterations. A reader refuses fewer than 600,000 or more than 5,000,000, so a crafted pack can neither weaken the key nor hang the reader. Passphrases must be 12 to 1,024 characters and not only whitespace.
- **Key-file key:** the 32 bytes from the key file, used directly, in every suite. A random key needs no slow derivation.

### Payload and AEAD

The **body** is the input file, or the delta if bit 2 is set. If bit 0 is set, the body is gzip-compressed.

- **Unencrypted:** the payload is the body.
- **Encrypted:** the payload is AES-256-GCM(key, IV, plaintext = body, associated data = every byte before the payload), with the 16-byte tag appended.

The associated data is the magic, version, flags, release and encryption header. Changing any of them (for example clearing the `signed` flag, or editing the release) makes decryption fail. A wrong key and a tampered pack give the same error (exit 10), on purpose.

On decompression, the output is capped at 64 MiB no matter what the gzip stream claims, and any byte after the end of the gzip stream is refused.

> In an unencrypted pack nothing authenticates the header. That is why `--release` needs `--encrypt`, why `--min-release` refuses unencrypted packs, and why unpacking refuses a pack that claims to be plain when a secret was given.

### Signature

If bit 5 is set, the signature covers **every byte before it**: header, flags, release, encryption header and payload (the ciphertext, if encrypted). It is checked first, before any decryption.

| Scheme | Bytes | Layout |
|---|---|---|
| Ed25519 | 64 | Ed25519 signature |
| Hybrid (bit 6) | 3,373 | Ed25519 signature (64), then ML-DSA-65 signature (3,309) |
| Hybrid ML-DSA-87 (bits 6 and 7) | 4,691 | Ed25519 signature (64), then ML-DSA-87 signature (4,627) |
| Pure ML-DSA-87 (bit 7, not bit 6) | 4,627 | ML-DSA-87 signature (4,627) |

The flags are inside the signed bytes, so clearing bit 6 to strip the post-quantum half, setting or clearing it to switch between hybrid and pure, or changing bit 7 to claim the other level, breaks every signature over them. Every scheme has a different signature length.

## Signatures in general

The same rules apply to packs, manifests, Merkle roots and trust roots.

- **Ed25519** signs the message directly, with no context. Verification is strict: non-canonical signatures are refused, and so are weak (small-order) public keys. Each signed structure starts with its own magic (`SPK`, `SPM`, `SPR`, `SPT`), so a signature for one kind can never pass as another.
- **ML-DSA-65 or ML-DSA-87** (FIPS 204; in a pure ML-DSA-87 signature, the only part), as the key says, signs with hedged (randomized) signing and a context string for each purpose:

| Purpose | ML-DSA context |
|---|---|
| Pack | `strokepack/pack/v1` |
| List manifest | `strokepack/manifest/v1` |
| Merkle root | `strokepack/merkle-root/v1` |
| Trust root | `strokepack/root/v1` |

- **Hybrid verification** needs both signatures to be valid, and the signature's ML-DSA level must be the verify key's. A hybrid verify key refuses an Ed25519-only signature (no downgrade); an ML-DSA-87 key refuses an ML-DSA-65 signature, and an ML-DSA-65 key refuses an ML-DSA-87 signature, whose ML-DSA half it can't check. An Ed25519-only verify key checks only the Ed25519 half of a hybrid signature of either level, and refuses a pure ML-DSA-87 signature, which has no Ed25519 part. A pure ML-DSA-87 verify key accepts only a pure ML-DSA-87 signature. `formal/Formal/Schemes.lean` proves these rules (`accepts_iff`).

## Key files

Key files are text, not strokes.

**Encryption key** (`keygen`): exactly 64 hex characters, optionally followed by `\n` or `\r\n`. Written in lowercase with `\n`. An all-zero key is refused. Up to 128 bytes are read.

**Ed25519-only signing or verify key** (`sign-keygen --classic`): the same layout. The private file holds the 32-byte seed; the public file holds the 32-byte public key.

**Hybrid keys** (`sign-keygen`, or `sign-keygen --ml-dsa-87`): three lines, each ending in LF or CRLF (the last may have no line ending). The third line's label names the ML-DSA level:

```text
strokepack sign-key v1
ed25519 <64 hex: Ed25519 seed>
ml-dsa-65 <64 hex: FIPS 204 KeyGen seed>
```

```text
strokepack verify-key v1
ed25519 <64 hex: Ed25519 public key>
ml-dsa-65 <3904 hex: ML-DSA-65 public key, 1952 bytes>
```

With `--ml-dsa-87` the third lines are `ml-dsa-87 <64 hex: FIPS 204 KeyGen seed>` and `ml-dsa-87 <5184 hex: ML-DSA-87 public key, 2592 bytes>`.

**Pure ML-DSA-87 keys** (`sign-keygen --pure-ml-dsa-87`): two lines under their own header, with no Ed25519 line. The separate header means a hybrid file that lost its Ed25519 line is refused, never read as a pure key.

```text
strokepack pq-sign-key v1
ml-dsa-87 <64 hex: FIPS 204 KeyGen seed>
```

```text
strokepack pq-verify-key v1
ml-dsa-87 <5184 hex: ML-DSA-87 public key, 2592 bytes>
```

Fields of the wrong length, non-hex characters and all-zero fields are refused. Up to 8,192 bytes are read.

## Delta payload

With `--base`, the body of a pack is a delta that rebuilds the new file from the **content** of a full base pack (the file stored in it, not its pack bytes). The base must itself be a full pack, never a delta, so there are no chains. The delta is then compressed, encrypted and signed like any other body.

```text
"SPD" | version (hash suite) | hash(base) H | hash(output) H | output length u64 | ops
op = 0x00 COPY  start u32 | count u32        (whole lines of the base)
   | 0x01 ADD   length u32 | bytes
```

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPD` |
| 3 | 1 | version: the hash suite, which must be the pack's |
| 4 | H | hash of the base content |
| 4 + H | H | hash of the rebuilt output |
| 4 + 2H | 8 | output length (u64) |
| 12 + 2H | rest | operations |

Lines are split after each `\n`; the last line may have no `\n`. COPY copies `count` whole lines of the base, starting at line `start`. ADD inserts literal bytes.

Applying a delta treats it as hostile, even after decryption. strokepack refuses:

- a delta whose suite is not its pack's;
- a base whose hash doesn't match (exit 13);
- a COPY outside the base, or with a count of 0;
- an ADD of length 0;
- an unknown operation;
- output that would exceed the declared length, or a declared length above 64 MiB;
- output shorter than declared, or output whose hash doesn't match.

## List manifest (`.spm`)

One signature for a batch of packs. See [manifests](manifests.md).

```text
"SPM" | version (hash suite) | flags | manifest version u64 | expires u64 | count u16
      | count × entry | signature
entry = name length u8 | name | release u64 | hash of the pack H
```

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPM` |
| 3 | 1 | format version: the hash suite, `1`, `2` or `3` |
| 4 | 1 | flags: `0` Ed25519, `1` hybrid ML-DSA-65, `3` hybrid ML-DSA-87, `2` pure ML-DSA-87 (bit 0 = Ed25519 + ML-DSA, bit 1 = ML-DSA-87); every other value is refused |
| 5 | 8 | manifest version (from 1) |
| 13 | 8 | expiry, Unix seconds UTC (from 1) |
| 21 | 2 | entry count, 1 to 1,024 |
| 23 | … | entries |
| end − S | S | signature over every byte before it: 64 (Ed25519), 3,373 (hybrid ML-DSA-65), 4,691 (hybrid ML-DSA-87) or 4,627 (pure ML-DSA-87) bytes, as the flags say |

Each entry:

| Size | Field |
|---|---|
| 1 | name length, 1 to 64 |
| n | name: `A-Z a-z 0-9 . _ - /`, not starting with `/` or `.`, no `..` or `//` |
| 8 | the pack's release number (from 1) |
| H | hash of the pack's decoded bytes, in the manifest's suite |

The pack hash covers the whole decoded pack: header, release, ciphertext and any signature of its own. It is the same for the text and packed forms. Every pack a manifest lists must use the manifest's suite: `strokepack manifest` refuses to mix them, and a device refuses a pack whose suite is not its entry's.

Parsing is strict and canonical:

- entries are in strictly ascending byte order of name, so there are no duplicate names;
- no hash appears twice;
- no byte may follow the last entry;
- the whole manifest is at most 145,002 bytes (1,024 entries with 64-byte names, SHA-512 and a hybrid ML-DSA-87 signature).

The signature is verified before the body is parsed.

## Merkle manifest: root block and proof (`.spp`)

A Merkle manifest signs only the root of a hash tree over the entries. Each device gets a proof file with the signed root, its own entry and the sibling hashes.

The **root block** is 23 + H bytes: 55, 71 or 87. It is the signed message.

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPR` |
| 3 | 1 | version: the hash suite, `1`, `2` or `3` |
| 4 | 1 | flags: the scheme, as in a list manifest: `0` Ed25519, `1` hybrid ML-DSA-65, `3` hybrid ML-DSA-87, `2` pure ML-DSA-87; every other value is refused |
| 5 | 8 | manifest version |
| 13 | 8 | expiry, Unix seconds |
| 21 | 2 | entry count, 1 to 1,024 |
| 23 | H | Merkle tree root |

The **proof file**:

| Size | Field |
|---|---|
| 3 | magic `SPP` |
| 1 | version: the hash suite, equal to the root block's |
| 23 + H | root block |
| 64, 3,373, 4,691 or 4,627 | signature over the root block, of the scheme its flags name |
| 2 | this entry's index (u16) |
| 9 + n + H | the entry, encoded as in a list manifest (n = name length) |
| 1 | depth: number of siblings, at most 10 |
| depth × H | sibling hashes, from the leaf up |

The tree follows RFC 6962 (Certificate Transparency):

- leaf = hash(`0x00` ‖ entry);
- node = hash(`0x01` ‖ left ‖ right), with the suite's hash;
- a tree of n > 1 leaves splits at k, the largest power of two below n;
- leaves are the entries in ascending name order.

A reader verifies the root block's signature before it reads anything after it. The path must then rebuild the signed root exactly, with exactly as many siblings as the leaf's depth. No trailing bytes are allowed. The entry, expiry, lifetime and version rules are the same as for a list manifest.

## Trust root (`.spt`)

A signed list of the keys a device trusts and what each key may sign. See [trust roots](trust-roots.md).

```text
"SPT" | format 1, 2, 3 or 4 | root version u64 | expires u64
  | key count u8 (1-16) | keys: [level u8] public key
      (hybrid: Ed25519 32 | ML-DSA-65 1952, or ML-DSA-87 2592;
       pure: ML-DSA-87 2592)
  | threshold u8 | root key count u8 | root key indices u8 (ascending)
  | role count u8 (0-16) | roles, ascending by name:
      name length u8 | name | key count u8 | key indices u8 (ascending)
      | prefix count u8 (1-16) | prefixes: length u8 | prefix
  | signature count u8 (0-32) | signatures, ascending by key id:
      key id H | [level u8] | signature (3373, 4691, or pure 4627)
```

**Format 1** has no level bytes: every key and signature is ML-DSA-65. A SHA-256 root whose keys are all hybrid ML-DSA-65 is always written in format 1. **Format 2** is written for a SHA-256 root when any key is ML-DSA-87, hybrid or pure: each key and each signature then starts with a level byte, `65` or `87` (hybrid) or `187` (pure ML-DSA-87), which sets its length. Format 2 can mix levels, so the ML-DSA-65 root keys of the current root can sign a new root that moves the fleet to ML-DSA-87 keys. A format-1 root can't hold an ML-DSA-87 signature. A format-2 file whose keys are all ML-DSA-65 is not canonical and is refused.

**Formats 3 and 4** have the layout of format 2, with key ids of SHA-384 (format 3) or SHA-512 (format 4) instead of SHA-256. Format 3 is written when the root spec has a `hash sha384` line or no `hash` line, format 4 when it has `hash sha512`; both always carry level bytes, so they can hold pure ML-DSA-87 keys too. The root's suite is a minimum for everything verified under it: with a format-3 root, a device refuses a SHA-256 pack or manifest. A new root may keep or raise its predecessor's suite, never lower it.

| Format | Key id | Level bytes |
|---|---|---|
| 1 | SHA-256 | no (ML-DSA-65 only) |
| 2 | SHA-256 | yes |
| 3 | SHA-384 | yes |
| 4 | SHA-512 | yes |

| Field | Size | Rules |
|---|---|---|
| magic | 3 | `SPT` |
| format version | 1 | `1` to `4` (see above) |
| root version | 8 | from 1 |
| expires | 8 | Unix seconds, from 1 |
| key count | 1 | 1 to 16 |
| keys | count × 1,984 (format 1), or per key 1 + 1,984, 1 + 2,624 or 1 + 2,592 (formats 2 to 4) | raw public keys. Hybrid (level byte `65` or `87`): Ed25519 (32) then ML-DSA-65 (1,952) or ML-DSA-87 (2,592). Pure (level byte `187`, format 2 or later): the ML-DSA-87 key (2,592) alone. Distinct. |
| threshold | 1 | 1 to the number of root keys |
| root key count, indices | 1 + n | 1 to 16 indices into the key list, strictly ascending |
| role count | 1 | 0 to 16 |
| roles | … | strictly ascending by name. Each has: a name (as a pack name); 1 to 16 key indices, ascending, none of them a root key; and 1 to 16 prefixes, each a valid pack name. |
| signature count | 1 | 0 to 32 |
| signatures | count × 3,405 (format 1), or per signature H + 1 + 3,373, H + 1 + 4,691 or H + 1 + 4,627 (formats 2 to 4) | key id (the format's hash of the raw public key), then the level byte (formats 2 to 4), then the signature: hybrid ML-DSA-65 (3,373), hybrid ML-DSA-87 (4,691) or pure ML-DSA-87 (4,627, level byte `187`). Strictly ascending by key id. A signature counts only if its level is its key's. |

Every listed key must be used by the root role or by some role.

The signatures cover every byte before the signature count, with ML-DSA context `strokepack/root/v1`. Parsing re-encodes the root and refuses any file that is not in this canonical form, or that has bytes after the last signature.

How the signatures are checked:

- Signatures by keys the check doesn't use are ignored.
- A signature by a key the check does use must verify, or the whole root is refused.
- A root is valid on its own when `threshold` of its own root keys signed it.
- Root N+1 may replace root N only if its version is exactly N+1, its hash suite is at least root N's, `threshold` of root N's root keys signed it, and `threshold` of its own root keys signed it.
- When `unpack --trust` uses a root, the root must also be unexpired, expire at most 94,867,200 seconds after the device's time, and the device clock must be set.

A role prefix ending in `/` covers every longer name that starts with it. Any other prefix covers only the identical name.

## Device state file

The state a device keeps between manifest updates. It is raw bytes, not strokes. Without a device key it is format 2, exactly 68 bytes long. With a device key (`--device-key`, `STROKEPACK_DEVICE_KEY` or `--device-key-helper`) it is sealed format 3, exactly 77 bytes long. See [device binding](device-binding.md).

### Format 2 (no device key)

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPD` |
| 3 | 1 | format version, `2` |
| 4 | 8 | highest manifest version accepted |
| 12 | 8 | time floor, Unix seconds: the latest trusted time seen |
| 20 | 48 | SHA-384 of bytes 0 to 19 |

- A missing file means a fresh device, with both fields 0.
- A format-1 file (52 bytes, a SHA-256 checksum) from an earlier build is still read, and is rewritten as format 2 at the next update.
- A file with the wrong length, magic, version or checksum is refused (exit 10). It is never treated as a fresh device.
- The checksum detects damage only. It is not a secret MAC: anyone who can write the device's storage can reset it. A sealed (format 3) file closes this.

### Format 3 (sealed)

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPD` |
| 3 | 1 | format version, `3` |
| 4 | 8 | generation |
| 12 | 8 | highest manifest version accepted |
| 20 | 8 | time floor, Unix seconds |
| 28 | 1 | profile: `0` dev, `1` keyfile, `2` hardware |
| 29 | 48 | HMAC-SHA-384 of bytes 0 to 28 |

The MAC key depends on the device key:

| Device key | Tag |
|---|---|
| Key file (`--device-key`, `STROKEPACK_DEVICE_KEY`) | HMAC-SHA-384 of bytes 0 to 28, keyed with HKDF-SHA-384 (RFC 5869, one 48-byte block): salt `strokepack/state/v3`, input the 32-byte device key, info `device state mac` |
| Key helper (`--device-key-helper`) | the helper's HMAC-SHA-384, under its hardware key, of `strokepack/device-mac/v1` ‖ `0x00` ‖ `state` ‖ `0x00` ‖ bytes 0 to 28 |

- The MAC is checked in constant time before any field is read. A file with the wrong length, magic, version or MAC, or an unknown profile byte, is refused (exit 10).
- With a device key, a format-1 or format-2 file is refused until `strokepack seal` converts it. Without one, a sealed file is refused. Neither is ever read as the other.
- Every save raises `generation` by one. With a counter, a file whose generation is below the `state` counter is refused as an older copy (exit 12). See [counter file](#counter-file).
- A missing file means a fresh device at generation 0, so with a counter above 0 it is refused.
- A run must meet the stricter of its declared profile and the file's. A save writes that profile, so it never goes down.

### Both formats

- The manifest version and the time floor only ever increase.
- The file is written to a temporary file, flushed, and then renamed, so a crash leaves either the old state or the new one.

## Slot files

The slots folder (`--slots`) holds:

| File | Contents |
|---|---|
| `a/pack.bin`, `b/pack.bin` | a verified pack, decoded from strokes and still encrypted, byte for byte as received |
| `slots.record` | the slot record below |
| `slots.lock` | held while a slot command runs; a second command on the same folder at the same time is refused |

A slot holds only a full key-file pack, never a delta and never plaintext. Every start re-checks it against the record: the SHA-384 of `pack.bin`, AES-GCM with the key, the release in its header (the record's, and at least the floor) and the SHA-384 of the plaintext.

### Slot record

Raw bytes, exactly 299 long.

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPA` |
| 3 | 1 | format version, `1` |
| 4 | 8 | generation |
| 12 | 1 | committed slot: `0` none, `1` A, `2` B |
| 13 | 8 | floor: the committed slot's release |
| 21 | 1 | trial slot: `0` none, `1` A, `2` B |
| 22 | 1 | trial starts left |
| 23 | 1 | trial starts used |
| 24 | 113 | slot A |
| 137 | 113 | slot B |
| 250 | 1 | profile: `0` dev, `1` keyfile, `2` hardware |
| 251 | 48 | MAC of bytes 0 to 250 |

Each slot:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | status: `0` empty, `1` installed, `2` failed |
| 1 | 8 | release |
| 9 | 8 | manifest version it was installed under |
| 17 | 48 | SHA-384 of `pack.bin` |
| 65 | 48 | SHA-384 of the unpacked data |

The MAC is HMAC-SHA-384. Its key is derived with HKDF-SHA-384 (RFC 5869, one 48-byte block) from the 32-byte pack key, so a record can't be written without the key:

| Device key | Tag |
|---|---|
| none | HMAC-SHA-384 keyed with HKDF-SHA-384: salt `strokepack/slots/v1`, input the pack key, info `slot record mac` |
| key file | the same, with input the pack key ‖ the device key (64 bytes) and info `slot record mac, device bound` |
| key helper | the helper's HMAC-SHA-384, under its hardware key, of `strokepack/device-mac/v1` ‖ `0x00` ‖ `slots` ‖ `0x00` ‖ T, where T is the HMAC-SHA-384 of bytes 0 to 250 keyed with HKDF-SHA-384: salt `strokepack/slots/v1`, input the pack key, info `slot record mac, hardware bound` |

A reader checks the length, then the MAC in constant time, then the magic and format. It then refuses (exit 10):

- a slot byte or status other than those above, or an unknown profile byte;
- starts left or used without a trial;
- an empty slot with any non-zero field, or a non-empty slot with release 0;
- a floor without a committed slot;
- a committed slot that is not installed, or whose release is not the floor;
- a trial in the committed slot, in a slot that is not installed, below the floor, or whose starts left plus starts used are not 1 to 10.

Other rules:

- A missing record with no pack in either slot is a fresh device (generation 0). A missing record next to a slot that holds a pack is refused, so deleting the record can't reset the floor.
- On a device with a device key, a record that verifies only under the key without the device key is refused until `strokepack seal` converts it.
- Install, start, commit, abort, and a `seal` that rewrites the record, each raise `generation`; it never goes down. With a counter, a record whose generation is below the `slots` counter is refused as an older copy (exit 12).
- The floor moves only at commit, and only up. An install never writes the committed slot.
- A run must meet the stricter of its declared profile and the record's. A save writes that profile.
- The record and the packs are written to a temporary file, flushed, and renamed.

`formal/Formal/Slots.lean` proves the install, start, commit and abort rules, and the counter rules below (see [proofs](proofs.md)).

## Counter file

`--counter <file>` keeps two monotonic counters, one for the slot record and one for the device state file. Raw bytes, exactly 68 long.

| Offset | Size | Field |
|---|---|---|
| 0 | 3 | magic `SPC` |
| 3 | 1 | format version, `1` |
| 4 | 8 | `slots` counter |
| 12 | 8 | `state` counter |
| 20 | 48 | MAC of bytes 0 to 19 |

| Device key | Tag |
|---|---|
| key file | HMAC-SHA-384 of bytes 0 to 19, keyed with HKDF-SHA-384: salt `strokepack/counter/v1`, input the 32-byte device key, info `counter file mac` |
| key helper | the helper's HMAC-SHA-384, under its hardware key, of `strokepack/device-mac/v1` ‖ `0x00` ‖ `counter` ‖ `0x00` ‖ bytes 0 to 19 |

- A counter needs a device key. `--counter` without one is refused (exit 11).
- Only `strokepack seal` creates the file, with both counters 0. A missing file is refused (exit 12), so deleting it can't reset the counters.
- A file with the wrong length, MAC, magic or format is refused (exit 10). The MAC is checked before the magic and format.
- After the slot record or the state file is saved at generation g, its counter is raised to g. A counter never goes down.
- A file whose generation is below its counter is refused (exit 12). The file is written before the counter, so power loss in between leaves the file one generation ahead, which is accepted.
- A counter file on the same storage as the files it protects can be copied back with them. It is accepted only under the `dev` profile; `keyfile` and `hardware` need `--counter-helper`, a counter kept in hardware with the same two counters and no file of its own.

## Release counter

The release number is a u64 from 1, stored at offset 5 of an encrypted pack and authenticated as AEAD associated data. It is how a device refuses rollback:

- `unpack --min-release <n>` refuses releases below `n`, and refuses unencrypted packs outright.
- A manifest entry records the pack's release. When a device installs through a manifest, the pack's header release must equal the entry's release (it is also implied by the hash), and the entry's release must be at least `--min-release`.
- Manifests have their own counter, the manifest version. The device state file stores it, and the device refuses a lower one.
