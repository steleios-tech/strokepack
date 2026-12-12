# How the stroke system stores and runs a program: measured

Measured on 2026-12-11.

> **Note:** these results come from a private benchmark harness (with the `tools/procstat` process meter) and a private demo program ("the survey program"); neither is part of the public release, so the figures are reported here but cannot be re-run from this repository. The pack sizes follow from the formats in [the pack format](pack-format.md) and can be checked with `strokepack bench`.
Each figure is the median of 9 runs after one warm-up run.

- **Machine:** 11th Gen Intel(R) Core(TM) i7-11700T @ 1.40GHz, 16 logical cores, 65201.50 MiB RAM, win32 10.0.26300, Bun 1.4.4.
- **Workloads:**
  - the survey program: 174 files, 1.65 MiB, bundled into 1.66 MiB;
  - one small config file of 4.5 KiB, about what an IoT device receives.
- **How it is measured:** each command runs inside a Windows job object
  (`tools/procstat`).
  - CPU is user plus kernel time, across the process and every child it
    starts.
  - Peak memory is the job's highest committed memory, which includes the
    runtime itself.
  - CPU time on Windows advances in ticks of about 15.6 ms, so CPU figures
    are averages, not medians. Below about 30 ms, read them as rough.
  - I/O written counts files and pipes. In memory, the decrypted program
    still crosses one pipe, from strokepack into the runtime, but it is
    never written to disk.
- **Correctness:** every unpack was checked byte-identical to its input.

## 1. Pack options: survey program

| Option                                               | Stored    | vs input | Pack time | Pack CPU | Pack peak mem | Unpack time | Unpack CPU | Unpack peak mem |
| ---------------------------------------------------- | --------- | -------- | --------- | -------- | ------------- | ----------- | ---------- | --------------- |
| text strokes, no gzip                                | 11.63 MiB | 7.00×    | 27 ms     | 19 ms    | 18.79 MiB     | 59 ms       | 57 ms      | 5.55 MiB        |
| text strokes + gzip                                  | 4.16 MiB  | 2.50×    | 99 ms     | 94 ms    | 8.67 MiB      | 41 ms       | 33 ms      | 6.55 MiB        |
| packed strokes + gzip                                | 730.0 KiB | 0.43×    | 97 ms     | 102 ms   | 5.64 MiB      | 29 ms       | 19 ms      | 6.18 MiB        |
| packed + gzip + encrypted (key file)                 | 730.0 KiB | 0.43×    | 100 ms    | 90 ms    | 6.25 MiB      | 29 ms       | 17 ms      | 6.20 MiB        |
| … + Ed25519 signature                                | 730.1 KiB | 0.43×    | 100 ms    | 94 ms    | 6.95 MiB      | 33 ms       | 26 ms      | 6.18 MiB        |
| … + hybrid Ed25519 + ML-DSA-65 (current default)     | 734.0 KiB | 0.43×    | 105 ms    | 101 ms   | 7.23 MiB      | 30 ms       | 26 ms      | 6.24 MiB        |
| text strokes, encrypted, hybrid (previous default)   | 4.18 MiB  | 2.52×    | 107 ms    | 99 ms    | 10.74 MiB     | 48 ms       | 42 ms      | 6.56 MiB        |
| packed, no gzip, encrypted, hybrid                   | 2.00 MiB  | 1.20×    | 39 ms     | 33 ms    | 12.79 MiB     | 40 ms       | 38 ms      | 5.96 MiB        |
| packed, encrypted with a passphrase (PBKDF2), hybrid | 734.0 KiB | 0.43×    | 178 ms    | 172 ms   | 7.23 MiB      | 103 ms      | 104 ms     | 6.24 MiB        |

## 2. Pack options: small config file

| Option                                               | Stored   | vs input | Pack time | Pack CPU | Pack peak mem | Unpack time | Unpack CPU | Unpack peak mem |
| ---------------------------------------------------- | -------- | -------- | --------- | -------- | ------------- | ----------- | ---------- | --------------- |
| text strokes, no gzip                                | 31.6 KiB | 7.01×    | 13 ms     | 3.5 ms   | 936.0 KiB     | 12 ms       | 3.5 ms     | 952.0 KiB       |
| text strokes + gzip                                  | 10.1 KiB | 2.24×    | 13 ms     | 0.0 ms   | 1.26 MiB      | 11 ms       | 16 ms      | 956.0 KiB       |
| packed strokes + gzip                                | 1.7 KiB  | 0.39×    | 12 ms     | 5.2 ms   | 1.25 MiB      | 12 ms       | 8.7 ms     | 976.0 KiB       |
| packed + gzip + encrypted (key file)                 | 1.8 KiB  | 0.39×    | 12 ms     | 5.2 ms   | 1.23 MiB      | 11 ms       | 6.9 ms     | 980.0 KiB       |
| … + Ed25519 signature                                | 1.9 KiB  | 0.41×    | 13 ms     | 12 ms    | 1.23 MiB      | 12 ms       | 12 ms      | 972.0 KiB       |
| … + hybrid Ed25519 + ML-DSA-65 (current default)     | 5.7 KiB  | 1.27×    | 15 ms     | 5.2 ms   | 1.46 MiB      | 12 ms       | 12 ms      | 980.0 KiB       |
| text strokes, encrypted, hybrid (previous default)   | 33.3 KiB | 7.40×    | 15 ms     | 10 ms    | 1.46 MiB      | 12 ms       | 12 ms      | 1012.0 KiB      |
| packed, no gzip, encrypted, hybrid                   | 9.4 KiB  | 2.09×    | 13 ms     | 8.7 ms   | 1.26 MiB      | 12 ms       | 19 ms      | 964.0 KiB       |
| packed, encrypted with a passphrase (PBKDF2), hybrid | 5.8 KiB  | 1.28×    | 92 ms     | 78 ms    | 1.46 MiB      | 93 ms       | 89 ms      | 984.0 KiB       |

## 3. Delta update

This sends one changed file of the survey program as a delta against the full
pack (packed, encrypted, hybrid-signed).

|                                            |                                              |
| ------------------------------------------ | -------------------------------------------- |
| Delta size                                 | 4.3 KiB (0.58% of the full pack's 734.0 KiB) |
| Pack: time / CPU / peak memory             | 41 ms / 33 ms / 10.35 MiB                    |
| Unpack with base: time / CPU / peak memory | 35 ms / 28 ms / 6.24 MiB                     |

## 4. Batched updates: one manifest for many small packs

For the small config file, the hybrid signature (3,373 bytes: Ed25519 64 +
ML-DSA-65 3,309) is larger than the compressed, encrypted file it protects.
An **update manifest** signs a whole batch once instead. It lists, for each
pack, a name (what the device installs), the release number and the
hash of the pack's bytes (SHA-256 by default); the packs themselves carry
no signature. So each extra pack costs one 41-byte entry plus its name
(73 bytes with SHA-512), instead of 3,373 bytes of signature.

The manifest layout (entries sorted by name; the signature covers every
byte before it):

    "SPM" | version (hash suite) | flags (bit 0 = hybrid) | manifest version u64 BE
      | expiry u64 BE (Unix seconds) | count u16 BE | entries | signature
    entry = name length u8 | name (1-64 bytes of A-Z a-z 0-9 . _ - /)
      | release u64 BE | hash of the pack (32, 48 or 64 bytes)

- **Build server:** `strokepack manifest <out> <name>=<pack>... --manifest-version <n> --expires-in <seconds>`
  (signing key as for `pack`; each pack must have a release number).
- **Device:** `strokepack unpack <pack> <out> --manifest <m> --name <name> --state <device-state> [--start-time <unix|YYYY-MM-DD>] [--min-manifest-version <n>] [--min-release <n>]`
  (a verify key is required).

| Authentication                 | Pack stored | Manifest stored | Per update (amortised) | vs per-pack hybrid | Unpack time | Unpack CPU | Verify (in strokepack) |
| ------------------------------ | ----------- | --------------- | ---------------------- | ------------------ | ----------- | ---------- | ---------------------- |
| hybrid signature on every pack | 5.7 KiB     | none            | 5.7 KiB                | 1.00×              | 13 ms       | 12 ms      | 0.20 ms                |
| hybrid manifest, batch of 1    | 1.8 KiB     | 4.1 KiB         | 5.8 KiB                | 1.02×              | 13 ms       | 10 ms      | 0.52 ms                |
| hybrid manifest, batch of 10   | 1.8 KiB     | 4.6 KiB         | 2.2 KiB                | 0.39×              | 13 ms       | 5.2 ms     | 0.49 ms                |
| hybrid manifest, batch of 100  | 1.8 KiB     | 10.0 KiB        | 1.9 KiB                | 0.33×              | 13 ms       | 0.0 ms     | 0.64 ms                |

"Stored" is the packed-stroke file. "Per update" is the pack plus its share
of the manifest. "Verify" is strokepack's own time for the signature check
(per-pack row) or for reading, verifying and hashing against the manifest
(manifest rows), median of 9 runs. With the CLI, a device
verifies the manifest again for each pack it unpacks, so the saving is in
bytes sent and stored, not in verify time. In a batch of 100, each update costs 1.9 KiB instead of 5.7 KiB.

### Merkle form: each device downloads only its own entry

The table above divides the manifest between the packs in the batch, which
fits a device that installs all of them. A fleet is usually the opposite:
each device installs one pack, yet with a list manifest it must download the
whole list. `strokepack manifest <folder> ... --merkle` signs a Merkle tree
root (RFC 6962 hashing) once and writes one proof per pack,
`<folder>/<name>.spp`: the signed 55-byte root block, the signature, the
device's own entry and the sibling hashes up to the root (at most 10 for
1,024 packs). The device passes the proof as `--manifest`; strokepack
recognises it. Each device downloads (one pack, packed strokes):

| Batch | List: manifest per device | List: device downloads | Merkle: proof per device | Merkle: device downloads | Merkle vs list | Merkle unpack time | Merkle verify (in strokepack) |
| ----- | ------------------------- | ---------------------- | ------------------------ | ------------------------ | -------------- | ------------------ | ----------------------------- |
| 1     | 4.1 KiB                   | 5.8 KiB                | 4.1 KiB                  | 5.9 KiB                  | 1.01×          | 14 ms              | 0.52 ms                       |
| 10    | 4.6 KiB                   | 6.4 KiB                | 4.2 KiB                  | 6.0 KiB                  | 0.94×          | 13 ms              | 0.53 ms                       |
| 100   | 10.0 KiB                  | 11.7 KiB               | 4.2 KiB                  | 6.0 KiB                  | 0.51×          | 13 ms              | 0.57 ms                       |

The proof grows by one 32-byte hash each time the batch doubles; the list
grows by one entry per pack. The device checks the signature over the root
first (its own ML-DSA context, `strokepack/merkle-root/v1`), then rebuilds
the root from its entry and the siblings, and then applies the same expiry,
version, release and pack-hash checks as for a list. A device never sees
other devices' entries. Completeness and soundness of the tree check are
proved in `formal/Formal/Merkle.lean`.

What the device checks, failing closed at each step:

- **Signature first, no downgrade.** The manifest's signature covers every
  byte before it, flags included, with its own ML-DSA context
  (`strokepack/manifest/v1`), so a pack signature can never pass as a
  manifest signature. A device with a hybrid verify key refuses an
  Ed25519-only manifest, and still refuses unsigned or Ed25519-only packs
  that a manifest does not cover.
- **Strict parsing.** At most 1,024 entries and about 108 KiB. Entries must
  be in strictly ascending name order, so a name can't appear twice, and no
  pack hash may appear twice. Version, expiry and releases start at 1, and
  no byte may follow the last entry.
- **Freeze attacks.** A manifest expires. The build server allows at most
  366 days, and a device refuses a manifest that expires more than 366 days
  after its own time. The device's time is the latest of its clock, the
  start time it is given (`--start-time`, for devices without a reliable
  clock) and the time floor in its state file. Time only moves forward, so a
  start time can expire a manifest but never revive one. A device whose
  time still reads earlier than 2026 refuses every manifest, because an
  unset clock can't judge expiry.
- **Rollback.** A manifest has its own version. strokepack stores the last
  version the device accepted in the device state file (`--state`,
  required) and refuses older ones; a missing file is a fresh device and a
  damaged one is refused. The version is stored before the update is
  written, so a failed write can retry the same version but never an older
  one. Each pack's release is listed, must equal the release in the
  pack's header, and is checked against `--min-release`.
- **Mix and match.** The hash covers the whole pack: header, release,
  encryption header and ciphertext. A pack that is not listed, or is listed
  under a different name or release, is refused.

## 5. Run modes: loading the survey program

Each mode runs as one Bun process that loads the whole program and keeps it
in memory, the way a server holds what it serves. The stroke modes verify the
hybrid signature, decrypt and decode first. Load time includes Bun starting
up; compare against the runtime floor.

| Run mode                           | Stored at rest | Plain on disk at rest | Plain on disk while running | Load time | CPU    | Peak memory | Process RSS after load | I/O written |
| ---------------------------------- | -------------- | --------------------- | --------------------------- | --------- | ------ | ----------- | ---------------------- | ----------- |
| runtime floor (Bun, loads nothing) | 0 B            | none                  | none                        | 33 ms     | 24 ms  | 72.85 MiB   | 32.35 MiB              | 74 B        |
| plain files, no strokes (baseline) | 1.65 MiB       | 1.65 MiB              | 1.65 MiB                    | 46 ms     | 42 ms  | 84.93 MiB   | 37.57 MiB              | 88 B        |
| packed strokes → in memory         | 734.0 KiB      | none                  | none                        | 101 ms    | 94 ms  | 112.71 MiB  | 43.46 MiB              | 1.66 MiB    |
| packed strokes → unpacked to disk  | 734.0 KiB      | none                  | 1.65 MiB                    | 194 ms    | 184 ms | 114.89 MiB  | 42.56 MiB              | 3.32 MiB    |
| text strokes → in memory           | 4.18 MiB       | none                  | none                        | 86 ms     | 82 ms  | 112.00 MiB  | 43.31 MiB              | 1.66 MiB    |
| text strokes → unpacked to disk    | 4.18 MiB       | none                  | 1.65 MiB                    | 209 ms    | 194 ms | 115.43 MiB  | 42.31 MiB              | 3.32 MiB    |

## 6. The running program

This is the survey program while running. These numbers are the same
whichever stroke mode delivered the files: once unpacked, it is the same
program.

_The survey program was not running during this benchmark._

## 7. Properties

|                                        | Plain files | Unpack to disk                       | In memory                                                                        |
| -------------------------------------- | ----------- | ------------------------------------ | -------------------------------------------------------------------------------- |
| Readable if the disk is copied at rest | yes         | no (encrypted)                       | no (encrypted)                                                                   |
| Readable while running                 | from disk   | from disk (temp folder)              | only from process memory                                                         |
| Tampering detected                     | no          | yes (MAC + signatures)               | yes (MAC + signatures)                                                           |
| Only the publisher can make updates    | no          | yes (hybrid signature)               | yes (hybrid signature)                                                           |
| Older releases refused                 | no          | yes (`--min-release`)                | yes (`--min-release`)                                                            |
| Can run compiled programs (Go server)  | yes         | yes                                  | no: the OS starts programs from files; assets and data can be served from memory |
| Leftovers after a crash                | n/a         | a temp folder until it is cleaned up | none                                                                             |
