# strokepack exit codes

strokepack exits with a fixed code for each kind of failure, so a script or a device can report exactly why an update failed without parsing messages. This page lists every code the `strokepack` binary returns (from `tools/strokepack/src/error.rs`), and the extra codes that the TypeScript update runner adds (from `src/strokepack/ExitCodes.ts`). Codes are never renumbered; new ones are only added. For the commands themselves, see the [CLI reference](cli.md).

## How failures are reported

On failure, strokepack writes one JSON line to stderr, then exits with the code:

```json
{"time":"2026-12-11T23:25:12.687Z","level":"error","module":"strokepack","msg":"failed","command":"unpack","code":"wrong_base","exit":13,"error":"wrong base: this is a delta pack: give its base with --base"}
```

- `exit` is the exit code.
- `code` is its stable name. Match on `code` or `exit`, never on the `error` text, which may change.
- Usage errors log `"msg":"usage"` instead, then print the usage text.

No secret is ever written to the log.

## Codes from the strokepack binary

| Exit | Name | Meaning |
|---|---|---|
| 0 | `passed` | Success. |
| 1 | `internal` | An internal cryptographic error, such as no system randomness. |
| 2 | `usage` | The command line is wrong. Nothing was read or written. |
| 10 | `auth_failed` | The input is not valid or not authentic: wrong secret, tampering, or a malformed file. |
| 11 | `key_missing` | A needed key or passphrase is missing, of the wrong kind, or invalid. |
| 12 | `rollback_refused` | The input is older than the device accepts. |
| 13 | `wrong_base` | A delta pack's base is missing, is a delta itself, or doesn't match. |
| 14 | `too_large` | An input or an output is over a size limit. |
| 15 | `io_error` | A file can't be read or written, or the output exists. |
| 17 | `signature_failed` | A signature is missing or doesn't verify, or the manifest doesn't cover this pack. |
| 18 | `manifest_expired` | A manifest or trust root has expired, or the clock can't be trusted. |
| 19 | `no_valid_slot` | A/B slots: no slot can run, or the slot a command needs fails its check. |

strokepack never exits with 3, 16 or 20 to 23; those belong to the runner. Any code not listed here (for example 101, from a Rust panic) should be treated as `internal`.

### 1: internal

**When:** the operating system gave no randomness, or AES-GCM encryption itself failed.

**What to do:** treat it as a bug or a broken host. Check the system's random source and retry. Report it if it persists.

### 2: usage

**When:** a missing or unknown command or option, the wrong number of paths, an empty argument, an option given twice, a number that is 0 or not a whole number, or an option that doesn't fit the command. Examples: `--release` without `--encrypt`; `--manifest` without `--name` or `--state`; `--trust` together with `--verify-key`; a manifest lifetime over 366 days; an invalid pack name in `manifest`; a `--start-time` before 2026.

**What to do:** read the `error` field and the usage text, then fix the command. Nothing was changed on disk.

### 10: auth_failed

**When:** the input can't be trusted or parsed. Wrong secrets and tampering deliberately share this code and one message (`wrong passphrase or damaged pack`), so an attacker can't learn which one happened. It also covers:

- a file that is not strokes, or a glyph above 255;
- a bad header, version or flags in a pack, manifest, proof or trust root;
- a bad PBKDF2 iteration count;
- data after the gzip stream;
- a malformed delta;
- an encryption key or passphrase given for a pack that claims to be unencrypted (the encryption may have been stripped);
- a damaged device state file;
- an invalid root spec, or an Ed25519-only key in a trust root;
- a pack without a release number in `manifest`;
- `bench` round-trip mismatches.

**What to do:** check that you used the right key file or passphrase. Fetch the file again from a trusted source. Never retry with a weaker setting. On a device, treat repeated failures as a possible attack.

> Several messages in this class start with "not a valid stroke pack:" even when the file is a manifest, a trust root, a root spec or the device state. The `code` is the reliable signal.

### 11: key_missing

**When:**

- a key-file pack was unpacked without `--key-file` or `STROKEPACK_KEY_FILE`;
- a passphrase pack was given a key file, or a key-file pack a passphrase;
- the passphrase is not 12 to 1,024 characters, or is only whitespace;
- the two entries at the prompt differ;
- a key file (encryption, signing or verify) can't be read, or has the wrong length, non-hex characters, an all-zero key, or a weak Ed25519 key;
- `manifest` or `root-sign` has no signing key.

**What to do:** supply the right secret, through the environment or a key-file path, never on the command line. Check the key file's format with [the pack format](pack-format.md). Messages in this class start with "passphrase:" even when a key file is meant.

### 12: rollback_refused

**When:**

- the pack's release is below `--min-release`;
- `--min-release` was used with an unencrypted pack;
- a manifest's version is below the one in the device state file or below `--min-manifest-version`;
- in `trust`, a newer root skips a version.

**What to do:** this is the protection working. Make sure the device is offered the newest release or manifest. Never lower the minimum or delete the state file to get past it. For `trust`, supply every root version in order, oldest first.

### 13: wrong_base

**When:** a delta pack was unpacked without `--base`; `--base` was given for a full pack; the base is itself a delta; or the base's content doesn't match the one the delta was made from.

**What to do:** give the exact full pack the delta was built from, or fetch a full pack instead.

### 14: too_large

**When:**

- an input file is over 64 MiB;
- a decompressed or rebuilt output would be over 64 MiB (zip-bomb protection);
- a stroke file, manifest, proof or trust root is over its size cap;
- a delta declares an output over the limit.

**What to do:** split the data, or check the input for corruption or an attack. The limits are fixed in the binary.

### 15: io_error

**When:** an input file is missing or unreadable; the output exists and `--force` wasn't given; `keygen` or `sign-keygen` found an existing file; or a write or rename failed.

**What to do:** check the paths and permissions. Add `--force` only if you mean to replace the output. Key generators never overwrite, so pick a new path.

### 17: signature_failed

**When:**

- a verify key is set but the pack is unsigned;
- a pack, manifest, Merkle root or trust root signature doesn't verify;
- a hybrid verify key was given an Ed25519-only signature (no downgrade);
- `--manifest` was used without `--verify-key`, `STROKEPACK_VERIFY_KEY` or `--trust`;
- the manifest doesn't list `--name`, or the pack's bytes or release don't match its entry;
- a Merkle proof doesn't rebuild the signed root;
- no role in the trust root may sign for this name;
- a trust root lacks its threshold of signatures.

**What to do:** check that the device has the right verify key or trust root, and that the pack and manifest come from the same build. Never accept the file anyway. On a device, report it as a security event.

### 18: manifest_expired

**When:**

- the manifest has expired;
- the manifest expires more than 366 days after the device's time;
- the device's time is before 2026-01-01 (clock not set);
- the trust root has expired or expires too far ahead;
- the build machine's clock was not set when running `root`.

**What to do:** publish a fresh manifest (or trust root). On a device without a reliable clock, pass a trusted `--start-time`. The device's time is the latest of its clock, the start time and the stored floor, so time can only move forward.

### 19: no_valid_slot

**When** (the A/B slot commands only):

- `slot-start` finds no slot it may run: nothing is committed, or the committed slot fails its check;
- `slot-commit` finds that the trial slot fails its check (the trial is marked failed);
- `slot-verify` finds no committed slot, or a slot that fails its check.

**What to do:** install a release again with `slot-install`. A slot that fails its check has been changed or damaged; on a device, report it as a security event.

## Codes added by the TypeScript runner

The update runner in `src/strokepack/ExitCodes.ts` uses the same numbering. It maps strokepack's exit codes 1, 2, 10 to 15 and 17 to 19 onto the names above, and any other code onto `internal`. It adds these codes, which the `strokepack` binary itself never returns:

| Exit | Name | Meaning | What to do |
|---|---|---|---|
| 3 | `already_newer` | Not a failure: the device already runs this release or a newer one, so it skipped the offer. | Nothing. |
| 16 | `bundle_invalid` | The unpacked bundle is not a valid application bundle, or names an unsafe path. | Rebuild the bundle; check the paths it contains. |
| 20 | `start_failed` | The installed program failed to start. | Check the program and its logs, then fix and republish it. |
| 21 | `health_failed` | The program started but failed its health check. | As for 20. |
| 22 | `download_corrupt` | The downloaded pack doesn't match the SHA-384 or SHA-512 digest in its offer: damaged on the way. Retried once; not a security event. | Check the network or mirror, then retry. |
| 23 | `offer_unsupported` | The offer has no pack the device can verify at or above its hash floor. Nothing was installed. | Offer the device a variant it supports (mixed fleets). |

See [the TypeScript API](typescript-api.md) for how the runner reports these codes.
