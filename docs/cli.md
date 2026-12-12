# strokepack CLI reference

This is the complete reference for the `strokepack` command-line tool: every command, option and environment variable, with an example and the exit codes for each command. strokepack compresses, optionally encrypts and signs any file, and writes it as strokes. It also does the reverse. New users should start with [getting started](getting-started.md). The byte layouts are in [the pack format](pack-format.md), and every exit code is explained in [exit codes](exit-codes.md).

## Synopsis

```text
strokepack pack        <in> <out.spk> [--encrypt] [--no-compress] [--packed] [--force]
                       [--base <full.spk>] [--release <n>] [--key-file <path>] [--sign-key <path>]
                       [--hash sha256|sha384|sha512]
strokepack unpack      <in.spk> <out|-> [--force] [--base <full.spk>] [--min-release <n>]
                       [--key-file <path>] [--verify-key <path>] [--min-hash <suite>]
strokepack unpack      <in.spk> <out|-> --manifest <m> --name <name> --state <device.state>
                       [--verify-key <path> | --trust <root.spt>] [--start-time <time>]
                       [--min-manifest-version <n>] [--min-release <n>] [--key-file <path>] [--force]
                       [--min-hash <suite>]
strokepack bench       <file> [--encrypt] [--no-compress] [--packed] [--key-file <path>]
strokepack convert     <in.spk> <out.spk> [--packed] [--force]
strokepack keygen      <key-file>
strokepack sign-keygen <private> <public> [--classic]
strokepack manifest    <out> <name>=<pack>... --manifest-version <n> --expires-in <seconds>
                       [--merkle] [--packed] [--force] [--sign-key <path>]
strokepack root        <out.spt> <spec> [--packed] [--force]
strokepack root-sign   <in.spt> <out.spt> [--packed] [--force] [--sign-key <path>]
strokepack trust       <trusted.spt> <newer.spt>...
```

## General rules

These rules apply to every command.

- **Secrets never go in argv.** No option takes a key or a passphrase as its value. Options take the *path* to a key file. A passphrase comes only from `STROKEPACK_PASSPHRASE` or a hidden prompt, because other users and your shell history can see command-line arguments.
- **No empty arguments.** An empty path or value (for example from an unset shell variable) is a usage error, never "the current folder".
- **Each option at most once.** Giving a value option twice is a usage error.
- **Option values can't start with `-`.** The only exception is the bare `-`, which means stdout where a command accepts it.
- **Numbers** (`--release`, `--min-release`, `--manifest-version`, `--min-manifest-version`, `--expires-in`) are whole numbers from 1 to 18446744073709551615. `0`, negative numbers, decimals and anything larger are refused.
- **Options only work where they make sense.** Most options given to a command that doesn't use them are a usage error (exit 2). The exceptions today: `unpack` ignores `--encrypt` and `--no-compress`, and `bench` ignores `--force`.
- **No overwriting.** Output files are written to a temporary file and then renamed, so a crash never leaves half a file. An existing output is never replaced without `--force`. `keygen` and `sign-keygen` never overwrite, even with `--force`.
- **Logs.** Every run writes one JSON line to **stderr**, with `time` (ISO 8601 UTC), `level`, `module` and the command's fields. stdout carries data only, when the output path is `-`. Logs never contain secrets.
- **Stroke forms.** Every file strokepack writes as strokes (packs, manifests, proofs, trust roots) can be in the text form or the packed form (`--packed`). Every command that reads them accepts either form. See [the pack format](pack-format.md).

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `STROKEPACK_KEY_FILE` | pack, unpack, bench | Path to a 256-bit encryption key file. `--key-file` takes precedence. |
| `STROKEPACK_PASSPHRASE` | pack, unpack, bench | The passphrase itself (12 to 1024 characters, not only whitespace). Used when no key file is given. |
| `STROKEPACK_SIGN_KEY` | pack, manifest, root-sign | Path to a private signing key file. `--sign-key` takes precedence. |
| `STROKEPACK_VERIFY_KEY` | unpack | Path to a public verify key file. `--verify-key` takes precedence. |

An environment variable set to the empty string counts as unset.

### Which secret is used

- **Packing with `--encrypt`:** the key file if one is given (option or environment), otherwise the passphrase. strokepack asks for the passphrase twice at the prompt, to catch typos.
- **Unpacking:** the pack records which kind of secret it needs. A key-file pack needs a key file; if none is given, strokepack fails with exit 11 and does not prompt. A passphrase pack takes `STROKEPACK_PASSPHRASE`, or asks once at the prompt. One run can mix both kinds, for example a passphrase base with a key-file delta.
- **Fail closed on stripped encryption:** if you supply any secret (a key file or a non-empty `STROKEPACK_PASSPHRASE`) and the pack claims to be unencrypted, unpack refuses it with exit 10. The plain-pack flags can't be authenticated, so the encryption may have been stripped.

> The hidden prompt reads from the terminal, not from stdin. In scripts and services, set `STROKEPACK_KEY_FILE` or `STROKEPACK_PASSPHRASE`; otherwise the command waits for input.

## Limits

| Limit | Value |
|---|---|
| Largest input file (pack, bench) and largest unpacked output | 64 MiB (67,108,864 bytes) |
| Largest decoded pack | 67,176,996 bytes |
| Largest text stroke file read | 8 times the largest decoded pack |
| Key file (encryption) read | 128 bytes |
| Signing or verify key file read | 8,192 bytes |
| Packs per manifest | 1 to 1,024 |
| Pack name | 1 to 64 bytes |
| Manifest lifetime (`--expires-in`) | at most 31,622,400 s (366 days) |
| Trust root lifetime (`expires-in` in a spec) | at most 94,867,200 s (3 × 366 days) |
| Newer roots per `trust` call | 1 to 64 |
| Root spec file | 64 KiB |

Exceeding a size limit fails with exit 14.

---

## pack

```text
strokepack pack <in> <out.spk> [--encrypt] [--no-compress] [--packed] [--force]
                [--base <full.spk>] [--release <n>] [--key-file <path>] [--sign-key <path>]
                [--hash sha256|sha384|sha512]
```

Reads `<in>` (any file up to 64 MiB) and writes it as a stroke pack. The pipeline is: delta against a base (optional), then gzip, then AES-256-GCM (optional), then signature (optional), then strokes.

| Option | Meaning |
|---|---|
| `--encrypt` | Encrypt with AES-256-GCM. The key comes from a key file or a passphrase (see above). |
| `--no-compress` | Store the data without gzip. Compression is on by default. |
| `--packed` | Write packed strokes (five per byte) instead of the text form. |
| `--force` | Replace `<out.spk>` if it exists. |
| `--base <full.spk>` | Make a delta pack: store only the difference from the file stored in `<full.spk>`. The base must be a full pack, never a delta. If it is encrypted, its secret is needed too. |
| `--release <n>` | Write release number `n` into the header. Needs `--encrypt`, because only an encrypted header is tamper-proof. Devices use it to refuse older packs. |
| `--key-file <path>` | Encryption key file. Overrides `STROKEPACK_KEY_FILE`. |
| `--sign-key <path>` | Sign the pack with this private key. Overrides `STROKEPACK_SIGN_KEY`. A hybrid key makes a hybrid signature. |
| `--hash <suite>` | The pack's hash suite: `sha256` (default), `sha384` or `sha512`. It sets the hashes in a delta, the PBKDF2 hash of a passphrase key, and the hash any manifest uses for this pack. A delta pack hashes its base's content with its own suite, so the base pack may use any suite. See [hash suites](pack-format.md#hash-suites). |

```bash
strokepack pack app.toml app.spk --encrypt --release 7 \
  --key-file ./keys/release.key --sign-key ./keys/release.sign
```

Success log fields: `form`, `hash`, `in_bytes`, `out_bytes`, `compressed`, `encrypted`, `key_file`, `delta`, `signed`, `signature_scheme`, and stage timings in milliseconds.

**Exit codes:** 0 success; 2 usage; 10 the base pack is damaged or its secret is wrong; 11 no usable secret, or a key file (encryption or signing) that can't be read or is not valid; 13 the base is a delta or doesn't fit; 14 input too large; 15 file missing or output exists; 1 internal.

## unpack

```text
strokepack unpack <in.spk> <out|-> [--force] [--base <full.spk>] [--min-release <n>]
                  [--key-file <path>] [--verify-key <path>] [--min-hash <suite>]
```

Reads a pack in either stroke form, checks it and writes the original file to `<out>`, or to stdout with `-`. The checks run in this order: signature (before any decryption), then decryption and authentication, then decompression (capped at 64 MiB, with no trailing data allowed), then the delta.

| Option | Meaning |
|---|---|
| `--force` | Replace `<out>` if it exists. |
| `--base <full.spk>` | The full pack a delta was made from. Required for a delta pack and refused for a full pack. |
| `--min-release <n>` | Refuse a pack whose release is below `n` (rollback protection). The pack must be encrypted, because an unencrypted release can't be trusted. |
| `--key-file <path>` | Encryption key file. Overrides `STROKEPACK_KEY_FILE`. |
| `--verify-key <path>` | Accept only packs signed by this key. Overrides `STROKEPACK_VERIFY_KEY`. |
| `--min-hash <suite>` | Refuse a pack whose hash suite is weaker than `sha256`, `sha384` or `sha512`. Checked first, before the signature or any key derivation. Default `sha256` (every suite). |

How a verify key treats signatures:

| Verify key | Pack signature | Result |
|---|---|---|
| none | any | Unpacked. The log says `"signature":"unchecked"` (signed) or `"none"`. |
| set | none | Refused, exit 17. |
| hybrid | hybrid, same ML-DSA level | Both Ed25519 and ML-DSA must verify. |
| hybrid ML-DSA-87 | hybrid ML-DSA-65 | Refused, exit 17 (no downgrade). |
| hybrid ML-DSA-65 | hybrid ML-DSA-87 | Refused, exit 17 (the key can't check an ML-DSA-87 signature). |
| hybrid | Ed25519 only | Refused, exit 17 (no downgrade). |
| Ed25519 | hybrid (either level) | Only the Ed25519 half is checked, so devices can move to hybrid keys one at a time. |
| Ed25519 | Ed25519 | Ed25519 must verify. |

```bash
strokepack unpack app.spk - --key-file ./keys/release.key \
  --verify-key ./keys/release.pub --min-release 7 > app.toml
```

Success log fields: `out_bytes`, `release`, `signature` (`verified`, `unchecked` or `none`), `signature_scheme`, `verify_key_scheme`, and timings.

**Exit codes:** 0 success; 2 usage; 10 wrong secret, tampering, or not a valid pack; 11 secret missing or of the wrong kind, or a key file (encryption or verify) that can't be read or is not valid; 12 release below `--min-release`; 13 wrong or missing base; 14 too large; 15 file missing or output exists; 17 signature missing or invalid.

## unpack with a manifest

```text
strokepack unpack <in.spk> <out|-> --manifest <m> --name <name> --state <device.state>
                  [--verify-key <path> | --trust <root.spt>] [--start-time <time>]
                  [--min-manifest-version <n>] [--min-release <n>] [--key-file <path>] [--force]
                  [--min-hash <suite>]
```

Installs a pack that a signed manifest covers, as a device would. The pack itself needs no signature. strokepack checks the manifest first: signature, structure, expiry, lifetime and version. Then it accepts the pack only if the manifest lists exactly these bytes under `--name`. If the pack also carries its own signature, that signature must verify against the same key. See [manifests](manifests.md).

| Option | Meaning |
|---|---|
| `--manifest <m>` | A list manifest (`.spm`) or a Merkle proof file (`.spp`). The form is detected from the file. |
| `--name <name>` | The name the pack is listed under. Goes together with `--manifest`. |
| `--state <device.state>` | **Required.** The device state file: the highest manifest version accepted and a time floor. A missing file means a fresh device. A damaged file is refused. |
| `--verify-key <path>` | The one key that signs manifests (or `STROKEPACK_VERIFY_KEY`). |
| `--trust <root.spt>` | A trust root instead of a single key. The manifest must be signed by a key whose role covers `--name`. Can't be combined with a verify key. See [trust roots](trust-roots.md). |
| `--start-time <time>` | A trusted time for devices without a reliable clock: Unix seconds, `YYYY-MM-DD` (midnight UTC) or `YYYY-MM-DDTHH:MM:SSZ`. It must be 2026-01-01 or later and before the year 10000. |
| `--min-manifest-version <n>` | Refuse manifests below `n`, in addition to the version stored in the state file. |
| `--min-release <n>` | Refuse a listed release below `n`. |
| `--min-hash <suite>` | Refuse a manifest, proof or pack whose hash suite is weaker. With `--trust`, the trust root's suite is a minimum too, and the stronger of the two applies. |

The device's time is the latest of its clock, `--start-time` and the stored time floor. If that time is before 2026-01-01, the clock counts as unset and every manifest is refused. After a pack is accepted, strokepack saves the new state *before* it writes the output. If the write then fails, the same manifest is still accepted next time, but an older one never is.

`--base` can't be used with `--manifest`.

```bash
strokepack unpack boot.spk boot.env --manifest batch.spm --name boot.env \
  --state ./device.state --verify-key ./keys/release.pub --key-file ./keys/release.key
```

Extra log fields: `authenticated_by` (`manifest`), `manifest_form` (`list` or `merkle`), `name`, `manifest_version`, `manifest_expires`, `state_manifest_version`, `time_floor`, `pack_signed`, and with `--trust` also `trust_root_version` and `role`.

**Exit codes:** as for unpack, plus: 10 malformed manifest, proof, root or state file; 12 manifest version too old; 17 no verify key or trust root, signature invalid, name not listed, bytes don't match, or no role covers the name; 18 manifest or trust root expired, too far in the future, or clock unset.

## bench

```text
strokepack bench <file> [--encrypt] [--no-compress] [--packed] [--key-file <path>]
```

Packs `<file>` in memory, unpacks it again, checks that the bytes are identical and logs the timing of each stage. It writes no file. With `--encrypt` and no key file, it asks for the passphrase once.

```bash
strokepack bench app.toml --encrypt --packed --key-file ./keys/release.key
```

Log fields: `form`, `in_bytes`, `strokes_bytes`, `identical`, and `pack` and `unpack` timing objects.

**Exit codes:** 0 success; 2 usage; 10 the round trip did not match; 11 no usable secret; 14 too large; 15 file missing.

## convert

```text
strokepack convert <in.spk> <out.spk> [--packed] [--force]
```

Re-encodes any stroke file between the text form and the packed form. With `--packed` it writes the packed form; without it, the text form. The decoded bytes do not change, so MACs, signatures and manifest hashes stay valid. No key is read. It works on packs, manifests, proofs and trust roots alike.

```bash
strokepack convert app.spk app.packed.spk --packed
```

**Exit codes:** 0 success; 2 usage (it takes no key, `--encrypt`, `--no-compress`, `--base` or `--release`); 10 input is not a valid stroke file; 14 too large; 15 file missing or output exists.

## keygen

```text
strokepack keygen <key-file>
```

Writes a new random 256-bit encryption key: 64 lowercase hex characters and a newline. It never replaces an existing file, because losing a key loses every pack made with it. On Unix the file is created with mode 0600. On Windows it inherits the folder's permissions.

```bash
strokepack keygen ./keys/release.key
```

**Exit codes:** 0 success; 2 usage; 15 the file exists or can't be created; 1 no system randomness.

## sign-keygen

```text
strokepack sign-keygen <private> <public> [--classic | --ml-dsa-87]
```

Writes a new signing key pair: the private file for the build server and the public (verify) file for devices. By default the keys are hybrid, Ed25519 + ML-DSA-65 (NIST security category 3). `--ml-dsa-87` makes hybrid Ed25519 + ML-DSA-87 keys (category 5, the ML-DSA level CNSA 2.0 specifies); their signatures are 4,691 bytes instead of 3,373. `--classic` makes Ed25519-only keys, for devices that can't take hybrid keys yet. The two options can't be combined. Neither file is ever overwritten: if either exists, nothing is written. On Unix the private file has mode 0600.

```bash
strokepack sign-keygen ./keys/release.sign ./keys/release.pub
strokepack sign-keygen ./keys/release87.sign ./keys/release87.pub --ml-dsa-87
```

The other commands read the level from the key file, so `pack`, `manifest`, `root-sign` and `unpack` need no extra option. Trust roots accept only hybrid keys, of either level.

| Option | Effect |
|---|---|
| `--ml-dsa-87` | Hybrid keys with ML-DSA-87 instead of ML-DSA-65. |
| `--classic` | Ed25519-only keys. |

**Exit codes:** 0 success; 2 usage; 15 a file exists or can't be created; 1 no system randomness.

## manifest

```text
strokepack manifest <out> <name>=<pack>... --manifest-version <n> --expires-in <seconds>
                    [--merkle] [--packed] [--force] [--sign-key <path>]
```

Signs one manifest for a batch of 1 to 1,024 packs. Each entry records the pack's name, its release and the hash of its decoded bytes. The manifest uses its packs' hash suite, so all the packs must use the same one; a mix is refused (exit 10). Every pack must have a release number, so it must have been packed with `--encrypt --release <n>`. No encryption key is needed to build the manifest. The signing key comes from `--sign-key` or `STROKEPACK_SIGN_KEY`.

| Option | Meaning |
|---|---|
| `<name>=<pack>` | A pack and the name devices will ask for. Names are 1 to 64 bytes of `A-Z a-z 0-9 . _ - /`. They must not start with `/` or `.`, and must not contain `..` or `//`. Each name and each pack may appear once. |
| `--manifest-version <n>` | Required. Must be higher than the version devices last accepted. |
| `--expires-in <seconds>` | Required. Lifetime from now, 1 to 31,622,400 seconds (366 days). |
| `--merkle` | Write a Merkle manifest. `<out>` is then a folder, and strokepack writes one proof file per pack, `<out>/<name>.spp`. Each device downloads only its own proof. |
| `--packed` | Write packed strokes. |
| `--force` | Replace existing output files. |

```bash
strokepack manifest batch.spm boot.env=boot.spk sensor/config.txt=sensor.spk \
  --manifest-version 4 --expires-in 86400 --sign-key ./keys/release.sign

strokepack manifest proofs boot.env=boot.spk sensor/config.txt=sensor.spk \
  --manifest-version 5 --expires-in 86400 --merkle --sign-key ./keys/release.sign
```

Success log fields: `form`, `hash`, `entries`, `manifest_version`, `expires`, `signature_scheme`, plus `manifest_bytes`, `out_bytes` and `manifest_hash` (list form; the manifest's own hash in its suite) or `merkle_root`, `proof_out_bytes_min` and `proof_out_bytes_max` (Merkle form).

**Exit codes:** 0 success; 2 usage (missing version or expiry, lifetime too long, bad `<name>=<pack>`, encryption options); 10 a pack is not a pack, has no release, uses another hash suite than the rest, or a name or hash is duplicated; 11 no signing key or bad key file; 14 too large; 15 file missing or output exists; 18 the clock is unusable.

## root

```text
strokepack root <out.spt> <spec> [--packed] [--force]
```

Builds an unsigned trust root from a spec file. Root key holders then add their signatures with `root-sign`. The spec is UTF-8 text, at most 64 KiB, one directive per line. `#` starts a comment.

```text
version 1
expires-in 31536000
threshold 2
root-key ./keys/root-a.pub
root-key ./keys/root-b.pub
root-key ./keys/root-c.pub
role planes keys ./keys/planes.pub prefixes planes/ boot.env
hash sha384
```

| Directive | Meaning |
|---|---|
| `version <n>` | Required. The root's version, from 1. A device moves only from version N to N+1. |
| `expires-in <seconds>` | Required. Lifetime from now, at most 94,867,200 seconds. |
| `threshold <n>` | Required. How many root keys must sign: 1 to the number of root keys. |
| `root-key <pub>` | A root key: a hybrid verify key file. Root keys sign roots only. |
| `hash <suite>` | Optional. `sha256` (default), `sha384` or `sha512`: the hash of the key ids, and the weakest suite a device accepts for anything verified under this root. A later root may keep or raise it, never lower it. |
| `role <name> keys <pub>... prefixes <p>...` | A role: its signing keys and the pack names it may sign manifests for. `planes/` covers every name under `planes/`. A name without a trailing `/` covers only itself. |

All keys must be hybrid. There can be at most 16 distinct keys and 16 roles, and each role can have at most 16 prefixes. A root key can't also be a role key, and every key listed must be used. The build machine's clock must read 2026 or later.

```bash
strokepack root root-v1.spt root-v1.spec
```

Log fields: `hash`, `root_version`, `expires`, `threshold`, `root_keys`, `roles`, `key_ids` (each key's hash in the root's suite, hex) and `signatures` (0).

**Exit codes:** 0 success; 2 usage; 10 bad spec or invalid root; 11 a key file can't be read or is not valid; 15 file missing or output exists; 18 the build clock is not set.

## root-sign

```text
strokepack root-sign <in.spt> <out.spt> [--packed] [--force] [--sign-key <path>]
```

Adds this signing key's signature to a trust root. Each key holder runs it on their own machine. The key must be hybrid and can sign a given root only once. Any hybrid key may sign, so the root keys of the *previous* root can approve a rotation. A root holds at most 32 signatures. To sign in place, give the same path twice with `--force`.

```bash
strokepack root-sign root-v1.spt root-v1.spt --sign-key ./keys/root-a.sign --force
```

Log fields: `root_version`, `key_id`, `signatures`.

**Exit codes:** 0 success; 2 usage; 10 invalid root, Ed25519-only key, already signed by this key, or full; 11 no signing key or bad key file; 15 file missing or output exists.

## trust

```text
strokepack trust <trusted.spt> <newer.spt>...
```

Moves a device's trusted root forward, one version at a time. List 1 to 64 newer roots, oldest first. Roots that are not newer than the current one are skipped. Each newer root must be exactly one version higher, signed by the threshold of the previous root's root keys, and signed by the threshold of its own. Nothing is written unless every step passes. On success, `<trusted.spt>` is replaced with the newest root exactly as it was verified, written in text stroke form from the checked copy in memory (never by reading the file a second time). Expiry is not checked here; it is checked when `unpack --trust` uses the root.

`trust` takes no other options.

```bash
strokepack trust ./device-root.spt root-v2.spt root-v3.spt
```

Log fields: `from_version`, `root_version`, `skipped`, `changed`.

**Exit codes:** 0 success, including when nothing changed; 2 usage; 10 a root is malformed; 12 a version is skipped; 14 too large; 15 file missing; 17 not enough valid signatures, or a signature that doesn't verify.

## Usage errors

Any problem with the arguments prints a JSON error line and the usage text on stderr, and exits with code **2**. Examples:

- a missing or unknown command, or an unknown option;
- the wrong number of paths;
- `--release` without `--encrypt`;
- `--manifest` without `--name` or `--state`;
- `--trust` together with `--verify-key`;
- `--merkle` with any command other than `manifest`;
- `--hash` with any command other than `pack`, or `--min-hash` with any command other than `unpack`;
- a hash suite other than `sha256`, `sha384` or `sha512` (names are lowercase);
- an empty argument.
