# strokepack CLI reference

This is the complete reference for the `strokepack` command-line tool: every command, option and environment variable, with an example and the exit codes for each command. strokepack compresses, optionally encrypts and signs any file, and writes it as strokes. It also does the reverse. New users should start with [getting started](getting-started.md). The byte layouts are in [the pack format](pack-format.md), every exit code is explained in [exit codes](exit-codes.md), and device keys, counters and profiles are explained in [device binding](device-binding.md).

## Synopsis

```text
strokepack pack         <in> <out.spk> [--encrypt] [--no-compress] [--packed] [--force]
                        [--base <full.spk>] [--release <n>] [--key-file <path>] [--sign-key <path>]
                        [--hash sha256|sha384|sha512]
strokepack unpack       <in.spk> <out|-> [--force] [--base <full.spk>] [--min-release <n>]
                        [--key-file <path>] [--verify-key <path>] [--min-hash <suite>]
strokepack unpack       <in.spk> <out|-> --manifest <m> --name <name> --state <device.state>
                        [--verify-key <path> | --trust <root.spt>] [--start-time <time>]
                        [--min-manifest-version <n>] [--min-release <n>] [--key-file <path>] [--force]
                        [--min-hash <suite>] [<binding>]
strokepack bench        <file> [--encrypt] [--no-compress] [--packed] [--key-file <path>]
strokepack convert      <in.spk> <out.spk> [--packed] [--force]
strokepack keygen       <key-file>
strokepack sign-keygen  <private> <public> [--classic | --ml-dsa-87 | --pure-ml-dsa-87]
strokepack manifest     <out> <name>=<pack>... --manifest-version <n> --expires-in <seconds>
                        [--merkle] [--packed] [--force] [--sign-key <path>]
strokepack root         <out.spt> <spec> [--packed] [--force]
strokepack root-sign    <in.spt> <out.spt> [--packed] [--force] [--sign-key <path>]
strokepack trust        <trusted.spt> <newer.spt>...
strokepack slot-install <in.spk> --slots <dir> --manifest <m> --name <name> --state <device.state>
                        [--verify-key <path> | --trust <root.spt>] [--key-file <path>] [--attempts <n>]
                        [--start-time <time>] [--min-manifest-version <n>] [--min-release <n>]
                        [--min-hash <suite>] [<binding>]
strokepack slot-start   <out|-> --slots <dir> [--key-file <path>] [--force] [<binding>]
strokepack slot-commit  --slots <dir> [--key-file <path>] [<binding>]
strokepack slot-abort   --slots <dir> [--key-file <path>] [<binding>]
strokepack slot-status  --slots <dir> [--key-file <path>] [<binding>]
strokepack slot-verify  --slots <dir> [--key-file <path>] [<binding>]
strokepack seal         (--device-key <path> | --device-key-helper <path> [--device-key <old>])
                        [--state <device.state>] [--slots <dir>] [--key-file <path>]
                        [--counter <path> | --counter-helper <path>] [--profile <profile>]

<binding> = [--device-key <path> | --device-key-helper <path>]
            [--counter <path> | --counter-helper <path>] [--profile hardware|keyfile|dev]
```

## General rules

These rules apply to every command.

- **Secrets never go in argv.** No option takes a key or a passphrase as its value. Options take the *path* to a key file. A passphrase comes only from `STROKEPACK_PASSPHRASE` or a hidden prompt, because other users and your shell history can see command-line arguments.
- **No empty arguments.** An empty path or value (for example from an unset shell variable) is a usage error, never "the current folder".
- **Each option at most once.** Giving a value option twice is a usage error.
- **Option values can't start with `-`.** The only exception is the bare `-`, which means stdout where a command accepts it.
- **Numbers** (`--release`, `--min-release`, `--manifest-version`, `--min-manifest-version`, `--expires-in`) are whole numbers from 1 to 18446744073709551615. `0`, negative numbers, decimals and anything larger are refused. `--attempts` is a whole number from 1 to 10.
- **Options only work where they make sense.** Most options given to a command that doesn't use them are a usage error (exit 2). The exceptions today: `unpack` ignores `--encrypt` and `--no-compress`, and `bench` ignores `--force`.
- **No overwriting.** Output files are written to a temporary file and then renamed, so a crash never leaves half a file. An existing output is never replaced without `--force`. `keygen` and `sign-keygen` never overwrite, even with `--force`.
- **Logs.** Every run writes one JSON line to **stderr**, with `time` (ISO 8601 UTC), `level`, `module` and the command's fields. stdout carries data only: the output when the output path is `-`, and the JSON report of `slot-status` and `slot-verify`. Logs never contain secrets.
- **Stroke forms.** Every file strokepack writes as strokes (packs, manifests, proofs, trust roots) can be in the text form or the packed form (`--packed`). Every command that reads them accepts either form. See [the pack format](pack-format.md).

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `STROKEPACK_KEY_FILE` | pack, unpack, bench, slot-*, seal | Path to a 256-bit encryption key file. `--key-file` takes precedence. |
| `STROKEPACK_PASSPHRASE` | pack, unpack, bench | The passphrase itself (12 to 1024 characters, not only whitespace). Used when no key file is given. |
| `STROKEPACK_SIGN_KEY` | pack, manifest, root-sign | Path to a private signing key file. `--sign-key` takes precedence. |
| `STROKEPACK_VERIFY_KEY` | unpack, slot-install | Path to a public verify key file. `--verify-key` takes precedence. |
| `STROKEPACK_DEVICE_KEY` | unpack --manifest, slot-*, seal | Path to this device's own key file. `--device-key` takes precedence. See [device binding](device-binding.md). |
| `STROKEPACK_PROFILE` | unpack --manifest, slot-*, seal | The binding profile: `hardware`, `keyfile` or `dev`. When `--profile` is given too, the stricter of the two applies. Any other value is refused with exit 11 (`key_missing`). |

An environment variable set to the empty string counts as unset.

### Which secret is used

- **Packing with `--encrypt`:** the key file if one is given (option or environment), otherwise the passphrase. strokepack asks for the passphrase twice at the prompt, to catch typos.
- **Unpacking:** the pack records which kind of secret it needs. A key-file pack needs a key file; if none is given, strokepack fails with exit 11 and does not prompt. A passphrase pack takes `STROKEPACK_PASSPHRASE`, or asks once at the prompt. One run can mix both kinds, for example a passphrase base with a key-file delta.
- **Slots:** every `slot-*` command needs the key file (`--key-file` or `STROKEPACK_KEY_FILE`); without it, it fails with exit 11. Slots hold only key-file packs, and the slot record's MAC key is derived from the key file. A passphrase is never used.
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
| Starts per slot trial (`--attempts`) | 1 to 10 (default 3) |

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
| `--hash <suite>` | The pack's hash suite: `sha384` (default), `sha512` or `sha256`. `sha256` remains for older devices and files. It sets the hashes in a delta, the PBKDF2 hash of a passphrase key, and the hash any manifest uses for this pack. A delta pack hashes its base's content with its own suite. The base must be at least as strong as SHA-384, or as the pack's own suite when `--hash sha256` is given: a SHA-256 base is refused (exit 10) unless the new pack is SHA-256 too. A SHA-384 or SHA-512 base works with any `--hash`. See [hash suites](pack-format.md#hash-suites). |

```bash
strokepack pack app.toml app.spk --encrypt --release 7 \
  --key-file ./keys/release.key --sign-key ./keys/release.sign
```

Success log fields: `form`, `hash`, `in_bytes`, `out_bytes`, `compressed`, `encrypted`, `key_file`, `delta`, `signed`, `signature_scheme`, and stage timings in milliseconds.

**Exit codes:** 0 success; 2 usage; 10 the base pack is damaged, its secret is wrong, or it uses SHA-256 while the new pack doesn't; 11 no usable secret, or a key file (encryption or signing) that can't be read or is not valid; 13 the base is a delta or doesn't fit; 14 input too large; 15 file missing or output exists; 1 internal.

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
| `--min-hash <suite>` | Refuse a pack (and a base) whose hash suite is weaker than `sha256`, `sha384` or `sha512`. Checked first, before the signature or any key derivation. Default `sha384`: SHA-256 packs are refused unless `--min-hash sha256` is given. |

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
| pure ML-DSA-87 | pure ML-DSA-87 | The ML-DSA-87 signature must verify. |
| pure ML-DSA-87 | anything else | Refused, exit 17 (hybrid, Ed25519-only and ML-DSA-65 signatures are all refused). |
| hybrid or Ed25519 | pure ML-DSA-87 | Refused, exit 17 (a hybrid key needs the Ed25519 part; an Ed25519 key has nothing to check). |
| Ed25519 | Ed25519 | Ed25519 must verify. |

```bash
strokepack unpack app.spk - --key-file ./keys/release.key \
  --verify-key ./keys/release.pub --min-release 7 > app.toml
```

Success log fields: `hash`, `out_bytes`, `release`, `signature` (`verified`, `unchecked` or `none`), `signature_scheme`, `verify_key_scheme`, and timings.

**Exit codes:** 0 success; 2 usage; 10 wrong secret, tampering, not a valid pack, or a hash suite below `--min-hash`; 11 secret missing or of the wrong kind, or a key file (encryption or verify) that can't be read or is not valid; 12 release below `--min-release`; 13 wrong or missing base; 14 too large; 15 file missing or output exists; 17 signature missing or invalid.

## unpack with a manifest

```text
strokepack unpack <in.spk> <out|-> --manifest <m> --name <name> --state <device.state>
                  [--verify-key <path> | --trust <root.spt>] [--start-time <time>]
                  [--min-manifest-version <n>] [--min-release <n>] [--key-file <path>] [--force]
                  [--min-hash <suite>] [<binding>]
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
| `--min-hash <suite>` | Refuse a manifest, proof or pack whose hash suite is weaker. Default `sha384`. With `--trust`, the trust root's suite is a minimum too, and the stronger of the two applies. |
| `<binding>` | The device binding options (see [device binding options](#device-binding-options)). |

The device's time is the latest of its clock, `--start-time` and the stored time floor. If that time is before 2026-01-01, the clock counts as unset and every manifest is refused. After a pack is accepted, strokepack saves the new state *before* it writes the output. If the write then fails, the same manifest is still accepted next time, but an older one never is.

`--base` can't be used with `--manifest`.

```bash
strokepack unpack boot.spk boot.env --manifest batch.spm --name boot.env \
  --state ./device.state --verify-key ./keys/release.pub --key-file ./keys/release.key
```

Extra log fields: `authenticated_by` (`manifest`), `manifest_form` (`list` or `merkle`), `name`, `manifest_version`, `manifest_expires`, `state_manifest_version`, `time_floor`, `pack_signed`, `binding`, `profile`, and with `--trust` also `trust_root_version` and `role`.

**Exit codes:** as for unpack, plus: 10 malformed manifest, proof, root or state file; 11 no device key for a counter, or a binding weaker than the profile; 12 manifest version too old, or a counter shows the state file is an older copy; 17 no verify key or trust root, signature invalid, name not listed, bytes don't match, or no role covers the name; 18 manifest or trust root expired, too far in the future, or clock unset.

## Device binding options

These options work with `unpack --manifest`, the `slot-*` commands and `seal` only. They tie the device state file and the slot record to one device and to their newest copy. [Device binding](device-binding.md) explains them in full, including the helper protocols and the profiles.

| Option | Meaning |
|---|---|
| `--device-key <path>` | This device's own key file (made with `keygen`; never the pack key). Overrides `STROKEPACK_DEVICE_KEY`. |
| `--device-key-helper <path>` | A program that uses a device key kept in hardware. Must be an absolute path (no `PATH` search). |
| `--counter <path>` | A monotonic counter file. For development only: only the `dev` profile accepts it. |
| `--counter-helper <path>` | A program for a hardware monotonic counter. Must be an absolute path. |
| `--profile <profile>` | `hardware`, `keyfile` or `dev` (default). Refuses any binding weaker than the profile. The stricter of `--profile` and `STROKEPACK_PROFILE` applies. |

Rules:

- Give `--device-key` or `--device-key-helper`, not both (usage error). Only `seal` takes both, to move a device from its key file to the hardware key. Outside `seal`, if `--device-key-helper` is given and `STROKEPACK_DEVICE_KEY` is set, the run is refused with exit 11.
- Give `--counter` or `--counter-helper`, not both (usage error). A counter needs a device key of either kind; without one the run fails with exit 11.
- `--profile keyfile` and `--profile hardware` need `--counter-helper` and refuse `--counter`; `--profile hardware` also needs `--device-key-helper`. These are usage errors. What a profile needs is checked again at run time, against `STROKEPACK_PROFILE` and the profile the device's files carry; a binding that falls short fails with exit 11.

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

Writes a new random 256-bit encryption key: 64 lowercase hex characters and a newline. It never replaces an existing file, because losing a key loses every pack made with it. On Unix the file is created with mode 0600. On Windows it inherits the folder's permissions. The same command makes a device key for `--device-key`.

```bash
strokepack keygen ./keys/release.key
```

**Exit codes:** 0 success; 2 usage; 15 the file exists or can't be created; 1 no system randomness.

## sign-keygen

```text
strokepack sign-keygen <private> <public> [--classic | --ml-dsa-87 | --pure-ml-dsa-87]
```

Writes a new signing key pair: the private file for the build server and the public (verify) file for devices. By default the keys are hybrid, Ed25519 + ML-DSA-65 (NIST security category 3). `--ml-dsa-87` makes hybrid Ed25519 + ML-DSA-87 keys (category 5, the ML-DSA level CNSA 2.0 specifies); their signatures are 4,691 bytes instead of 3,373. `--pure-ml-dsa-87` makes ML-DSA-87 keys with no Ed25519 part (signatures of 4,627 bytes): the form CNSA 2.0 specifies, for fleets that must use CNSA 2.0 algorithms only. `--classic` makes Ed25519-only keys, for devices that can't take hybrid keys yet. Only one of the three options may be given. Neither file is ever overwritten: if either exists, nothing is written. On Unix the private file has mode 0600.

```bash
strokepack sign-keygen ./keys/release.sign ./keys/release.pub
strokepack sign-keygen ./keys/release87.sign ./keys/release87.pub --ml-dsa-87
```

The other commands read the level from the key file, so `pack`, `manifest`, `root-sign` and `unpack` need no extra option. Trust roots accept post-quantum keys only: hybrid of either level, or pure ML-DSA-87.

| Option | Effect |
|---|---|
| `--ml-dsa-87` | Hybrid keys with ML-DSA-87 instead of ML-DSA-65. |
| `--pure-ml-dsa-87` | ML-DSA-87 keys with no Ed25519 part (CNSA 2.0). |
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
| `root-key <pub>` | A root key: a post-quantum verify key file (hybrid ML-DSA-65, hybrid ML-DSA-87 or pure ML-DSA-87). Root keys sign roots only. |
| `hash <suite>` | Optional. `sha384` (default, also when the line is left out), `sha512` or `sha256`: the hash of the key ids, and the weakest suite a device accepts for anything verified under this root. A later root may keep or raise it, never lower it. |
| `role <name> keys <pub>... prefixes <p>...` | A role: its signing keys and the pack names it may sign manifests for. `planes/` covers every name under `planes/`. A name without a trailing `/` covers only itself. |

All keys must be post-quantum: hybrid ML-DSA-65, hybrid ML-DSA-87 or pure ML-DSA-87. Ed25519-only keys are refused. There can be at most 16 distinct keys and 16 roles, and each role can have at most 16 prefixes. A root key can't also be a role key, and every key listed must be used. The build machine's clock must read 2026 or later.

```bash
strokepack root root-v1.spt root-v1.spec
```

Log fields: `hash`, `root_version`, `expires`, `threshold`, `root_keys`, `roles`, `key_ids` (each key's hash in the root's suite, hex) and `signatures` (0).

**Exit codes:** 0 success; 2 usage; 10 bad spec, invalid root, or an Ed25519-only key; 11 a key file can't be read or is not valid; 15 file missing or output exists; 18 the build clock is not set.

## root-sign

```text
strokepack root-sign <in.spt> <out.spt> [--packed] [--force] [--sign-key <path>]
```

Adds this signing key's signature to a trust root. Each key holder runs it on their own machine. The key must be post-quantum (hybrid ML-DSA-65, hybrid ML-DSA-87 or pure ML-DSA-87) and can sign a given root only once. Any post-quantum key may sign, so the root keys of the *previous* root can approve a rotation. A root holds at most 32 signatures. To sign in place, give the same path twice with `--force`.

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

---

## A/B slots

The `slot-*` commands install updates into two slots, `a` and `b`, in the folder given by `--slots`. A slot holds a verified pack, still encrypted, byte for byte. The folder also holds the slot record (`slots.record`), authenticated with a MAC key derived from the key file, and a lock file (`slots.lock`).

- An install goes into the slot that is not committed and becomes a **trial** with a limited number of starts (`--attempts`, 1 to 10, default 3).
- Each start is recorded before the slot's data is written, so a crash or hang still uses it up.
- When the trial runs out of starts, fails its check or is aborted, its slot is marked failed and the committed slot runs again.
- Only a trial that was started can be committed. The **floor** is the release of the committed slot: it rises only at commit, and a pack below it is never installed or run.
- Every start re-checks the slot against the record: the pack file's hash, AES-GCM with the key, the release in the authenticated header, and the hash of the unpacked data.
- A record that doesn't verify is refused, never treated as a fresh device. A missing record next to a slot that holds a pack is refused too.
- Every command holds the lock from start to end. A second command on the same folder at the same time is refused (exit 15), never queued.

Every `slot-*` command needs `--slots <dir>` and the key file (`--key-file` or `STROKEPACK_KEY_FILE`), and accepts the [device binding options](#device-binding-options). None of them takes pack-making, delta or signing-key options.

## slot-install

```text
strokepack slot-install <in.spk> --slots <dir> --manifest <m> --name <name> --state <device.state>
                        [--verify-key <path> | --trust <root.spt>] [--key-file <path>] [--attempts <n>]
                        [--start-time <time>] [--min-manifest-version <n>] [--min-release <n>]
                        [--min-hash <suite>] [<binding>]
```

Runs every check of [unpack with a manifest](#unpack-with-a-manifest), then writes the pack, still encrypted, into the slot that is not committed and makes it the trial. Only a signed, listed pack is installed, so `--manifest`, `--name` and `--state` are required. The pack must be a full pack encrypted with the key file, and its header release must equal the release the manifest lists. A release below the floor is refused and changes nothing. The device state is saved first, then the pack, then the record.

| Option | Meaning |
|---|---|
| `--slots <dir>` | The slots folder. Created if missing. |
| `--attempts <n>` | How many starts the trial gets: 1 to 10. Default 3. |
| `--manifest`, `--name`, `--state`, `--verify-key`, `--trust`, `--start-time`, `--min-manifest-version`, `--min-release`, `--min-hash` | As for [unpack with a manifest](#unpack-with-a-manifest). |
| `--key-file <path>` | The key file the pack is encrypted with. Overrides `STROKEPACK_KEY_FILE`. |

```bash
strokepack slot-install app.spk --slots ./slots --manifest batch.spm --name app.toml \
  --state ./device.state --verify-key ./keys/release.pub --key-file ./keys/release.key
```

Success log fields: `slot`, `attempts`, `committed`, `floor`, `generation`, `pack_sha384`, and the fields of unpack with a manifest.

**Exit codes:** as for unpack with a manifest, plus: 10 the slot record doesn't verify; 11 no key file, or a pack not encrypted with a key file; 12 release below the floor, or header release differs from the manifest's; 13 a delta pack; 15 another slot command is running.

## slot-start

```text
strokepack slot-start <out|-> --slots <dir> [--key-file <path>] [--force] [<binding>]
```

Chooses the slot to run, saves the record, re-checks the slot and writes its unpacked data to `<out>`, or to stdout with `-`. A trial with starts left runs and uses one start. A trial with no starts left is marked failed and the committed slot runs. A trial that fails its check is marked failed and the committed slot runs. If there is no committed slot, or it fails its check, nothing is written. `--force` replaces `<out>` if it exists.

```bash
strokepack slot-start ./run/app.toml --slots ./slots --key-file ./keys/release.key --force
```

Success log fields: `slot`, `trial`, `release`, `attempts_left`, `committed`, `floor`, `generation`, `out_bytes`. A trial that ran out of starts or failed its check also logs a `warn` line.

**Exit codes:** 0 success; 2 usage; 10 the slot record doesn't verify; 11 no key file; 15 output exists, or another slot command is running; 19 no committed slot to fall back to, or it fails its check.

## slot-commit

```text
strokepack slot-commit --slots <dir> [--key-file <path>] [<binding>]
```

Run it when your health check of the trial passes. The trial must have been started. It is re-checked first: a trial that no longer verifies is marked failed instead of committed. On success the trial becomes the committed slot, and the floor rises to its release (it never falls).

```bash
strokepack slot-commit --slots ./slots --key-file ./keys/release.key
```

Success log fields: `slot`, `floor`, `generation`.

**Exit codes:** 0 success; 2 usage; 10 no trial, a trial not started yet, or a slot record that doesn't verify; 11 no key file; 15 another slot command is running; 19 the trial fails its check (it is marked failed).

## slot-abort

```text
strokepack slot-abort --slots <dir> [--key-file <path>] [<binding>]
```

Run it when your health check of the trial fails. The trial's slot is marked failed now; the committed slot and the floor stay as they are.

```bash
strokepack slot-abort --slots ./slots --key-file ./keys/release.key
```

Success log fields: `slot` (the failed trial), `committed`, `floor`, `generation`.

**Exit codes:** 0 success; 2 usage; 10 no trial, or a slot record that doesn't verify; 11 no key file; 15 another slot command is running.

## slot-status

```text
strokepack slot-status --slots <dir> [--key-file <path>] [<binding>]
```

Prints the slot record as one JSON line on stdout. It holds public facts only: no key, and not the hash of the unpacked data.

An example, with the two `pack_sha384` values (96 hex digits each) shortened to `…`:

```json
{"format":1,"generation":7,"committed":"a","floor":6,"trial":{"slot":"b","attempts_left":2,"attempts_used":1},"slots":{"a":{"status":"installed","release":6,"manifest_version":4,"pack_sha384":"…"},"b":{"status":"installed","release":7,"manifest_version":5,"pack_sha384":"…"}}}
```

| Field | Meaning |
|---|---|
| `format` | The report format, `1`. |
| `generation` | The record's generation. It rises with every change to the record. |
| `committed` | `"a"`, `"b"` or `null`. |
| `floor` | The lowest release that may be installed or run. |
| `trial` | `null`, or the trial's `slot`, `attempts_left` and `attempts_used`. |
| `slots` | For `a` and `b`: `status` (`empty`, `installed` or `failed`), `release`, `manifest_version` and `pack_sha384` (the SHA-384 of the slot's pack file, hex). |

```bash
strokepack slot-status --slots ./slots --key-file ./keys/release.key
```

**Exit codes:** 0 success; 2 usage; 10 the slot record doesn't verify; 11 no key file; 15 another slot command is running.

## slot-verify

```text
strokepack slot-verify --slots <dir> [--key-file <path>] [<binding>]
```

A pre-flight check that changes nothing: no start is used and the generation stays the same. It re-checks the committed slot and the trial, if any, exactly as `slot-start` would, and prints the result as one JSON line on stdout. The result is clean when the record verifies, a committed slot exists, and every slot that could run passes.

```json
{"format":1,"clean":true,"generation":7,"floor":6,"committed":{"slot":"a","release":6,"ok":true},"trial":null}
```

| Field | Meaning |
|---|---|
| `format` | The report format, `1`. |
| `clean` | `true` only if a committed slot exists and every checked slot passed. |
| `generation`, `floor` | As in `slot-status`. |
| `committed`, `trial` | `null`, or the slot's `slot`, `release` and `ok`. A slot that fails also has `code` (the exit code name, for example `auth_failed`) and `error`. |

```bash
strokepack slot-verify --slots ./slots --key-file ./keys/release.key
```

Log fields: `clean`, `committed_ok`, `trial_ok`, `generation`.

**Exit codes:** 0 clean; 2 usage; 10 the slot record doesn't verify; 11 no key file; 15 another slot command is running; 19 not clean (no committed slot, or a slot fails its check).

## seal

```text
strokepack seal (--device-key <path> | --device-key-helper <path> [--device-key <old>])
                [--state <device.state>] [--slots <dir>] [--key-file <path>]
                [--counter <path> | --counter-helper <path>] [--profile <profile>]
```

Converts a device to device binding, once. It seals the device state file and the slot record under the device key at the run's profile, and creates the counter file if `--counter` is given. A missing state file or slot record is created empty. To move a device from a key file to a hardware key, give `--device-key-helper` and the old `--device-key`: files sealed under the old key are re-sealed under the hardware key. There is no unseal. The profile only goes up: running `seal` again with a higher `--profile` raises it, and a lower one keeps the higher one. See [device binding](device-binding.md#converting-a-device-strokepack-seal).

| Option | Meaning |
|---|---|
| `--device-key <path>`, `--device-key-helper <path>` | The device key (or `STROKEPACK_DEVICE_KEY`). Required. With both, `--device-key` is the old key the device moves away from. |
| `--state <device.state>` | The device state file to seal. |
| `--slots <dir>` | The slots folder whose record to seal. Needs the key file (`--key-file` or `STROKEPACK_KEY_FILE`). |
| `--key-file <path>` | The pack key file, for `--slots`. |
| `--counter <path>`, `--counter-helper <path>`, `--profile <profile>` | As in [device binding options](#device-binding-options). |

At least one of `--state` and `--slots` is required. `seal` takes no other options.

```bash
strokepack seal --profile hardware --device-key-helper /usr/libexec/strokepack-key \
  --counter-helper /usr/libexec/strokepack-counter \
  --state /var/lib/app/device.state --slots /var/lib/app/slots --key-file /etc/app/pack.key
```

Success log fields: `binding`, `profile`, `counter_created`, `counter_resealed`, and for each file sealed `state` or `slots` (`created`, `sealed`, `resealed`, `profile raised` or `already sealed`) with `state_generation` or `slots_generation`.

**Exit codes:** 0 success; 2 usage; 10 a file is damaged or doesn't verify; 11 no device key, no key file for `--slots`, a key file that is not valid, or a binding weaker than the profile; 12 a counter shows a file is an older copy or was deleted; 15 a file can't be read or written, or another slot command is running.

## Usage errors

Any problem with the arguments prints a JSON error line and the usage text on stderr, and exits with code **2**. Examples:

- a missing or unknown command, or an unknown option;
- the wrong number of paths;
- `--release` without `--encrypt`;
- `--manifest` without `--name` or `--state`;
- `--trust` together with `--verify-key`;
- `--merkle` with any command other than `manifest`;
- `--hash` with any command other than `pack`, or `--min-hash` with any command other than `unpack` and `slot-install`;
- a hash suite other than `sha256`, `sha384` or `sha512` (names are lowercase);
- a `slot-*` command without `--slots`, `slot-install` without `--manifest`, `--attempts` with any command other than `slot-install`, or `--attempts` outside 1 to 10;
- a binding option with any command other than `unpack --manifest`, the `slot-*` commands and `seal`;
- `--device-key` with `--device-key-helper` outside `seal`, or `--counter` with `--counter-helper`;
- a helper path that is not absolute;
- `--profile keyfile` or `hardware` with `--counter` or without `--counter-helper`, or `--profile hardware` without `--device-key-helper`;
- `seal` without `--state` or `--slots`;
- an empty argument.
