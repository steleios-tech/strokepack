# TypeScript API

The TypeScript wrapper drives the Rust `strokepack` binary from Bun. It lives in `src/strokepack/Strokepack.ts` (the `StrokepackCli` class, option types, validators and log parsers) and `src/strokepack/ExitCodes.ts` (fixed exit codes and the `UpdateError` class). The wrapper validates every argument before it starts the binary, passes secrets only through environment variables, and cross-checks strokepack's JSON report, failing closed if anything is missing or inconsistent. strokepack itself enforces every security rule again; the wrapper's checks are an extra layer, not a replacement.

## Requirements

- Bun (the wrapper uses `Bun.spawnSync`).
- A built strokepack binary. `StrokepackCli.defaultExe(repoRoot)` returns `tools/strokepack/target/release/strokepack` (`strokepack.exe` on Windows).

## Quick example

```ts
import { UpdateError } from "./src/strokepack/ExitCodes.ts";
import { StrokepackCli } from "./src/strokepack/Strokepack.ts";

const exe = StrokepackCli.defaultExe(process.cwd());
const secret = { keyFile: "./keys/app.key" };

// Build server: encrypted packs with release numbers, one signed manifest.
const packer = new StrokepackCli(exe, secret);
packer.pack("a.env", "a.spk", { release: 7, packed: true });

const builder = new StrokepackCli(exe, secret, { signKey: "./keys/build.sign" });
builder.manifest("update.spm", [{ name: "sensor/a.env", pack: "a.spk" }], {
  manifestVersion: 5,
  expiresInSeconds: 86_400,
});

// Device: verify and unpack to memory.
const device = new StrokepackCli(exe, secret, { verifyKey: "./keys/build.pub" });
try {
  const r = device.unpackWithManifest("a.spk", 1 << 20, {
    manifest: "update.spm",
    name: "sensor/a.env",
    state: "./device.state",
  });
  console.log(r.release, r.manifestVersion, r.data.length);
} catch (e) {
  if (e instanceof UpdateError) console.error(e.code, e.exitCode);
  throw e;
}
```

## StrokepackCli

```ts
new StrokepackCli(exe: string, secret: PackSecret, keys?: SigningKeys)
```

| Parameter | Type | Meaning |
| --- | --- | --- |
| `exe` | `string` | Path to the strokepack binary. |
| `secret` | `PackSecret` | `{ keyFile: string }` or `{ passphrase: string }`: what encrypts and decrypts packs. |
| `keys` | `SigningKeys` | Optional `{ signKey?, verifyKey? }`: paths of the private signing key (build server) and public verify key (device). |

Every call starts strokepack with a fresh environment: the wrapper copies `process.env`, removes `STROKEPACK_PASSPHRASE`, `STROKEPACK_KEY_FILE`, `STROKEPACK_SIGN_KEY` and `STROKEPACK_VERIFY_KEY`, then sets exactly the ones this instance was given. Secrets never appear in the argument list.

A key file is the better choice on servers: a random 256-bit key needs no slow derivation. A passphrase costs about 80 ms per pack on purpose.

### Static methods

| Method | Returns | Notes |
| --- | --- | --- |
| `StrokepackCli.defaultExe(repoRoot: string)` | `string` | The release binary's path under `repoRoot`. |

### Instance methods

| Method | Returns | Needs |
| --- | --- | --- |
| `pack(input, output, opts?)` | `void` | secret; `signKey` to sign |
| `manifest(output, entries, opts)` | `ManifestWritten` | `signKey` |
| `trustRoot(output, spec)` | `{ version: number }` | nothing |
| `rootSign(input, output)` | `{ signatures: number }` | `signKey` |
| `trust(trusted, newer)` | `{ fromVersion, rootVersion, changed }` | nothing |
| `unpackWithManifest(input, maxBytes, opts)` | `ManifestUnpacked` | secret; `verifyKey` **or** `opts.trust` |
| `convert(input, output, packed)` | `void` | nothing |
| `unpackToBytes(input, maxBytes, opts?)` | `Unpacked` | secret; `verifyKey` to require signatures |

Every method that writes a file passes `--force`, so it overwrites an existing output.

#### pack

```ts
pack(input: string, output: string, opts?: PackOptions): void
```

Always encrypts (`--encrypt`). Signs the pack if the instance has a `signKey`.

| Option | Type | Meaning |
| --- | --- | --- |
| `base` | `string` | A full pack; store only the difference from it (a delta). |
| `release` | `number` | Release number in the authenticated header; a whole number from 1. |
| `packed` | `boolean` | Write packed strokes (five per byte, about 5.8x smaller). |
| `hash` | `HashName` | The hash suite: `"sha256"` (default), `"sha384"` or `"sha512"`. Checked with `validHash`. See [hash suites](pack-format.md#hash-suites). |

#### manifest

```ts
manifest(output: string, entries: readonly ManifestEntry[], opts: ManifestOptions): ManifestWritten
```

Signs one manifest covering 1 to 1,024 packs. Each `ManifestEntry` is `{ name, pack }`; every pack must have been made with a `release`. See [manifests.md](manifests.md).

| Option | Type | Meaning |
| --- | --- | --- |
| `manifestVersion` | `number` | Whole number from 1; must be higher than the last one devices saw. |
| `expiresInSeconds` | `number` | Lifetime from now: 1 to `MAX_MANIFEST_LIFETIME_SECONDS` (366 days). |
| `packed` | `boolean` | Packed strokes. |
| `merkle` | `boolean` | Merkle form: `output` is a folder, with one proof per pack at `<output>/<name>.spp`. |

Returns `ManifestWritten`: `form` (`"list"` or `"merkle"`), `hash` (the suite of the packs, which the manifest takes), `entries`, `manifestVersion`, `expires` (Unix seconds), and for the Merkle form `merkleRoot` (64, 96 or 128 hex characters, by suite), `proofBytesMin` and `proofBytesMax`. It throws if strokepack reports a different form than requested.

Checks before running: a `signKey` is set, `output` is a valid path, `entries` is an array of 1 to 1,024 objects, every name passes `validPackName`, no name appears twice, every pack path passes `validPath`, and `manifestVersion` passes `validRelease`.

```ts
const written = builder.manifest(
  "proofs",
  [
    { name: "sensor/a.env", pack: "a.spk" },
    { name: "sensor/b.env", pack: "b.spk" },
  ],
  { manifestVersion: 6, expiresInSeconds: 3600, packed: true, merkle: true },
);
// written.form === "merkle"; proofs/sensor/a.env.spp and proofs/sensor/b.env.spp exist.
```

#### trustRoot, rootSign and trust

```ts
trustRoot(output: string, spec: string): { version: number }
rootSign(input: string, output: string): { signatures: number }
trust(trusted: string, newer: readonly string[]): { fromVersion: number; rootVersion: number; changed: boolean }
```

- `trustRoot` builds an unsigned trust root from a spec **file**. Write the file with `trustRootSpecText` first.
- `rootSign` adds this instance's `signKey` signature to a root. `input` and `output` may be the same file. Returns the signature count.
- `trust` moves a device's trusted root forward through `newer` (1 to 64 files, oldest first). Each step needs the threshold of the root before it; nothing changes unless all steps pass. `changed` is true when the version went up.

See [trust-roots.md](trust-roots.md) for the rules.

```ts
import { writeFileSync } from "node:fs";
import { trustRootSpecText } from "./src/strokepack/Strokepack.ts";

writeFileSync(
  "root-v1.spec",
  trustRootSpecText({
    version: 1,
    expiresInSeconds: 31_536_000,
    threshold: 2,
    rootKeys: ["./keys/root-a.pub", "./keys/root-b.pub", "./keys/root-c.pub"],
    roles: [{ name: "planes", keys: ["./keys/planes.pub"], prefixes: ["planes/"] }],
    hash: "sha384", // optional: the root's hash suite
  }),
);
new StrokepackCli(exe, secret).trustRoot("root-v1.spt", "root-v1.spec");
new StrokepackCli(exe, secret, { signKey: "./keys/root-a.sign" }).rootSign("root-v1.spt", "root-v1.spt");
new StrokepackCli(exe, secret, { signKey: "./keys/root-b.sign" }).rootSign("root-v1.spt", "root-v1.spt");

// On the device, later:
const moved = new StrokepackCli(exe, secret).trust("./device.spt", ["root-v2.spt"]);
```

#### unpackWithManifest

```ts
unpackWithManifest(input: string, maxBytes: number, opts: ManifestUnpackOptions): ManifestUnpacked
```

Unpacks a pack covered by a list manifest or a Merkle proof, writing the output to memory (strokepack writes to stdout). strokepack checks the manifest's signature, expiry and version, then that the pack's bytes are listed under `name`, and updates the device state file.

| Option | Type | Meaning |
| --- | --- | --- |
| `manifest` | `string` | The list manifest or `.spp` proof file. |
| `name` | `string` | The name this device installs. |
| `state` | `string` | The device state file (created if missing; a damaged one is refused). |
| `startTime` | number or string | Trusted start time for devices without a reliable clock: Unix seconds from 2026, or `"YYYY-MM-DD"`. |
| `minManifestVersion` | `number` | Refuse older manifests, on top of the stored version. |
| `minRelease` | `number` | Refuse older releases. |
| `trust` | `string` | The trusted root file, instead of a verify key. |
| `minHash` | `HashName` | Refuse a manifest, proof or pack whose hash suite is weaker. A trust root's own suite applies too. |

The instance must have a `verifyKey` **or** the call must pass `trust`, never both and never neither. Otherwise the call throws `UpdateError("signature_failed")` before running strokepack.

After strokepack succeeds, the wrapper checks its report and throws `UpdateError` if:

- the signature status is not `verified`, or the reported name differs from `name` (`signature_failed`);
- the verify key is hybrid but the manifest's signature is not (`signature_failed`);
- the release is below `minRelease`, or the manifest version below `minManifestVersion` (`rollback_refused`);
- a trust root was requested but not reported, or reported but not requested (`signature_failed`);
- the reported hash suite is missing, unknown or weaker than `minHash` (`auth_failed`).

`ManifestUnpacked` extends `Unpacked` (including `hash`) with `name`, `manifestVersion`, `manifestExpires` and, with `trust`, `trustRootVersion` and `role`.

```ts
const device = new StrokepackCli(exe, secret); // no verify key: uses the trust root
const r = device.unpackWithManifest("planes-ka.spk", 4 << 20, {
  manifest: "proofs/planes/ka.spp",
  name: "planes/ka",
  state: "./device.state",
  trust: "./device.spt",
  startTime: "2026-12-01",
});
console.log(r.role, r.trustRootVersion);
```

#### unpackToBytes

```ts
unpackToBytes(input: string, maxBytes: number, opts?: UnpackOptions): Unpacked
```

Unpacks a pack without a manifest, to memory. Options: `base` (the full pack a delta was made against), `minRelease` and `minHash` (refuse a weaker hash suite; the wrapper also checks the reported suite against it and throws `UpdateError("auth_failed")`).

If the instance has a `verifyKey`, the wrapper requires the report to say `verified`, and requires a signature of the key's own scheme when the key is hybrid (`schemeAccepted`). Without a `verifyKey`, unsigned packs are accepted and `signature` is `"none"` or `"unchecked"`.

`Unpacked` has `data` (`Uint8Array`), `hash` (the pack's hash suite), `release` (0 means none), `signature` (`"verified"`, `"unchecked"` or `"none"`) and `signatureScheme` (`"ed25519"`, `"ed25519+ml-dsa-65"`, `"ed25519+ml-dsa-87"` or `"none"`).

#### convert

```ts
convert(input: string, output: string, packed: boolean): void
```

Rewrites a pack's strokes in the other form (text or packed). The pack bytes, and so their MAC and signatures, are unchanged; no key is used.

### Output size limit

`unpackWithManifest` and `unpackToBytes` take `maxBytes`, the largest output accepted. Output over the limit throws `UpdateError("too_large")`.

> Pass a positive `maxBytes`. With 0 or a negative value the wrapper does not capture stdout at all, and the call returns empty `data` without an error.

## Validation helpers

Every method validates its arguments with these exported functions. They throw a plain `Error` (not `UpdateError`) with a message naming the bad value. strokepack checks everything again.

| Function | Accepts | Refuses |
| --- | --- | --- |
| `validPath(path, what?)` | a non-empty string | non-strings, `null`, `undefined`, `""`, a NUL byte, a leading `-` (it could be read as an option) |
| `validStatePath(path)` | the same as `validPath` | the same |
| `validRelease(n)` | a safe integer from 1 | 0, negatives, fractions, `NaN`, values beyond `Number.MAX_SAFE_INTEGER` |
| `validMinimum(n, what)` | `undefined` (meaning 0) or a safe integer from 0 | `null` (refused, so a missing minimum can't silently skip a rollback check), negatives, fractions, non-numbers |
| `validPackName(name)` | 1 to 64 characters of `A-Z a-z 0-9 . _ - /`, not starting with `.` or `/` | `..`, `//`, other characters, non-strings |
| `validStartTime(t)` | a safe integer from `MIN_START_TIME`, or a `"YYYY-MM-DD"` string from `"2026-01-01"` | anything else, including the `YYYY-MM-DDTHH:MM:SSZ` form the CLI accepts |
| `validHash(h, what?)` | `"sha256"`, `"sha384"` or `"sha512"` | any other value, including other spellings such as `"SHA384"` or `"sha-384"` |
| `hashAtLeast(hash, min)` | returns whether `hash` is at least as strong as `min` (`sha256` < `sha384` < `sha512`) | (no validation: pass `HashName`s) |
| `trustRootSpecText(spec)` | a `TrustRootSpec` | see below |

`trustRootSpecText(spec: TrustRootSpec): string` returns the spec file text. It checks that `expiresInSeconds` is 1 to `MAX_ROOT_LIFETIME_SECONDS`, there are 1 to 16 root keys, `threshold` is 1 to the number of root keys, there are at most 16 roles, each role has a valid unique name and at least one key and prefix, and every key path is a non-empty string without whitespace, `#` or NUL. `version` must pass `validRelease`, and an optional `hash` must pass `validHash`.

> `validPackName` allows a leading `-`, as the format does, but the command line then reads the name as an option and refuses it. Start names with a letter, digit or `_`.

## Environment helpers

| Function | Returns | Behaviour |
| --- | --- | --- |
| `secretFromEnv(env?)` | `PackSecret` | `STROKEPACK_KEY_FILE` wins and must name an existing file; otherwise `STROKEPACK_PASSPHRASE`, at least 12 characters. Throws if neither is usable. |
| `signingKeysFromEnv(env?)` | `SigningKeys` | Reads `STROKEPACK_SIGN_KEY` and `STROKEPACK_VERIFY_KEY`; unset or empty means none; a set path that doesn't exist throws. |

Both default to `process.env`.

## Log parsers

strokepack writes one JSON object per line to stderr. These exported functions read it. Each fails closed: a missing line, field or out-of-range value throws a plain `Error`.

| Function | Reads |
| --- | --- |
| `signatureFromLog(stderr)` | `signature` of the `unpacked` line |
| `signatureSchemesFromLog(stderr)` | `{ pack, key }` schemes of the `unpacked` line |
| `releaseFromLog(stderr)` | `release` of the `unpacked` line (from 0) |
| `manifestFromLog(stderr)` | `{ name, manifestVersion, manifestExpires }`; requires `authenticated_by: "manifest"` |
| `manifestWrittenFromLog(stderr)` | the `manifest written` line as `ManifestWritten` |
| `trustFromLog(stderr)` | `{ trustRootVersion, role }`, or `undefined` if no trust root was used |
| `lastError(stderr)` | the `error` field of the last line, or the raw last line |

## Constants

| Constant | Value |
| --- | --- |
| `MAX_MANIFEST_ENTRIES` | 1024 |
| `MAX_MANIFEST_LIFETIME_SECONDS` | 31,622,400 (366 days) |
| `MAX_ROOT_LIFETIME_SECONDS` | 94,867,200 (3 x 366 days) |
| `MAX_TRUST_KEYS` | 16 |
| `MAX_TRUST_ROLES` | 16 |
| `MIN_START_TIME` | 1,767,225,600 (2026-01-01T00:00:00Z) |

## Errors and exit codes

`src/strokepack/ExitCodes.ts` exports:

- `EXIT`: the fixed code numbers, by name. Codes are never renumbered, only added.
- `ExitName` and `FailureCode` (every name except `passed` and `already_newer`).
- `codeFromExit(exitCode: number | null): FailureCode`. Unknown codes, `null` and 0 map to `internal`.
- `UpdateError`: an `Error` with `name === "UpdateError"`, a `code: FailureCode` and an `exitCode` getter.

When strokepack exits with a non-zero code, the wrapper throws `UpdateError(codeFromExit(code), "strokepack <command> failed: <message>")`.

| Code | Name | Source |
| --- | --- | --- |
| 0 | `passed` | success |
| 1 | `internal` | strokepack internal error, or an unknown code |
| 2 | `usage` | strokepack refused the arguments |
| 3 | `already_newer` | fleet devices only; not a failure |
| 10 | `auth_failed` | malformed input, or decryption failed |
| 11 | `key_missing` | key or passphrase missing or invalid |
| 12 | `rollback_refused` | release or manifest version too old |
| 13 | `wrong_base` | delta for another base |
| 14 | `too_large` | over a size limit (also the wrapper's `maxBytes`) |
| 15 | `io_error` | file system error |
| 16 | `bundle_invalid` | the runner's own code |
| 17 | `signature_failed` | signature missing, invalid or out of role; pack not covered |
| 18 | `manifest_expired` | manifest or trust root expired, or clock not set |
| 20 | `start_failed` | the runner's own code |
| 21 | `health_failed` | the runner's own code |
| 22 | `download_corrupt` | fleet devices only |

See [exit-codes.md](exit-codes.md) for details.

```ts
import { EXIT, UpdateError } from "./src/strokepack/ExitCodes.ts";

try {
  device.unpackWithManifest("a.spk", 1 << 20, { manifest: "update.spm", name: "sensor/a.env", state: "./device.state" });
} catch (e) {
  if (e instanceof UpdateError && e.code === "rollback_refused") {
    // An old update was offered: keep running the current one.
    process.exitCode = EXIT.rollback_refused;
  } else {
    throw e;
  }
}
```

### Which errors are which

| Situation | Thrown |
| --- | --- |
| An argument fails a validator | `Error` |
| strokepack exits non-zero | `UpdateError` with the mapped code |
| Output larger than `maxBytes` | `UpdateError("too_large")` |
| strokepack's report contradicts the request | `UpdateError` (`signature_failed` or `rollback_refused`) |
| strokepack's report is missing or malformed | `Error` |
| `unpackWithManifest` given both or neither of `verifyKey` and `trust` | `UpdateError("signature_failed")` |

## Tests

`tests/strokepack/*.test.ts` drive the real binary with throwaway keys and show complete usage: `Manifest.test.ts` (list and Merkle manifests), `Trust.test.ts` (rotation, roles, expiry), `HybridSigning.test.ts` (signatures and downgrade), `NullInputs.test.ts` (validation of `null` and `undefined`), `LanguagesRoundTrip.test.ts` and `CopiesInSync.test.ts`. Run them with `bun test tests/strokepack`.
