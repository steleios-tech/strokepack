# Getting started with strokepack

This walkthrough builds strokepack from source, makes a key, packs a file into strokes, unpacks it, signs a pack and verifies it, and then runs the test suites. For every command and option, see the [CLI reference](cli.md). For the file layouts, see [the pack format](pack-format.md).

## Prerequisites

- **Rust**, installed with rustup from https://rustup.rs. The repository pins Rust 1.99.1, and rustup installs it on first use.
- **Bun**, from https://bun.sh. You need it only for the TypeScript side of the repository and its tests. The `strokepack` binary does not need it.
- **Git**, to get the source.

> The file `tools/strokepack/rust-toolchain.toml` selects Rust 1.99.1 for your platform. On Windows without the MSVC build tools, use the GNU toolchain of the same release instead: `rustup override set 1.99.1-x86_64-pc-windows-gnu` inside `tools/strokepack`.

## 1. Build

```bash
cd tools/strokepack
cargo build --release
```

The binary is `target/release/strokepack` (`strokepack.exe` on Windows). The examples below call it `strokepack`. Either put it on your `PATH` or use an alias:

```bash
alias strokepack="$PWD/target/release/strokepack"
```

Run it with no arguments to see the usage text. It exits with code 2.

```bash
strokepack
```

## 2. Work in a scratch folder

```bash
mkdir -p ~/strokepack-demo/keys && cd ~/strokepack-demo
printf 'hello = "world"\nport = 8080\n' > app.toml
```

strokepack never prints secrets. It writes one JSON log line per run to **stderr**. Standard output stays clean, so you can unpack straight to `-` (stdout) and pipe the result.

## 3. Pack and unpack a file

Pack the file into strokes. By default it is gzip-compressed but **not** encrypted.

```bash
strokepack pack app.toml app.spk
```

The output is plain text made of the three strokes `\`, `|` and `/`, six per byte:

```text
\|\\\/ \\//// \\//|\ \\\\\/ \\\\\| \\|\|| ...
```

Unpack it again. `-` writes the result to stdout:

```bash
strokepack unpack app.spk -
```

```text
hello = "world"
port = 8080
```

strokepack never overwrites an existing file unless you pass `--force`. Without it, the command fails with exit code 15.

## 4. Encrypt with a key file

A key file holds a random 256-bit key as 64 hex characters. `keygen` never overwrites an existing file.

```bash
strokepack keygen ./keys/release.key
```

Encrypt with that key. `--release` stores a release number in the authenticated header. It needs `--encrypt`.

```bash
strokepack pack app.toml app-v1.spk --encrypt --key-file ./keys/release.key --release 1
```

You can also give the key through the environment. Secrets never go on the command line as values: you pass the *path* to a key file, never the key itself.

```bash
export STROKEPACK_KEY_FILE=./keys/release.key
strokepack unpack app-v1.spk app.out.toml
strokepack unpack app-v1.spk - --min-release 2   # refused: exit 12 (rollback)
```

> On Unix, `keygen` creates the key file readable by its owner only. On Windows, the file inherits the folder's permissions, so keep keys in a private folder.

If you would rather use a passphrase, leave out the key file. strokepack reads `STROKEPACK_PASSPHRASE`, or asks for it at a hidden prompt. Passphrases must be 12 to 1024 characters long. They go through PBKDF2 with 600,000 rounds, so they are slow on purpose.

## 5. Sign and verify

Encryption keys are shared: any device that can decrypt a pack can also make one. Signatures split those powers. Only the build server holds the private signing key. Devices hold the public verify key.

```bash
strokepack sign-keygen ./keys/release.sign ./keys/release.pub
```

This makes a **hybrid** key pair (Ed25519 + ML-DSA-65). Add `--ml-dsa-87` for Ed25519 + ML-DSA-87 (NIST security category 5), `--pure-ml-dsa-87` for ML-DSA-87 alone (CNSA 2.0), or `--classic` for Ed25519 only. Every other command reads the level from the key file.

Sign while you pack:

```bash
strokepack pack app.toml app-v2.spk --encrypt --release 2 --sign-key ./keys/release.sign
```

Verify while you unpack. With a verify key set, an unsigned pack, or one signed by another key, is refused with exit code 17.

```bash
strokepack unpack app-v2.spk - --verify-key ./keys/release.pub
```

The log line reports `"signature":"verified"` and `"signature_scheme":"ed25519+ml-dsa-65"` (`ed25519+ml-dsa-87` with hybrid ML-DSA-87 keys, `ml-dsa-87` with pure ones).

Packs hash with SHA-384 by default, the hash CNSA 2.0 specifies. For SHA-512, add `--hash sha512` when you pack, and `--min-hash` on the device to refuse anything weaker:

```bash
strokepack pack app.toml app-v3.spk --encrypt --release 3 --hash sha512 --sign-key ./keys/release.sign
strokepack unpack app-v3.spk - --verify-key ./keys/release.pub --min-hash sha512
```

The log line then also reports `"hash":"sha512"`. See [hash suites](pack-format.md#hash-suites).

## 6. Try the smaller packed form

The text form uses one character per stroke. The packed form stores five strokes per byte and is about 5.8 times smaller. `unpack` reads both forms, and `convert` switches between them without a key.

```bash
strokepack convert app-v2.spk app-v2.packed.spk --packed
strokepack unpack app-v2.packed.spk - --verify-key ./keys/release.pub
```

## 7. Run the tests

The Rust test suite covers the formats, the cryptography (including NIST ML-DSA test vectors), argument parsing and every refusal path:

```bash
cd tools/strokepack
cargo test --release
```

The TypeScript tests run with Bun from the repository root:

```bash
bun install
bun test
```

## Next steps

- [CLI reference](cli.md): every command, option and environment variable.
- [Exit codes](exit-codes.md): what each failure means and what to do.
- [Pack format](pack-format.md): the bytes on disk.
- [Manifests](manifests.md): one signature for a batch of packs.
- [Trust roots](trust-roots.md): key rotation and delegated signing roles.
- [Security](security.md): the threat model and the design choices behind it.
