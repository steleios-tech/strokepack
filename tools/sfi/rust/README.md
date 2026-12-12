# SFI v2 reader (Rust)

A library crate that opens and searches Sealed Flat Index files
(`docs/sfi/README.md`). It supports all four cipher suites, `aes-256-ctr`
(id 1), `chacha20` (id 2), `aes-256-ctr-sha384` (id 3) and
`aes-256-ctr-sha512` (id 4), and mirrors the Python reader in
`tools/sfi/python`.

```rust
let key = sfi::parse_key_file(&std::fs::read("index.key")?)?;
let opened = sfi::open_index(&std::fs::read("words.sfi")?, &key)?;
let hits = opened.index.nearest("cat", 10)?; // Vec<Match { word, m, a }>
```

`open_index` checks the header bounds first. It then checks the
HMAC tag of the suite's hash in constant time (`verify_slice`, full length
only) and decrypts only if the
tag is good. After decrypting, it validates the whole stroke stream.
Failures that a reader without the key can trigger are reported as
`NotSealedIndex(HeaderError)`. Every failure after the header shows the
same message, "wrong key or damaged index file". The `Corruption` variant
says which check failed, for diagnostics. The crate has no `unsafe` code
(`#![forbid(unsafe_code)]`), and `Debug` never prints key bytes.

## Layout

| Module   | Domain                                                        |
| -------- | ------------------------------------------------------------- |
| `key`    | key-file parsing, `MasterKey`                                 |
| `suite`  | `CipherSuite` ids/names, `KeystreamSource` trait (AES/ChaCha) |
| `cipher` | `SurfaceCipher`: HKDF sub-keys, keystream trits, tag, decrypt |
| `trits`  | packing/unpacking, strokes of a code point                    |
| `plane`  | language-plane check (general category L, M, N)               |
| `index`  | `FlatIndex`, `nearest` with the exact integer ranking         |
| `file`   | `open_index`: header, tag, decrypt, stream validation         |
| `error`  | `SfiError`, `HeaderError`, `Corruption`                       |

## Running the tests

```sh
cargo test                       # unit + conformance (docs/sfi/vectors.json) + validation
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The conformance tests read `../../../docs/sfi/vectors.json`, so run them
from inside the repository.

On this Windows machine the MSVC linker is not installed, so use the GNU
toolchain, which links with MinGW `gcc`:
`cargo +stable-x86_64-pc-windows-gnu test`.

## Crates and why

All versions are pinned with `=` and `Cargo.lock` is kept.

| Crate                             | Why                                                                                                                                                                                          |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `aes =0.8.4`, `ctr =0.9.2`        | AES-256-CTR keystream (suite 1). `Ctr128BE` with the block `nonce ‖ 00000000`                                                                                                                |
| `chacha20 =0.9.1`                 | ChaCha20, RFC 8439 / IETF (96-bit nonce, block counter 0) (suite 2)                                                                                                                          |
| `hkdf =0.12.4`                    | HKDF-SHA256 for the sub-keys                                                                                                                                                                 |
| `hmac =0.12.1`                    | HMAC-SHA256/384/512 tag with constant-time `verify_slice`                                                                                                                                    |
| `sha2 =0.10.9`                    | SHA-256, SHA-384 and SHA-512 for HKDF and HMAC                                                                                                                                               |
| `unicode-general-category =1.1.0` | std has no API for the Unicode general category, which the language-plane rule (L/M/N) needs. The crate is small, has no dependencies or `unsafe`, is a table lookup and covers Unicode 16.0 |
| `serde_json =1.0.154` (dev only)  | reads `vectors.json` in the tests                                                                                                                                                            |

These are all RustCrypto crates from the same `cipher 0.4` / `digest 0.10`
generation, so they share one set of trait crates.
