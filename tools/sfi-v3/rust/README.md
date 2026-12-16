# strokepack-sfi (Rust)

Private word search that works offline and forgives spelling mistakes.

A library and command that build, encrypt, open and search word indexes ([format](https://github.com/steleios-tech/strokepack/blob/main/docs/index-format.md)).

```sh
cargo add strokepack-sfi                 # the library, used as `sfi`
cargo install strokepack-sfi --locked    # the `sfi` command
```

It works on its own, without TypeScript or the rest of the repository. Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```rust
let key = sfi::parse_key_file(&std::fs::read("index.key")?)?;
let index = sfi::WordIndex::build([("chat", "fr"), ("cat", "en"), ("和平", "zh")])?;
std::fs::write("words.sfi", sfi::seal_index(&index, &key, sfi::Suite::Sha384)?)?;

let index = sfi::open_index(&std::fs::read("words.sfi")?, &key)?;
let hits = index.search("chat", "fr", 10)?;
let typed = index.search_typed("chta", "fr", 10)?; // finds mistyped words
```

`search` compares strokes at the same position. `search_typed` is for words that people type: it puts the fewest mistakes first, where a mistake is a missing, extra or wrong letter, or two neighbours swapped. Its first call on an index also builds a letter tree.

From the command line:

```sh
export INDEX_KEY_FILE=index.key
sfi build words.sfi words.txt en
sfi search words.sfi chat fr 10
sfi typed words.sfi chta fr 10   # finds mistyped words
sfi info words.sfi              # needs no key
```

Make a key file once, with `strokepack keygen index.key` or `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

Every sealed file gets a new random nonce, so building twice gives two different files.

`open_index` checks the header, then the tag in constant time, and only then decrypts. After that it still checks every field. A wrong key and a damaged file give the same error. There is no `unsafe` code in this crate, and `Debug` never prints a key. Keys are overwritten when dropped, but the compiler is free to skip that.

## Planes

The crate does not use its own Unicode data. It embeds [`planes.txt`](https://github.com/steleios-tech/strokepack/blob/main/tools/sfi-v3/rust/planes.txt), so every library agrees on every character. The copies in all the libraries are identical; `bun run tools/sfi-v3/planes.ts` writes them, and a test compares them.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit
```

Run the tests inside the repository: they read the shared vectors in `tests/`. On Windows without the MSVC build tools, add `+1.99.1-x86_64-pc-windows-gnu` after `cargo`.

## Dependencies

`Cargo.lock` pins the versions we test with, and `--locked` installs exactly those. A program that uses the library can take newer compatible versions, so it gets security fixes. From RustCrypto: `aes` and `ctr` for the keystream, `hkdf`, `hmac` and `sha2` for the keys and the tag. `getrandom` asks the operating system for each file's nonce. `serde_json` is used only by the tests.
