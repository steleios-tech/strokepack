# SFI readers

> This page covers version 2 files, with one language per file. For the word index added in 0.1.1, with all languages in one file, see [word-index.md](word-index.md).

A Sealed Flat Index (SFI) file holds a word list on one language plane, encrypted so that the ciphertext is still a stroke stream. The project ships readers in six languages: TypeScript (the reference), Python, Go, Rust, PHP and Java. Each one opens a file in memory, checks its tag before decrypting, and searches it with the exact integer ranking. This page shows how to build and test each reader and how to call it. The file format itself is specified in [sfi/README.md](sfi/README.md).

## What every reader does

Opening a file always runs in this order:

1. Check the header bounds (magic `SFI`, version 2, cipher suite, language code, counts, file length).
2. Check the HMAC tag in constant time, **before** decrypting anything. The suite sets the hash and the tag length: HMAC-SHA256 (32 bytes), HMAC-SHA384 (48) or HMAC-SHA512 (64).
3. Decrypt the stroke stream with the file's cipher suite: `aes-256-ctr` (id 1), `chacha20` (id 2), `aes-256-ctr-sha384` (id 3) or `aes-256-ctr-sha512` (id 4).
4. Validate the whole decrypted stream.

A header problem is reported as "not a sealed index". Every failure after the header, whether a wrong key, tampering or invalid content, is reported with the one message `wrong key or damaged index file`. A single message means the reader cannot be used as an oracle.

Searching (`nearest`) takes a query of 1 to 24 letters, marks or digits and a limit of 1 to 1,000. It returns the best words with their counts *M* (equal strokes) and *A* (strokes 45° apart). The ranking uses integers only, and is proved equal to the cosine ranking in `formal/Formal/Proofs.lean` (`rank_correct`; see [proofs.md](proofs.md)).

Key files are 64 hex characters, optionally followed by `\n` or `\r\n`. They are the same format as strokepack key files.

## Shared test vectors

`docs/sfi/vectors.json` holds the conformance vectors. Every reader must pass all of them, byte for byte, for all four cipher suites. They cover:

- each suite's hash and tag length, its HKDF sub-keys, the first keystream bytes and the first keystream trits;
- complete sealed files and the full ranking for each query;
- small indexes on the Georgian, Burmese, Persian and Tibetan planes, for combining marks and right-to-left text.

Each reader's tests also flip every byte of each file and expect a refusal, and they reject unknown suites, version 1 files and wrong keys. They also check that a file relabelled to another suite, a tag of the wrong length and a tag made with another hash are all refused.

> The key in `vectors.json` is a test key. Never use it for real data.

Writers should use characters assigned in Unicode 15.0 or earlier. Every reference reader agrees on those.

## TypeScript (reference)

The reference implementation is in `src/services/flat/`. It can also write files.

**Requirements:** Bun. Install dependencies from the repository root with `bun install`.

**Tests:**

```bash
bun test tests/flat
```

`tests/flat/TestVectors.test.ts` checks `docs/sfi/vectors.json`.

**Usage:**

```ts
import { readFileSync } from "node:fs";
import { SealedIndexFile } from "./src/services/flat/SealedIndexFile.ts";
import { parseKeyFile, SurfaceCipher } from "./src/services/flat/SurfaceCipher.ts";

const key = parseKeyFile(readFileSync("index.key"));
const file = new SealedIndexFile(new SurfaceCipher(key));
const { index, language, cipher } = file.open(readFileSync("words.sfi"));

for (const match of index.nearest("brad", 3)) {
  console.log(match.word, match.score.m, match.score.a, match.cosine);
}
```

`SealedIndexFile.info(bytes)` reads the visible header without a key. To write a file, build an index with `FlatWordIndex.build(words)` and call `seal(index, "en")`; a fresh random nonce is used each time. The cipher suite defaults to `aes-256-ctr-sha384` (AES-256 with SHA-384, as CNSA 2.0 names); pass another suite to choose `aes-256-ctr-sha512`, `aes-256-ctr` or `chacha20`.

## Python

The reader is one module, `tools/sfi/python/sfi.py`. It uses the `cryptography` package for ChaCha20, AES-256-CTR and HKDF; HMAC and SHA-256/384/512 come from the standard library.

**Requirements:** Python 3.11 or newer, and pip; the tests run on 3.12.3. The dependencies are pinned with hashes.

**Install and test** (from the repository root):

```bash
pip install --require-hashes -r tools/sfi/python/requirements.txt
python -m unittest discover -s tools/sfi/python
```

**Usage** (with `tools/sfi/python` on `PYTHONPATH`, or the module copied next to your script):

```python
from pathlib import Path

from sfi import SfiError, open_index, parse_key_file

try:
    key = parse_key_file(Path("index.key").read_bytes())
    index, language = open_index(Path("words.sfi").read_bytes(), key)
    for match in index.nearest("brad", 3):
        print(match.word, match.m, match.a)
except SfiError as error:
    print(error)
```

`open_index` returns the index and the file's language code. Every error is an `SfiError` (a `ValueError`). With the chacha20 file from `vectors.json` the output is `café 38 10`, `bread 47 3` and `dog 33 5`.

## Go

The reader is the Go module `lang/sfi` in `tools/sfi/go`. It uses the standard library plus `golang.org/x/crypto/chacha20`, pinned in `go.mod` and `go.sum`.

**Requirements:** Go 1.27 or newer (the `go` line in `go.mod`).

**Test** (in `tools/sfi/go`):

```bash
go vet ./...
gofmt -l .
go test ./...
```

**Usage:**

```go
package main

import (
	"fmt"
	"os"

	"lang/sfi/keyfile"
	"lang/sfi/sfi"
)

func main() {
	keyBytes, err := os.ReadFile("index.key")
	if err != nil {
		panic(err)
	}
	key, err := keyfile.Parse(keyBytes)
	if err != nil {
		panic(err)
	}
	data, err := os.ReadFile("words.sfi")
	if err != nil {
		panic(err)
	}
	f, err := sfi.Open(data, key)
	if err != nil {
		panic(err)
	}
	matches, err := f.Index.Nearest("brad", 3)
	if err != nil {
		panic(err)
	}
	for _, m := range matches {
		fmt.Println(m.Word, m.M, m.A)
	}
}
```

The module is not published, so use it from another module with a `replace` directive pointing at `tools/sfi/go`. Errors are typed: test them with `errors.Is` against `sfierr.ErrKeyFile`, `ErrArgument`, `ErrHeader`, `ErrDamaged`, `ErrQuery` and `ErrStream`. The reason for an `ErrDamaged` error is kept in `(*sfierr.Error).Detail`, never in the message. `f.Language` and `f.Suite` give the header facts. More detail is in `tools/sfi/go/README.md`.

## Rust

The reader is the library crate `sfi` in `tools/sfi/rust`. It uses RustCrypto crates (`aes`, `ctr`, `chacha20`, `hkdf`, `hmac`, `sha2`) and `unicode-general-category`, all pinned with `=` and locked in `Cargo.lock`. The crate forbids `unsafe` code, and `Debug` never prints key bytes.

**Requirements:** Rust 1.81 or newer (`rust-version` in `Cargo.toml`). On Windows without the MSVC linker, the GNU toolchain works: `cargo +1.99.1-x86_64-pc-windows-gnu test`.

**Test** (in `tools/sfi/rust`):

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The conformance tests read `../../../docs/sfi/vectors.json`, so run them inside the repository.

**Usage** (add `sfi = { path = "tools/sfi/rust" }` to your `Cargo.toml`, adjusting the path):

```rust
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = sfi::parse_key_file(&std::fs::read("index.key")?)?;
    let opened = sfi::open_index(&std::fs::read("words.sfi")?, &key)?;
    for hit in opened.index.nearest("brad", 3)? {
        println!("{} {} {}", hit.word, hit.m, hit.a);
    }
    Ok(())
}
```

`OpenedIndex` also has `language` and `suite`. Errors are `SfiError`: header problems are `NotSealedIndex(HeaderError)`, and the `Corruption` variant says which check failed, for diagnostics. More detail is in `tools/sfi/rust/README.md`.

## PHP

The reader is the Composer package `lang-sphere/sfi` in `tools/sfi/php`, namespace `LangSphere\Sfi`. It has no runtime Composer dependencies; PHPUnit is a dev dependency only.

**Requirements:** PHP 8.3 or newer with ext-openssl, ext-mbstring and ext-pcre, and Composer.

**Install and test** (in `tools/sfi/php`):

```bash
composer install
php vendor/bin/phpunit
composer audit
```

**Usage:**

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use LangSphere\Sfi\KeyFile;
use LangSphere\Sfi\SealedIndexReader;
use LangSphere\Sfi\SfiException;

try {
    $key = KeyFile::read('index.key');
    $sealed = SealedIndexReader::openFile('words.sfi', $key);
    foreach ($sealed->nearest('brad', 3) as $match) {
        printf("%s %d %d\n", $match->word, $match->m, $match->a);
    }
} catch (SfiException $e) {
    echo $e->getMessage(), "\n";
}
```

`SealedIndexReader::open($bytes, $key)` takes the file contents instead of a path. `$sealed->language` and `$sealed->suite` give the header facts. Keys are marked `#[\SensitiveParameter]`, are redacted from `var_dump` and `print_r`, and cannot be serialized. Trits are held one byte each, so a very large index needs several GB of memory; typical word lists need a few MB. More detail is in `tools/sfi/php/README.md`.

## Java

The reader is in `tools/sfi/java`, package `sfi`. It uses only the JDK: `javax.crypto` for AES-256-CTR, ChaCha20 and HmacSHA256/384/512, and HKDF written out per RFC 5869 over the same HMACs. JUnit 5 is used for tests only.

**Requirements:** JDK 24 or newer, with `JAVA_HOME` pointing at it. Both builds refuse an older JDK, and Gradle never downloads one. The Maven and Gradle wrappers are pinned by SHA-256.

**Test** (in `tools/sfi/java`), with either build tool:

```bash
./mvnw -B -q test
./gradlew -q test
```

On Windows use `mvnw.cmd` or `gradlew.bat`. The vectors are read from `../../../docs/sfi/vectors.json`; with Maven you can override the path with `-Dsfi.vectors=<path>`.

**Usage:**

```java
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import sfi.KeyFile;
import sfi.Match;
import sfi.OpenedIndex;
import sfi.SealedIndex;
import sfi.SfiException;

public final class Search {
    public static void main(String[] args) throws Exception {
        try {
            byte[] key = KeyFile.parse(Files.readAllBytes(Path.of("index.key")));
            OpenedIndex opened = SealedIndex.open(Files.readAllBytes(Path.of("words.sfi")), key);
            List<Match> top = opened.index().nearest("brad", 3);
            for (Match m : top) {
                System.out.println(m.word() + " " + m.m() + " " + m.a());
            }
        } catch (SfiException e) {
            System.out.println(e.getMessage());
        }
    }
}
```

All failures throw the checked `SfiException`; `reason()` gives the detail. `OpenedIndex` is a record with `index()`, `language()` and `suite()`. More detail is in `tools/sfi/java/README.md`.

## Checking for updates

`tools/sfi/check-updates.sh` reports outdated pins and known vulnerabilities for every reader. It is read-only: it never upgrades or rewrites a lockfile.

```bash
bash tools/sfi/check-updates.sh
bash tools/sfi/check-updates.sh go rust
```

After any upgrade, read the changelog, re-pin the checksums, and run every reader's tests against `docs/sfi/vectors.json`.

## See also

- [sfi/README.md](sfi/README.md) for the file format.
- [hilbert-order.md](hilbert-order.md) for Hilbert ordering and block skipping in the TypeScript index.
- [security.md](security.md) for the security model.
