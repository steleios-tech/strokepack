# SFI v2 reader for PHP

Reads Sealed Flat Index files (`docs/sfi/README.md`) in memory and searches
them with the exact integer ranking of spec §6. All four cipher suites are
supported: `aes-256-ctr` (id 1), `chacha20` (id 2), `aes-256-ctr-sha384`
(id 3) and `aes-256-ctr-sha512` (id 4). The keystreams come from ext-openssl;
HKDF and HMAC (SHA-256, SHA-384 or SHA-512) from ext-hash.

Requires PHP ≥ 8.3 with ext-openssl, ext-mbstring and ext-pcre. No runtime
Composer dependencies; PHPUnit is a dev dependency only.

```php
use LangSphere\Sfi\KeyFile;
use LangSphere\Sfi\SealedIndexReader;
use LangSphere\Sfi\SfiException;

try {
    $key = KeyFile::read('/path/to/index.key');          // 64 hex chars (+ optional \n or \r\n)
    $sealed = SealedIndexReader::openFile('/path/to/words.sfi', $key);
    foreach ($sealed->nearest('brad', 5) as $match) {
        printf("%s M=%d A=%d\n", $match->word, $match->m, $match->a);
    }
} catch (SfiException $e) {
    // Header problems say "not a sealed index: …"; everything after the
    // header (wrong key, tampering, invalid content) says
    // "wrong key or damaged index file".
}
```

Opening runs, in order: header bounds → constant-time HMAC tag check
(`hash_equals`) → decryption → full validation of the decrypted stream.
Keys are marked `#[\SensitiveParameter]`, redacted from `var_dump`/`print_r`
and cannot be serialized; never log them.

Classes (`src/`, namespace `LangSphere\Sfi\`): `KeyFile`, `CipherSuite`,
`SurfaceCipher`, `Trits`, `TritReader`, `LanguagePlane`, `FlatIndex`,
`SearchMatch`, `SealedIndex`, `SealedIndexReader`, `Sfi` (facade),
`SfiException`.

## Tests

```sh
composer install
vendor/bin/phpunit
composer audit
```

The tests check every vector in `docs/sfi/vectors.json` for all four suites
(sub-keys, raw keystream bytes, keystream trits, files, full rankings), refuse
every single-byte change of each file, and cover header, stream and key-file
validation (`tests/Support/TestSealer.php` seals invalid streams with a valid
tag to reach the post-decryption checks).

Memory: trits are held one byte each, so a maximal index (≈615 M trits)
needs several GB; typical word lists need a few MB.
