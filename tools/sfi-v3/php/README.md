# SFI v3 library (PHP)

A library and command that build, encrypt, open and search word indexes ([format](../../../docs/index-format.md)). It needs PHP 8.3 or newer with the `openssl`, `mbstring` and `hash` extensions, and no Composer packages at run time.

It works on its own, without TypeScript or the rest of this repository: you can copy this folder into your project. Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```php
use Strokepack\Sfi\Entry;
use Strokepack\Sfi\KeyFile;
use Strokepack\Sfi\SealedIndexReader;
use Strokepack\Sfi\SealedIndexWriter;
use Strokepack\Sfi\WordIndex;

$key = KeyFile::parse(file_get_contents('index.key'));
$index = WordIndex::build([new Entry('chat', 'fr'), new Entry('和平', 'zh')]);
file_put_contents('words.sfi', SealedIndexWriter::seal($index, $key));

$index = SealedIndexReader::open(file_get_contents('words.sfi'), $key);
$hits = $index->search('chat', 'fr', 10);
$typed = $index->searchTyped('chta', 'fr', 10); // finds mistyped words
```

`search` compares strokes at the same position. `searchTyped` is for words that people type: it puts the fewest mistakes first, where a mistake is a missing, extra or wrong letter, or two neighbours swapped. Its first call on an index also builds a letter tree.

From the command line, in this folder:

```sh
composer install --no-dev
export INDEX_KEY_FILE=index.key
php bin/sfi build words.sfi words.txt en
php bin/sfi search words.sfi chat fr 10
php bin/sfi typed words.sfi chta fr 10          # finds mistyped words
php bin/sfi info words.sfi                      # needs no key
```

Make a key file once, with `strokepack keygen index.key` or `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

Every sealed file gets a new random nonce, so building twice gives two different files.

`open` checks the header, then the tag in constant time, and only then decrypts, block by block. After that it still checks every field. Every refusal is an `SfiException` whose `problem` says which kind it is. A wrong key and a damaged file give the same one. Keys are left out of stack traces, `var_dump` and `print_r`.

PHP starts afresh for each web request, and opening a large index takes seconds. For a website, search from a long-running worker rather than opening the file on every request.

## Planes

The library reads [`planes.txt`](planes.txt) instead of PHP's own Unicode data, whose version depends on the installation. The copies in all the libraries are identical; `bun run tools/sfi-v3/planes.ts` writes them, and a test compares them.

## Checks

```sh
composer install
composer check   # PHPStan at its strictest level, PHPUnit, composer audit
```

Run the tests inside the repository: they read the shared vectors in `tests/`.
