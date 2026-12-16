# Word index

The word index finds the words whose writing is most like a query. One index can mix all 46 languages with emoji, math and special characters, and it is stored as one encrypted file.

It was added in 0.1.1. The index from 0.1.0 (`bun run flat`, one language per file) still works; see [hilbert-order.md](hilbert-order.md) and [readers.md](readers.md). Their files are not interchangeable.

## Build and search

This page uses the TypeScript command, which needs [Bun](https://bun.sh). The libraries for [other languages](#libraries) have the same command and don't need TypeScript or Bun.

You also need a key file, made by `strokepack keygen` or by `openssl rand -hex 32 > index.key`, and a word list in UTF-8 with one word per line. To give a word its own language, put a tab and the language code after it (`chat<TAB>fr`).

```bash
bun install --frozen-lockfile
export INDEX_KEY_FILE=index.key
bun run index build words.sfi words.txt en     # add --sha512 for SHA-512
bun run index search words.sfi chat fr 10
bun run index info words.sfi                   # needs no key
```

Words of more than 24 characters are left out, and the command says how many. Any other bad line stops the build and names the line.

Anyone who has the key file can read the index and make new ones, so let only its owner read it.

## How words are compared

Each character is 13 strokes, its code point in base 3 (see [stroke-script.md](stroke-script.md)). Two words are lined up character by character. Equal strokes count 1, a `|` beside a slanted stroke counts √½, and `\` beside `/` counts 0. The score is divided by the lengths, so a word scores 1 against itself.

- **The language never changes a score.** Both words are turned onto the same plane first, so "chat" scores 1 against "chat" in any language. The language only breaks ties.
- **Scores are about writing, not meaning.** Scores between different scripts say little.
- **The ranking is exact.** It uses whole numbers only, so every machine and every library gives the same order.

## Speed

Every `build` command stores similar words together, along a Hilbert curve, in blocks of 256. A search works out the best score each block could reach and skips the blocks that cannot matter. In the TypeScript library, call `hilbertOrdered()` on a built index to get this order; the other libraries always use it. The results are the same with or without it. `bun run bench <word list>` measures it on your computer, and the [release notes](releases/0.1.1.md) have our numbers.

## Libraries

Use the one for your language. Each is complete on its own: it builds, encrypts, opens and searches index files, and its folder can be copied into your project without the rest of this repository. Given the same words, they all store them in the same order and return the same results, and each opens the files of all the others.

| Language | Folder | Needs at run time |
| --- | --- | --- |
| TypeScript | `src/services/donut/` in this repository | Bun |
| Rust | [`tools/sfi-v3/rust`](../tools/sfi-v3/rust/README.md) | RustCrypto crates and `getrandom` |
| Go | [`tools/sfi-v3/go`](../tools/sfi-v3/go/README.md) | nothing else |
| Python | [`tools/sfi-v3/python`](../tools/sfi-v3/python/README.md) | `cryptography` |
| PHP | [`tools/sfi-v3/php`](../tools/sfi-v3/php/README.md) | the standard OpenSSL and mbstring extensions |
| Java 17 or newer | [`tools/sfi-v3/java`](../tools/sfi-v3/java/README.md) | nothing else |

They are not on crates.io, PyPI, Packagist or Maven Central yet, so use them from their folders.

## More

- [File format and security limits](index-format.md)
- [What is proved](proofs.md): `Alignment.lean`, `DonutSearch.lean`, `SealedIndex.lean` and `DonutBlocks.lean`
