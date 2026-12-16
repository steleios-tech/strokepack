# Word index

The word index finds the words whose writing is most like a query, or the words that someone most likely meant when they mistyped one. One index can mix all 46 languages with emoji, math and special characters, and it is stored as one encrypted file.

It was added in 0.1.1, and the search for mistyped words in 0.1.2. The index from 0.1.0 (`bun run flat`, one language per file) still works; see [hilbert-order.md](hilbert-order.md) and [readers.md](readers.md). Their files are not interchangeable.

Devices in the field often need to look things up without a network: part names, fault codes, place names in many languages. strokepack keeps such a list in one encrypted file, and can update it over a slow link by sending only the words that changed. The device then builds its index again from the new list. The [0.1.1 release notes](releases/0.1.1.md#smaller-updates) have measurements.

## Build and search

This page uses the TypeScript command, which needs [Bun](https://bun.sh). The libraries for [other languages](#libraries) have the same command and don't need TypeScript or Bun.

You also need a key file, made by `strokepack keygen` or by `openssl rand -hex 32 > index.key`, and a word list in UTF-8 with one word per line. To give a word its own language, put a tab and the language code after it (`chat<TAB>fr`).

```bash
bun install --frozen-lockfile
export INDEX_KEY_FILE=index.key
bun run index build words.sfi words.txt en     # add --sha512 for SHA-512
bun run index search words.sfi chat fr 10
bun run index typed words.sfi chta fr 10       # finds mistyped words
bun run index info words.sfi                   # needs no key
```

Words of more than 24 characters are left out, and the command says how many. Any other bad line stops the build and names the line.

Anyone who has the key file can read the index and make new ones, so let only its owner read it.

`search` prints the score, the word and its language. `typed` prints the number of mistakes, the word and its language. Both give 10 results unless you ask for another number, up to 1,000.

## Which search to use

- **For words that people type, use `typed`.** It expects missing, extra, wrong and swapped letters.
- **To compare writing, use `search`.** It compares strokes at the same position, so one missing letter shifts all the letters after it. For "cat" it ranks "dog" above "cats".

## How `typed` ranks words

Results come in this order, best first:

1. **Fewest mistakes.** A mistake is a missing letter, an extra letter, a wrong letter, or two neighbours swapped. Swapped letters are not changed again.
2. **The same first letter** as the query.
3. **Fewest wrong letters**, because people drop, double and swap letters more often than they replace them.
4. Then as `search` orders words with the same score: the query's own language first, then code point order.

A letter here is one Unicode character. "é" and "e" are different letters, and so are "C" and "c". A letter's language never counts as a mistake. It uses whole numbers only, so every library gives the same order.

We took 300 real misspellings from each of three public collections and searched 370,000 English words. This is how often the right word was in the first 10 results:

| Collection | `search` | `typed` |
| --- | --- | --- |
| Wikipedia | 26.5% | 98.1% |
| Aspell | 21.5% | 81.9% |
| Birkbeck | 12.3% | 65.3% |

The Birkbeck collection has the hardest misspellings, with many mistakes in one word.

## How `search` compares words

Each character is 13 strokes, its code point in base 3 (see [stroke-script.md](stroke-script.md)). Two words are lined up character by character. Equal strokes count 1, a `|` beside a slanted stroke counts √½, and `\` beside `/` counts 0. The score is divided by the lengths, so a word scores 1 against itself.

- **The language never changes a score.** Both words are turned onto the same plane first, so "chat" scores 1 against "chat" in any language. The language only breaks ties.
- **Scores are about writing, not meaning.** Scores between different scripts say little.
- **The ranking is exact.** It uses whole numbers only, so every machine and every library gives the same order.

## Speed

Every `build` command stores similar words together, along a Hilbert curve, in blocks of 256. A search works out the best score each block could reach and skips the blocks that cannot matter. In the TypeScript library, call `hilbertOrdered()` on a built index to get this order; the other libraries always use it. The results are the same with or without it. `bun run bench <word list>` measures it on your computer, and the [release notes](releases/0.1.1.md) have our numbers.

`typed` sorts the words once, on the first search after opening a file. Words that start alike are then counted together, and a start with too many mistakes rules out all its words. This never changes the results. These are our times for 900 real misspellings against 370,000 English words, on one Windows PC:

| Library | Typical search | 95% finish within | First search |
| --- | --- | --- | --- |
| Rust | 2.7 ms | 10 ms | 74 ms |
| TypeScript | 3.3 ms | 12 ms | 57 ms |
| Java | 3.4 ms | 13 ms | 303 ms |
| Go | 4.0 ms | 19 ms | 91 ms |
| PHP | 20 ms | 217 ms | 189 ms |
| Python | 51 ms | 297 ms | 405 ms |

A word with many mistakes takes longest: up to about 1 second in Python and 0.8 seconds in PHP.

## Libraries

Use the one for your language. Each is complete on its own: it builds, encrypts, opens and searches index files, and its folder can be copied into your project without the rest of this repository. Given the same words, they all store them in the same order and return the same results, and each opens the files of all the others.

| Language | Folder | Needs at run time |
| --- | --- | --- |
| TypeScript | [`tools/sfi-v3/typescript`](../tools/sfi-v3/typescript/README.md), built from `src/sfi/` | Node.js 22 or newer, or Bun |
| Rust | [`tools/sfi-v3/rust`](../tools/sfi-v3/rust/README.md) | RustCrypto crates and `getrandom` |
| Go | [`tools/sfi-v3/go`](../tools/sfi-v3/go/README.md) | nothing else |
| Python | [`tools/sfi-v3/python`](../tools/sfi-v3/python/README.md) | `cryptography` |
| PHP | [`tools/sfi-v3/php`](../tools/sfi-v3/php/README.md) | the standard OpenSSL and mbstring extensions |
| Java 17 or newer | [`tools/sfi-v3/java`](../tools/sfi-v3/java/README.md) | nothing else |

Three of them can be installed as packages, all named `strokepack-sfi`:

```sh
npm install strokepack-sfi              # JavaScript and TypeScript, for Node.js or Bun
cargo add strokepack-sfi                # Rust; the crate is used as `sfi`
pip install strokepack-sfi              # Python; then `import sfi`
```

Each also has a command, `sfi`, with the same `build`, `search`, `typed` and `info`. The Go, PHP and Java libraries are not in a package registry yet, so use them from their folders.

## More

- [File format and security limits](index-format.md)
- [What is proved](proofs.md): `Alignment.lean`, `DonutSearch.lean`, `SealedIndex.lean`, `DonutBlocks.lean` and `Mistakes.lean`
