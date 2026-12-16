# Sealed index format (SFI), version 3

An SFI file holds a word index in one or many languages, encrypted so that the ciphertext is still a stream of strokes. It is the format of the word index added in strokepack 0.1.1 (`bun run index` and the libraries in `tools/sfi-v3/`). [Version 2](sfi/README.md), which holds one language plane and at most 243 characters, is still supported by `bun run flat` and `tools/sfi/`. Neither version's readers accept the other's files.

All integers are unsigned and big-endian. A _trit_ is 0, 1 or 2, drawn `\`, `|`, `/`. "In `w` trits" means base 3, most significant trit first.

## File layout

| Offset         | Size        | Field                                                           |
| -------------- | ----------- | --------------------------------------------------------------- |
| 0              | 3           | magic `53 46 49` ("SFI")                                        |
| 3              | 1           | version, `03`                                                   |
| 4              | 1           | cipher suite: `03` or `04`                                      |
| 5              | 4           | number of words, 1 to 5,000,000                                 |
| 9              | 4           | `trits`, the length of the stroke stream, at most 1,000,000,000 |
| 13             | 12          | nonce, random for every file                                    |
| 25             | ⌈trits / 5⌉ | encrypted stroke stream                                         |
| end − tagBytes | tagBytes    | tag: HMAC over every byte before it, never truncated            |

Five trits make a byte, `t0·81 + t1·27 + t2·9 + t3·3 + t4`, so every byte is below 243. The last group is padded with 0. Readers refuse bytes of 243 or more and padding that is not 0.

## Stroke stream, before encryption

`width(n)` is the smallest `w` with `3^w ≥ n`, so it is 0 when `n` is 1.

1. Number of languages − 1, in 4 trits. Then each language code: its length − 2 in 1 trit (2 or 3 letters), and each letter (`a` is 0) in 3 trits. Codes are strictly ascending.
2. Number of characters − 1, in 11 trits (at most 65,536). Then each code point in 13 trits, strictly ascending and never a surrogate (D800 to DFFF).
3. For each word: its language's position in `width(languages)` trits, its length − 1 in 3 trits (1 to 24 characters), and each character's position in `width(characters)` trits.

Readers accept words in any order, and it never changes a search result. Builders use the order [below](#word-order), which makes searches faster. Nothing may follow the last word, and no word may repeat. Two words are the same if they have the same characters on the same planes.

## Planes

Planes are not stored. A reader works them out from the text and the language with [`planes.txt`](../tools/sfi-v3/planes.txt), not with its own Unicode tables: those differ between versions, and two readers could then disagree.

- The `languages` line lists every language a file may use.
- Each other line is `first last plane mark`, with the range in hex. A character in no range is not allowed in a word.
- **Plane** is a plane's code, or a rule: `*latin` is the word's own language. `*han` is `ja` if any character of the word has the mark `ja`, otherwise `zh`. `*arabic` is `ur` if any has the mark `ur`, otherwise `fa` if any has the mark `fa`, otherwise `ar`. `*cyrillic` is `uk` if any has the mark `uk`, otherwise `ru`.
- One index holds at most 65,536 distinct (plane, character) pairs.

## Word order

Builders store similar words side by side, so that a search can skip whole blocks. All six libraries use the same order, so the same word list gives the same file in every language, apart from the nonce and what is encrypted with it. `tests/build-vectors.json` pins it.

1. Drop repeated words, keeping the first. Two words are the same if they have the same characters on the same planes.
2. Give each character a coordinate from 1 to 16, by its code point only. Let `total` be the number of characters in all the words together, `n` the number of times this one is used, and `before` the number of uses of all characters with a lower code point. The coordinate is `1 + ⌊16·(2·before + n) / (2·total)⌋`.
3. Make each word a point with six coordinates: those of its first five characters, with 0 for each one it lacks, and then 10 times its length.
4. Find the point's position on the six-dimensional Hilbert curve with 8 bits per coordinate, using John Skilling's algorithm (_Programming the Hilbert curve_, AIP Conference Proceedings 707, 2004). The bits of the position go from the highest bit to the lowest, and within each bit from the first coordinate to the last.
5. Sort by that position. Words at the same position keep the order of the list.

A search may then split the words into runs of 256 and work out the best score each run could reach, from the characters at each position and the lengths it holds. It can skip a run only if that score is lower than the worst result it would return. `DonutBlocks.lean` proves that this never changes the results.

## Word lists

The `build` commands all read the same list: UTF-8, with one word per line, or a word, a tab and its language code. A byte order mark at the start is dropped, lines may end in `\n` or `\r\n`, and empty lines are ignored. Words of more than 24 characters are left out and counted. Any other bad line stops the build, and the error names the line. A list may be at most 512 MiB.

## Search order

A query is a word and its language, under the same rules as a word in the file. Line up the query and a word character by character, up to the shorter length, and compare the 13 strokes of each pair (the code point in base 3):

- `M` is the number of equal strokes, and `A` is the number of unequal pairs where one stroke is 1.
- The score is `(M + A·√½) / (13·√(query length · word length))`. Planes do not affect it.

Results come in this order, best first:

1. Higher score, decided exactly. With `x = (4M² + 2A²)·len′ − (4M′² + 2A′²)·len` and `y = 4MA·len′ − 4M′A′·len`, the first word is at least as good when `x + y√2 ≥ 0`.
2. Fewer lined-up characters on a different plane from the query's.
3. Code point order, a prefix first.
4. Language code, alphabetically.

Two different words never tie on all four. `tests/search-vectors.json` has worked examples.

The search for mistyped words has [its own order](word-index.md#how-typed-ranks-words), with worked examples in `tests/typed-vectors.json`.

## Keys and encryption

| Suite          | Name                 | Hash in HKDF and HMAC | tagBytes |
| -------------- | -------------------- | --------------------- | -------- |
| `03` (default) | `aes-256-ctr-sha384` | SHA-384               | 48       |
| `04`           | `aes-256-ctr-sha512` | SHA-512               | 64       |

The key file is the one strokepack uses: 64 ASCII hex characters, then at most one `\n` or `\r\n`. It gives the 32-byte master key `K`.

- `encKey = HKDF(K, empty salt, "strokepack/index/v3/enc/<suite name>")`, 32 bytes
- `macKey = HKDF(K, empty salt, "strokepack/index/v3/mac/<suite name>")`, tagBytes bytes
- **Keystream:** AES-256-CTR with `encKey` and the initial block `nonce ‖ 00000000`, encrypting zeros. Skip every byte of 243 or more; each other byte gives five trits, in the packing order above.
- **Encryption:** `c = (p + k) mod 3` for each trit. **Decryption:** `p = (c − k) mod 3`.

A reader must check the header, then the tag in constant time, and only then decrypt. A wrong key and a damaged file give the same error. After decrypting, it must still check every field.

## What it does and doesn't protect

- **Visible without the key:** that it is an index, the suite, the number of words and the total length. Words, characters and languages are encrypted.
- **Any change is detected,** including to the header.
- **An old file is still valid.** The tag doesn't show which of two genuine files is newer. Ship the file in a numbered strokepack release to stop rollbacks.
- **Nonces are random.** Seal at most 2³² files with one key; the chance of any repeat is then about 2⁻³³.
- **The geometry adds no secrecy.** Protection comes only from AES, HMAC and the key.
- This code has not been independently audited, and its cryptography has not been validated under FIPS 140-3.
