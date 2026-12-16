# strokepack-sfi (TypeScript and JavaScript)

Private word search that works offline and forgives spelling mistakes.

A library and command that build, encrypt, open and search word indexes ([format](https://github.com/steleios-tech/strokepack/blob/main/docs/index-format.md)). It needs Node.js 22 or newer, or Bun, and no other packages. It does not run in a browser.

```sh
npm install strokepack-sfi       # or: bun add strokepack-sfi
```

Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```ts
import { readFile, writeFile } from "node:fs/promises";
import { openIndex, parseKeyFile, sealIndex, WordIndex } from "strokepack-sfi";

const key = parseKeyFile(await readFile("index.key"));
const words = WordIndex.build([["chat", "fr"], ["cat", "en"], ["和平", "zh"]]);
await writeFile("words.sfi", sealIndex(words, key)); // add "sha512" for SHA-512

const index = openIndex(await readFile("words.sfi"), key);
const hits = index.search("chat", "fr", 10);
const typed = index.searchTyped("chta", "fr", 10); // finds mistyped words
```

`search` compares strokes at the same position. `searchTyped` is for words that people type: it puts the fewest mistakes first, where a mistake is a missing, extra or wrong letter, or two neighbours swapped. Its first call on an index also builds a letter tree.

From the command line:

```sh
export INDEX_KEY_FILE=index.key
npx strokepack-sfi build words.sfi words.txt en
npx strokepack-sfi search words.sfi chat fr 10
npx strokepack-sfi typed words.sfi chta fr 10   # finds mistyped words
npx strokepack-sfi info words.sfi               # needs no key
```

Make a key file once, with `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

`openIndex` checks the header, then the tag in constant time, and only then decrypts. After that it still checks every field. A wrong key and a damaged file give the same error. Every refusal is an `SfiError`, which never contains the key. JavaScript cannot reliably erase a key from memory.

## Planes

The package contains the same table of characters as the other libraries and does not use the Unicode data of Node.js, which depends on its version.

## Building the package

In the repository, `bun run tools/sfi-v3/typescript/build.ts` makes `dist/` from `src/sfi/index.ts` and `src/cli/index.ts`. The tests are in `tests/`.
