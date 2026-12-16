# SFI v3 library (Java)

A library and command that build, encrypt, open and search word indexes ([format](../../../docs/index-format.md)). It needs Java 17 or newer and nothing else at run time.

It works on its own, without TypeScript or the rest of this repository: you can copy this folder into your project. Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```java
byte[] key = KeyFile.parse(Files.readAllBytes(Path.of("index.key")));
WordIndex index = WordIndex.build(List.of(new Entry("chat", "fr"), new Entry("和平", "zh")));
byte[] file = SealedIndex.seal(index, key, Suite.SHA384);

index = SealedIndex.open(file, key);
List<Match> hits = index.search("chat", "fr", 10);
List<TypedMatch> typed = index.searchTyped("chta", "fr", 10); // finds mistyped words
```

`search` compares strokes at the same position. `searchTyped` is for words that people type: it puts the fewest mistakes first, where a mistake is a missing, extra or wrong letter, or two neighbours swapped. Its first call on an index also builds a letter tree.

From the command line, in this folder:

```sh
./mvnw -B package          # Windows: mvnw.cmd -B package
export INDEX_KEY_FILE=index.key
java -jar target/sfi-0.1.2.jar build words.sfi words.txt en
java -jar target/sfi-0.1.2.jar search words.sfi chat fr 10
java -jar target/sfi-0.1.2.jar typed words.sfi chta fr 10 # finds mistyped words
java -jar target/sfi-0.1.2.jar info words.sfi   # needs no key
```

The package step runs the tests, which need the repository. In a copied folder, add `-DskipTests`.

Make a key file once, with `strokepack keygen index.key` or `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

Every sealed file gets a new random nonce, so building twice gives two different files.

**On Windows, pass words outside your system's code page on standard input.** Java receives its arguments in that old code page, so a word such as 和平 would arrive damaged. Give `-` as the word instead and send the word as UTF-8. The command refuses a word that visibly arrived damaged, but it cannot notice every change: some letters lose only their accent. The library and the words in a word list are not affected.

`open` checks the header, then the tag in constant time, and only then decrypts, as it reads. After that it still checks every field. Every refusal is an `SfiException` whose `problem()` says which kind it is. A wrong key and a damaged file give the same one. Any number of threads may search one `WordIndex`.

## Planes

The jar contains [`planes.txt`](src/main/resources/strokepack/sfi/planes.txt). The `Character` class is not used, because its Unicode version depends on the Java version. The copies in all the libraries are identical; `bun run tools/sfi-v3/planes.ts` writes them, and a test compares them.

## Checks

```sh
./mvnw -B verify
```

This compiles with every compiler warning as an error and runs the tests, which read the shared vectors in the repository's `tests/`. JUnit is the only dependency, for tests. The Maven version, its checksum and every plugin version are pinned.
