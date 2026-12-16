# SFI v3 library (Go)

A package and command that build, encrypt, open and search word indexes ([format](../../../docs/index-format.md)), with only Go's standard library.

It works on its own, without TypeScript or the rest of this repository: you can copy this folder into your project. Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```go
key, err := sfi.ParseKeyFile(keyFile)
index, err := sfi.Build([]sfi.Entry{{"chat", "fr"}, {"cat", "en"}, {"和平", "zh"}})
file, err := sfi.Seal(index, key, sfi.SHA384)

index, err = sfi.Open(file, key)
hits, err := index.Search("chat", "fr", 10)
typed, err := index.SearchTyped("chta", "fr", 10) // finds mistyped words
```

`Search` compares strokes at the same position. `SearchTyped` is for words that people type: it puts the fewest mistakes first, where a mistake is a missing, extra or wrong letter, or two neighbours swapped. Its first call on an index also builds a letter tree.

From the command line, in this folder:

```sh
go build ./cmd/sfi                              # makes sfi, or sfi.exe on Windows
export INDEX_KEY_FILE=index.key
./sfi build words.sfi words.txt en
./sfi search words.sfi chat fr 10
./sfi typed words.sfi chta fr 10                # finds mistyped words
./sfi info words.sfi                            # needs no key
```

Make a key file once, with `strokepack keygen index.key` or `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

Every sealed file gets a new random nonce, so building twice gives two different files.

`Open` checks the header, then the tag in constant time, and only then decrypts. After that it still checks every field. Test an error's class with `errors.Is`: `ErrKeyFile`, `ErrNotIndex`, `ErrDamaged` (a wrong key or a changed file, which look the same), `ErrContents` or `ErrArgument`. No error holds the key. An `Index` can be searched from several goroutines at once.

## Planes

The package embeds [`planes.txt`](planes.txt) instead of using the `unicode` package, whose version depends on the Go version. The copies in all the libraries are identical; `bun run tools/sfi-v3/planes.ts` writes them, and a test compares them.

## Checks

```sh
gofmt -l .
go vet ./... && staticcheck ./...
go test ./...
go test -fuzz FuzzContents -fuzztime 30s .
govulncheck ./...
```

Run the tests inside the repository: they read the shared vectors in `tests/`.
