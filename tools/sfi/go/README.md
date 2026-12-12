# SFI v2 reader for Go

Reads Sealed Flat Index files (spec: `docs/sfi/README.md`) and searches them
with the exact integer ranking. Mirrors `tools/sfi/python`.

```go
key, err := keyfile.Parse(keyFileBytes)          // 64 hex chars + optional \n or \r\n
f, err := sfi.Open(fileBytes, key)               // header -> tag (constant time) -> decrypt -> validate
matches, err := f.Index.Nearest("brad", 10)      // []flat.Match{Word, M, A}
```

Packages: `keyfile` (key files), `surface` (cipher suites, HKDF sub-keys,
keystream trits, HMAC tag), `trits` (packing, strokes), `flat` (index and
search), `sfi` (file format), `sfierr` (typed errors: test with `errors.Is`
against `ErrKeyFile`, `ErrArgument`, `ErrHeader`, `ErrDamaged`, `ErrQuery`,
`ErrStream`). Every failure after the header is `ErrDamaged` with the single
message "wrong key or damaged index file"; the reason is kept in
`(*sfierr.Error).Detail` and never in the message.

## Libraries

- Go standard library: `crypto/aes` + `crypto/cipher` (AES-256-CTR),
  `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`, `unicode` (language plane).
- `golang.org/x/crypto/chacha20` (ChaCha20, RFC 8439, counter 0), pinned in
  `go.mod` / `go.sum` (`golang.org/x/sys` comes with it).

## Tests

```sh
go vet ./...
gofmt -l .
go test ./...
```

The conformance tests read `docs/sfi/vectors.json` and cover all four
suites (hash and tag length, sub-keys, raw keystream bytes, keystream trits,
opening, every query's full ranking, every byte flip, relabelled suites,
wrong tag lengths, unknown suites, version 1, wrong key), key-file
parsing and validation edge cases behind a valid tag.
