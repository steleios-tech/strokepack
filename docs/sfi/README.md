# Sealed Flat Index (SFI) format, version 2

Version 3, with all languages in one file, is described in
[index-format.md](../index-format.md). Both are supported.

An SFI file holds a word list flattened onto one language plane of the
sphere, encrypted so that the ciphertext is still a stroke stream. Any
language can read and write it with standard primitives: SHA-256,
SHA-384 or SHA-512, HMAC, HKDF and one stream cipher, ChaCha20 or
AES-256-CTR (§5). `vectors.json` in
this folder holds conformance vectors for every cipher suite, including
small indexes on the Georgian, Burmese, Persian and Tibetan planes
(`planes`: combining marks and right-to-left text); an implementation is
correct only if it reproduces them byte for byte.
Encryption and decryption always run in the reader's own process: no
service is involved. The reference implementation is TypeScript
(`src/services/flat/`).

Notation: all integers are unsigned big-endian. A _trit_ is 0, 1 or 2,
drawn as `\`, `|`, `/`. "`n` written in `w` trits" means base 3, most
significant trit first, exactly `w` trits.

## 1. Strokes of a character

A Unicode code point is 13 trits (3¹³ = 1,594,323 > 0x10FFFF), most
significant first. Only characters on the **language plane** are allowed:
Unicode general category Letter (L*), Mark (M*) or Number (N*).
Languages ship different Unicode versions, so a character assigned only in
a recent version may be on the plane for one reader and not another.
Readers must accept every such character. Writers may be stricter: the
reference writer also leaves out emoji parts and math letters (such as
U+2135 ℵ), which the sphere puts on other planes; its reader still accepts
them. Writers should use characters assigned in Unicode 15.0 or earlier; every
reference reader (TypeScript, Python, Go, Rust, Java, PHP) agrees on those.

## 2. File layout

| Field      | Size            | Value                                      |
| ---------- | --------------- | ------------------------------------------ |
| magic      | 3               | `53 46 49` ("SFI")                         |
| version    | 1               | `02`                                       |
| suite      | 1               | cipher suite id (§5): `01` – `04`          |
| langLen    | 1               | 2 or 3                                     |
| lang       | langLen         | ASCII `[a-z]{2,3}`                         |
| words      | 4               | number of words, 1 – 5,000,000             |
| trits      | 4               | length of the stroke stream                |
| nonce      | 12              | random, never reused with the same key     |
| ciphertext | ceil(trits / 5) | encrypted stroke stream, packed (§4)       |
| tag        | tagBytes        | HMAC (§5) over every byte before it        |

`tagBytes` is set by the suite: 32 for `01` and `02`, 48 for `03`, 64 for
`04`. The file length must equal
`6 + langLen + 8 + 12 + ceil(trits/5) + tagBytes`. A reader looks up the
suite before it checks the length, and refuses an unknown suite id.
Version 1 files (no suite byte) are not read.

## 3. Plain stroke stream

1. `alphabetSize − 1` in 5 trits (alphabet: 1 – 243 characters)
2. each alphabet code point in 13 trits, strictly ascending
3. per word, in order:
   - `length − 1` in 3 trits (length 1 – 24 characters)
   - each character's alphabet position in 5 trits (must be < alphabetSize)

No trits may remain after the last word. Words must be unique.

## 4. Packing trits into bytes

Five trits per byte: `byte = t0·81 + t1·27 + t2·9 + t3·3 + t4`, so every
byte is 0 – 242. A final partial group is padded with 0 trits. Readers must
reject any byte ≥ 243 and any non-zero padding trit.

## 5. Keys, encryption and tag

- **Key file:** exactly 64 hex characters, optionally followed by `\n` or
  `\r\n`. It decodes to the 32-byte master key `K`. (Same format as
  strokepack key files.) The hex digits are the ASCII bytes `0`–`9`,
  `a`–`f` and `A`–`F`: either case decodes to the same key. Nothing else
  is a digit: no Unicode digits or lookalike letters (Cyrillic `а`,
  full-width `ａ`), no byte order mark, no `0x` prefix, no spaces or tabs,
  and no line ending other than one `\n` or `\r\n`. A reader checks the
  bytes and never normalises or case-folds the text first. The
  `keyFiles` cases in `vectors.json` pin this rule for every reader.
- **Cipher suites:**

  | id   | name                 | keystream | hash    | tagBytes | MAC label                |
  | ---- | -------------------- | --------- | ------- | -------- | ------------------------ |
  | `01` | `aes-256-ctr`        | AES       | SHA-256 | 32       | `mac`                    |
  | `02` | `chacha20`           | ChaCha20  | SHA-256 | 32       | `mac`                    |
  | `03` | `aes-256-ctr-sha384` | AES       | SHA-384 | 48       | `mac/aes-256-ctr-sha384` |
  | `04` | `aes-256-ctr-sha512` | AES       | SHA-512 | 64       | `mac/aes-256-ctr-sha512` |

  - **AES:** AES-256-CTR, initial counter block `nonce ‖ 00 00 00 00`, the
    whole 128-bit block incremented big-endian (a file never needs 2³²
    blocks).
  - **ChaCha20:** RFC 8439 §2.4: 96-bit `nonce`, 32-bit block counter
    starting at **0** (not 1); stop at 2³² blocks.

  `aes-256-ctr-sha384` (`03`) is the default for writers: AES-256 with
  SHA-384 for HKDF and HMAC, the algorithms CNSA 2.0 names. `04` does the
  same with SHA-512. The default only applies when the user names no suite;
  every suite stays available. ChaCha20 (`02`) is fast and constant-time in
  plain software, so it suits IoT devices and phones without AES hardware,
  but it is not a CNSA 2.0 algorithm. AES-256-CTR with SHA-256 (`01`) is
  kept for files written earlier. A reader
  must support every suite it may be given and refuse unknown ids. Ids are
  never reused; a new suite gets a new id and new vectors.
- **Sub-keys:** HKDF with the suite's hash and an empty salt:
  - `encKey = HKDF(K, info = "lang-sphere/surface-cipher/v2/enc/<suite name>")`,
    32 bytes
  - `macKey = HKDF(K, info = "lang-sphere/surface-cipher/v2/<MAC label>")`,
    `tagBytes` bytes

  Suites `01` and `02` share one MAC key; `03` and `04` each have their
  own, so no key is ever used with two hash functions.
- **Keystream trits:** the suite's keystream with `encKey` and the file's
  nonce (the encryption of zero bytes). Read the output bytes in order;
  skip every byte ≥ 243; each remaining byte gives 5 trits (§4 order). Stop
  after `trits` keystream trits. `vectors.json` lists, per suite, its
  `hash`, `tagBytes`, `encKey`, `macKey`, the first 32 keystream bytes and
  the first 40 keystream trits.
- **Encrypt:** `c[i] = (p[i] + k[i]) mod 3`. **Decrypt:**
  `p[i] = (c[i] − k[i]) mod 3`. The ciphertext is a stroke stream of the
  same length, packed as in §4.
- **Tag:** `HMAC-<hash>(macKey, header ‖ ciphertext)`, the full
  `tagBytes` (never truncated). The header includes the suite id, so a file
  cannot be relabelled to another suite.

Readers must check the header bounds first, then verify the tag in
constant time **before decrypting**, then validate the decrypted stream in
full (§3). A tag failure is always reported as the one message
`wrong key or damaged index file`, whatever the cause (no oracle). A stream
that fails §3 after a valid tag could only have been made by a key holder;
readers may report it with the same message or a specific one.

## 6. Similarity (search)

For a query `q` and a word `w`, compare the strokes of the characters in
the same position, for the first `min(|q|, |w|)` characters. Count

- `M`: equal strokes;
- `A`: different strokes where one of them is `|` (trit 1), i.e. 45° apart.

Cosine similarity is `(2M + A·√2) / (26·√(|q|·|w|))`. Rank exactly, with
integers only: `w1` ranks at least as high as `w2` when
`nonnegSqrt2(X, Y)` holds for

    X = (4·M1² + 2·A1²)·|w2| − (4·M2² + 2·A2²)·|w1|
    Y = 4·M1·A1·|w2| − 4·M2·A2·|w1|

where `nonnegSqrt2(x, y)` decides `0 ≤ x + y·√2`:
if `x ≥ 0`: `y ≥ 0 or 2y² ≤ x²`; else `y > 0 and x² ≤ 2y²`. All values fit
in 53 bits. Exact ties are ordered by the words' code points
(lexicographically; a prefix comes first).
This ranking is proved equal to the cosine ranking of the 936-dimensional
vectors in `formal/Formal/Proofs.lean` (`rank_correct`).

## 7. Security notes

- Secrecy and integrity come from the stream cipher (ChaCha20 or
  AES-256-CTR) and HMAC (SHA-256, SHA-384 or SHA-512) only. The stroke geometry gives no secrecy
  (`formal/Twists.lean`, `key_recovered`).
- Each suite derives its own encryption key, so one master key never feeds
  two ciphers.
- Symmetric primitives at these sizes are considered safe against known
  quantum attacks (Grover's algorithm leaves about 128-bit strength).
  Suite `04` (AES-256, SHA-512) matches NIST security level 5 for every
  primitive; the master key is 256 bits in every suite.
- Readers built before suites `03` and `04` refuse those files as unknown
  suites; they never read them with the wrong hash.
- Never reuse a nonce with the same key. Visible to anyone without the
  key: the cipher suite, the language code, the word count and the stream
  length.
- Library mapping: Go `golang.org/x/crypto/chacha20` / `crypto/aes` +
  `crypto/cipher.NewCTR`; Rust `chacha20` / `aes` + `ctr` crates; Java
  `Cipher.getInstance("ChaCha20")` with `ChaCha20ParameterSpec(nonce, 0)` /
  `"AES/CTR/NoPadding"`; PHP `sodium_crypto_stream_xchacha20` is **not**
  the same cipher: use `openssl_encrypt(…, "chacha20", …)` with IV
  `00000000 ‖ nonce` / `"aes-256-ctr"`; Python `cryptography`
  (`tools/sfi/python`); microcontrollers: mbedTLS, wolfSSL or Monocypher
  ChaCha20 with counter 0.
