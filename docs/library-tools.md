# TypeScript library and tools

Besides the Rust `strokepack` binary, the repository holds a TypeScript library for Bun in `src/`. It implements the stroke script, the language sphere and its planes, word vectors, the flat word index and the Sealed Flat Index (SFI) file format. Command-line scripts in `src/cli/` drive the library; they are wired as `bun run` scripts in the root `package.json`. None of them needs a database or a server. A small browser demo lives in `web/`.

This page explains how to set up the word list, and documents every script. For the concepts, see:

- [stroke-script.md](stroke-script.md): the stroke alphabet, text and byte modes, and the library API.
- [language-planes.md](language-planes.md): how characters are assigned to planes, and the plane list.
- [sfi/README.md](sfi/README.md): the SFI file format and its cipher suites.
- [readers.md](readers.md): SFI readers in six languages.
- [word-index.md](word-index.md): similarity search across languages with `bun run index`.
- [hilbert-order.md](hilbert-order.md): the Hilbert word order for the flat index.
- [typescript-api.md](typescript-api.md): the TypeScript wrapper around the `strokepack` binary (a separate part of `src/`, not covered here).

## Contents

- [Requirements](#requirements)
- [The word list](#the-word-list)
- [Scripts](#scripts)
- [The web demo](#the-web-demo)
- [Security notes](#security-notes)

## Requirements

- **Bun.** CI pins Bun 1.4.4 (`BUN_VERSION` in `.github/workflows/ci.yml`). Install the dependencies from the lockfile:

  ```bash
  bun install --frozen-lockfile
  ```

- **The word list** in `data/`, only for the scripts that read it.

Run every script from the repository root. Bun loads `.env` from the current directory (see `.env.example`).

What each script needs:

| Script | Word list | Other |
|---|---|---|
| `write`, `read` | no | |
| `detect` | no | `config/languages.json` |
| `path`, `neighbors` | yes | `config/languages.json`, `config/wordlist.json` |
| `flat build` | yes | key file in `FLAT_INDEX_KEY_FILE` |
| `flat search` | no | key file in `FLAT_INDEX_KEY_FILE`, an `.sfi` file |
| `flat info` | no | an `.sfi` file |
| `web:build`, `web:serve` | no | |

## The word list

The word list is not in the repository. `data/` is git-ignored. `config/wordlist.json` names the file, its source and its pinned SHA-256:

```json
{
	"language": "en",
	"file": "words_alpha.txt",
	"source": "https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt",
	"sha256": "3ed0c94610d8bcf7c11bbb49c56aa49c7234d32b66824df91f554169e572da48"
}
```

Download it into `data/` and check the hash. On Linux:

```bash
mkdir -p data
curl -fsSL https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt -o data/words_alpha.txt
sha256sum data/words_alpha.txt
```

On macOS, use `shasum -a 256 data/words_alpha.txt`. In PowerShell:

```powershell
New-Item -ItemType Directory -Force data | Out-Null
Invoke-WebRequest https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt -OutFile data/words_alpha.txt
(Get-FileHash -Algorithm SHA256 data/words_alpha.txt).Hash.ToLower()
```

The output must equal the `sha256` value above. The source URL points at a branch, not a fixed commit. If the upstream file changes, the hash no longer matches and the scripts refuse it.

You do not have to trust the manual check. Every script that reads the word list (`flat build`, `path`, `neighbors`) checks the file itself before it uses it:

1. `config/wordlist.json` is validated: `language` is 2-3 lowercase letters, `file` is a plain file name inside `data/` (letters, digits, `_`, `.`, `-`, at most 100 characters, no leading dot, no path), and `sha256` is 64 lowercase hex characters.
2. The file's SHA-256 must equal the pinned value, or the script stops with `word list checksum does not match the pinned sha256`.
3. The file must be valid UTF-8, with one lowercase `a`-`z` word per line (LF or CRLF line endings). Any other line rejects the whole list (`line N is not a lowercase a-z word`).
4. Words longer than 24 characters are skipped and counted. Duplicates are dropped. The list must hold at least one and at most 1,000,000 usable words.

## Scripts

Each script is run as `bun run <script> [arguments]`; Bun passes the arguments through. On failure, every script writes the error to standard error and exits with code 1; `bun run` then also prints `error: script "<name>" exited with code 1`. `flat` writes the error as a JSON log line at level `error`, with the message in the `error` field. `write`, `read`, `detect`, `path` and `neighbors` write the plain message.

| Script | Runs |
|---|---|
| [write and read](#write-and-read) | `src/cli/write.ts` |
| [detect](#detect) | `src/cli/detect.ts` |
| [path and neighbors](#path-and-neighbors) | `src/cli/path.ts` |
| [flat](#flat) | `src/cli/flat.ts` |
| [web:build and web:serve](#webbuild-and-webserve) | `web/build.ts`, `web/serve.ts` |
| [Checks](#checks) | `bun test`, `tsc`, `biome` |

### write and read

```text
bun run write <text>
bun run read <strokes>
```

`write` prints the text in stroke script: 13 strokes per Unicode code point, glyphs separated by single spaces. `read` reverses it. Arguments are joined with single spaces, so quote the input. In a POSIX shell, use single quotes for strokes, because `\` is special inside double quotes.

```bash
bun run write "Hi"
# \\\\\\\\\//\\ \\\\\\\\|\//\
bun run read '\\\\\\\\\//\\ \\\\\\\\|\//\'
# Hi
```

Errors: empty input; more than 10,000 characters or glyphs; for `write`, a control character, unassigned code point or lone surrogate (`unsupported character U+XXXX: …`); for `read`, a glyph that is not exactly 13 of `\ | /` (`glyph N must be exactly 13 of \ | /`) or that decodes to a character that cannot be written. See [stroke-script.md](stroke-script.md) for the alphabet.

### detect

```text
bun run detect <word> <language>
bun run detect --vector <file.json>
```

Shows that a word vector carries its own text and language.

- With a word and a language code, it embeds the word on that language's plane, prints `embedded "<word>" on the <language> plane`, then decodes the vector.
- With `--vector`, it reads a JSON array of 936 finite numbers from a file whose name ends in `.json` and that is at most 1,000,000 bytes.

The decoded output is the text, the language (or `(none: no letters)`), and one line per character: the character, its 13 strokes, its plane, the plane's kind and its slope in degrees. The decoder rejects a vector that is not an exact word embedding, or whose letters lie on more than one language plane.

```bash
bun run detect cat en
```

```text
embedded "cat" on the en plane
text: cat
language: en
  c	\\\\\\\\|\/\\	plane en (language, slope 0.0°)
  a	\\\\\\\\|\|/|	plane en (language, slope 0.0°)
  t	\\\\\\\\||\//	plane en (language, slope 0.0°)
```

Run without arguments, or with `--help`, it prints its usage on stderr and exits with code 2.

### path and neighbors

```text
bun run path <from> <to> [maxExpansions]
bun run neighbors <word> [limit]
```

Both load the word list into memory. The word graph joins two dictionary words that are one character edit apart (substitute, insert or delete one character). An edge's weight is the angle between the two words' unit vectors on the configured language's plane.

`path` finds the path of least total angle from `from` to `to` (A* search, using the direct angle to `to` as the estimate). It prints the path, one line per step with its angle, and a summary: steps, total path angle, direct angle, and the number of words expanded out of the dictionary size. `maxExpansions` is an integer, 1-2,000,000, default 200,000.

`neighbors` prints the dictionary words one edit from `word`, smallest angle first, one per line as `<angle>°<TAB><word>`. `limit` is an integer, 1-1,000, default 20.

```bash
bun run path cat dog
```

```text
cat → dat → dot → dog

  cat → dat	7.03°
  dat → dot	14.08°
  dot → dog	17.86°

3 steps, path 38.96°, direct 23.90°, 39 words expanded (of 370089)
```

A missing argument, an unknown mode or `--help` prints the usage on stderr and exits with code 2, before the word list is read. Errors: a word that is not in the dictionary (`"<word>" is not in the dictionary`); `no path found within N expansions`; `no path: "<to>" is not reachable from "<from>" by one-character edits`.

### flat

```text
bun run flat build <out.sfi> [--cipher <suite>]
bun run flat search <in.sfi> <word> [limit]
bun run flat info <in.sfi>
```

Builds, searches and inspects Sealed Flat Index files. An SFI file holds the word list flattened onto one language plane, encrypted so that the ciphertext is still a stroke stream. The format is specified in [sfi/README.md](sfi/README.md). File names must end in `.sfi`.

**The key.** `build` and `search` read a 256-bit key from the file named by the environment variable `FLAT_INDEX_KEY_FILE`. There is no command-line option for the key or its path. The file must hold exactly 64 hex characters, optionally followed by one LF or CRLF, and at most 128 bytes in all. This is the format `strokepack keygen` writes (see [cli.md](cli.md#keygen)), so one key file can serve both. You can set the variable in `.env` or in the shell:

```bash
strokepack keygen ./keys/flat.key
FLAT_INDEX_KEY_FILE=./keys/flat.key bun run flat build data/en.sfi
```

`*.key` files are git-ignored.

#### flat build

Loads and checks the word list (see [The word list](#the-word-list)), builds the flat word index, seals it with the chosen cipher suite and writes it to `<out.sfi>`. The write goes to a temporary file in the same place and is renamed over the target, so a crash never leaves half a file; an existing file at that path is replaced. It logs `sealed index written` with the suite, word count, alphabet size, byte sizes and durations.

| `--cipher` | Suite id | Notes |
|---|---|---|
| `aes-256-ctr-sha384` | 3 | Default. AES-256-CTR with HKDF and HMAC on SHA-384 (48-byte tag). |
| `aes-256-ctr-sha512` | 4 | AES-256-CTR with HKDF and HMAC on SHA-512 (64-byte tag). |
| `aes-256-ctr` | 1 | AES-256-CTR with HKDF and HMAC on SHA-256 (32-byte tag). |
| `chacha20` | 2 | ChaCha20 (RFC 8439) with HKDF and HMAC on SHA-256 (32-byte tag). Not a CNSA 2.0 algorithm. |

Any other name stops with `cipher must be one of: …`. Any argument after `<out.sfi>` other than `--cipher <suite>` stops with `usage: flat build <out.sfi> [--cipher <name>]`.

#### flat search

Opens `<in.sfi>` with the key and prints the `limit` words most similar to `word` (integer, 1-1,000, default 10), most similar first. The ranking is exact: it compares scores with integer arithmetic only, which [proofs.md](proofs.md) shows matches the cosine order of the words' vectors, and block skipping never changes the result. The suite is read from the file header, so `--cipher` is not needed. The file must be at most 512 MiB. The tag is checked before anything is decrypted; any failure after the header gives the single message `wrong key or damaged index file`.

Each result line holds the cosine to four decimals, the angle in degrees, the counts `M` (aligned strokes that are equal) and `A` (aligned strokes 45° apart), and the word. The ranking is exact integer arithmetic on `M`, `A` and the word length; ties are broken by code point order. The search also logs a `search` line with the suite, word count and durations.

```bash
FLAT_INDEX_KEY_FILE=./keys/flat.key bun run flat search data/en.sfi stroke 5
```

#### flat info

Needs no key. Prints the header as one JSON object (`cipher`, `language`, `words`, `trits`, `bytes`), then the first 60 stored strokes of the ciphertext.

```bash
bun run flat info data/en.sfi
```

#### Benchmark script

`src/cli/flat-bench.ts` is not wired in `package.json`. Run it as `bun run src/cli/flat-bench.ts [sample]` (sample 100-200,000, default 20,000). It compares the flat index with float vectors on the configured word list, using a throwaway random key, and writes nothing to disk. It needs the word list but no key file.

### web:build and web:serve

See [The web demo](#the-web-demo).

### Checks

| Script | Runs |
|---|---|
| `bun run test` | `bun test`. Test files are under `tests/` (`bunfig.toml`). No database or network service is needed. Tests that drive the `strokepack` binary are skipped when `tools/strokepack/target/release/strokepack` has not been built. |
| `bun run typecheck` | `tsc --noEmit` |
| `bun run lint` | `biome check .` |
| `bun run check` | lint, typecheck and tests, in that order, stopping at the first failure |

## The web demo

`web/` is a single-page stroke script converter built from the same library code in `src/`. Type text or paste strokes and the other side updates. It shows the strokes on a paper tape, a sphere of the language planes with each character's strokes lighting up, an encrypt/decrypt panel (AES-256-GCM with a key from a passphrase of at least 12 characters, PBKDF2 with 600,000 iterations), and tables of words and characters. It needs no word list.

```bash
bun run web:build   # writes web/dist/
bun run web:serve   # builds, then serves web/dist/
```

`web:build` deletes and recreates `web/dist/`. It bundles `web/src/main.ts` into `app.js` for the browser, builds `styles.css` with the Tailwind CLI from the dev dependencies, and copies `index.html` with a content hash (first 12 hex characters of SHA-384) appended to the asset URLs, so a browser never shows a stale cached build. `web/dist` is git-ignored.

`web:serve` listens on `127.0.0.1`, port 5173, or the port in the `PORT` environment variable (a whole number from 1 to 65535; anything else stops with exit code 2). It logs one JSON line with the URL, for example `http://127.0.0.1:5173/`. It answers only `GET` for `/`, `/index.html`, `/app.js` and `/styles.css`, `204` for `/favicon.ico`, and `404` for everything else. Responses carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. It is a local preview, not a production server.

The page uses the system's fonts and loads nothing from other sites.

## Security notes

These are the checks the code enforces.

- **Keys never on the command line.** `flat` reads the key only from the file named by `FLAT_INDEX_KEY_FILE`. The key file is checked byte by byte without text decoding: at most 128 bytes, exactly 64 hex characters plus an optional line ending.
- **Pinned word list.** The word-list file name must be a plain name inside `data/`, and its SHA-256 must match `config/wordlist.json` before it is parsed. The scripts fail closed on any mismatch or malformed line.
- **Input limits.**

  | Input | Limit |
  |---|---|
  | `write` text, `read` glyphs | 10,000 code points or glyphs |
  | word (`detect`, word list) | 1-24 characters |
  | `neighbors` limit | 1-1,000 |
  | `path` maxExpansions | 1-2,000,000 |
  | `flat search` limit | 1-1,000 |
  | `.sfi` file read | 512 MiB |
  | `detect --vector` file | 1,000,000 bytes, `.json` only |
  | word list | 1,000,000 words |

- **SFI files.** Paths must end in `.sfi` and may not contain a NUL byte. The tag is verified before decryption, and decrypted data is still range-checked. Every failure after the header reports the same message, so the error is no oracle.
- **Logging.** The logger writes structured JSON. It does not redact fields; the scripts do not pass secrets or keys to it.
- **Web preview.** `web:serve` binds to loopback only and serves a fixed allowlist of four files.
