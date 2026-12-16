# SFI v3 library (Python)

A package and command that build, encrypt, open and search word indexes ([format](../../../docs/index-format.md)). It needs Python 3.11 or newer.

It works on its own, without TypeScript or the rest of this repository: you can copy this folder into your project. Given the same words, it stores them in the same order and returns the same results as the libraries in the other languages, and each opens the files of all the others.

```python
import sfi

key = sfi.parse_key_file(open("index.key", "rb").read())
index = sfi.WordIndex.build([("chat", "fr"), ("cat", "en"), ("和平", "zh")])
file = sfi.seal_index(index, key)  # add sfi.SHA512 for SHA-512

index = sfi.open_index(file, key)
hits = index.search("chat", "fr", 10)
```

From the command line, in this folder:

```sh
pip install --require-hashes -r requirements.txt
export INDEX_KEY_FILE=index.key
python -m sfi build words.sfi words.txt en
python -m sfi search words.sfi chat fr 10
python -m sfi info words.sfi                    # needs no key
```

To use it from anywhere, install it with `pip install .` after the line above.

Make a key file once, with `strokepack keygen index.key` or `openssl rand -hex 32 > index.key`, and let only its owner read it. `build` takes one word per line, or a word, a tab and its language code. Add `--sha512` for SHA-512. It writes a new file and then moves it into place, so a failed build leaves the old file as it was.

Every sealed file gets a new random nonce, so building twice gives two different files.

`open_index` checks the header, then the tag in constant time, and only then decrypts. After that it still checks every field. A wrong key and a damaged file give the same error. Every refusal is an `SfiError`, which never contains the key. Python cannot reliably erase a key from memory.

## Planes

The package contains [`planes.txt`](sfi/planes.txt) and does not use `unicodedata`, whose Unicode version depends on the Python version. The copies in all the libraries are identical; `bun run tools/sfi-v3/planes.ts` writes them, and a test compares them.

## Checks

```sh
pip install --require-hashes -r requirements.txt -r requirements-test.txt
ruff format --check . && ruff check .
mypy
pytest
pip-audit --require-hashes --disable-pip -r requirements.txt
```

Run the tests inside the repository: they read the shared vectors in `tests/`.

## Dependencies

`cryptography` provides AES-256-CTR and HKDF; HMAC comes from the standard library. It and the packages it needs are pinned by hash in `requirements.txt`.
