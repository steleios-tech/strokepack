"""python -m sfi build <out.sfi> <words.txt> [language] [--sha512]
python -m sfi search <in.sfi> <word> [language] [limit]
python -m sfi typed <in.sfi> <word> [language] [limit]
python -m sfi info <in.sfi>

`typed` finds mistyped words. INDEX_KEY_FILE names the key file. `info` needs no key.
A word list has one word per line, or word<TAB>language."""

from __future__ import annotations

import json
import os
import sys
import tempfile

from . import (
    MAX_FILE_BYTES,
    MAX_WORD_LENGTH,
    MAX_WORD_LIST_BYTES,
    SHA384,
    SHA512,
    SfiError,
    Suite,
    WordIndex,
    info,
    open_index,
    parse_key_file,
    parse_word_list,
    seal_index,
)
from .cipher import MAX_KEY_FILE_BYTES


def _read(path: str, limit: int) -> bytes:
    """Reads at most `limit` bytes, so a huge file cannot fill the memory."""
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise SfiError("file is too large")
    return data


def _read_key() -> bytes:
    path = os.environ.get("INDEX_KEY_FILE")
    if not path:
        raise SfiError("set INDEX_KEY_FILE to the key file")
    return parse_key_file(_read(path, MAX_KEY_FILE_BYTES))


def _replace(path: str, data: bytes) -> None:
    """Writes a new file beside the target, flushes it to disk and renames it
    into place, so a crash leaves the old file or the new one, never half."""
    folder, name = os.path.split(path)
    # mkstemp makes a new file that only its owner can read.
    handle, temporary = tempfile.mkstemp(prefix=f"{name}.tmp-", dir=folder or ".")
    try:
        with open(handle, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def _build(path: str, words: str, language: str = "en", *, suite: Suite) -> None:
    # The cheap checks first: a wrong setup should fail before the slow work.
    if not path.endswith(".sfi"):
        raise SfiError("index files must end in .sfi")
    key = _read_key()
    entries, too_long = parse_word_list(_read(words, MAX_WORD_LIST_BYTES), language)
    data = seal_index(WordIndex.build(entries), key, suite)
    _replace(path, data)
    if too_long:
        warning = f"warning: left out {too_long} words of over {MAX_WORD_LENGTH} characters"
        print(warning, file=sys.stderr)
    _print_info(data)


def _search(mode: str, path: str, word: str, language: str = "en", limit: str = "10") -> None:
    if not (limit.isascii() and limit.isdigit() and len(limit) <= 4):
        raise SfiError("limit must be an integer in 1-1000")
    key = _read_key()
    index = open_index(_read(path, MAX_FILE_BYTES), key)
    if mode == "typed":
        for t in index.search_typed(word, language, int(limit)):
            print(f"{t.mistakes}\t{t.word}\t{t.language}")
        return
    for m in index.search(word, language, int(limit)):
        print(f"{m.cosine:.4f}\t{m.word}\t{m.language}")


def _info(path: str) -> None:
    _print_info(_read(path, MAX_FILE_BYTES))


def _print_info(data: bytes) -> None:
    i = info(data)
    out = {"suite": i.suite.name, "words": i.words, "trits": i.trits, "bytes": len(data)}
    print(json.dumps(out))


def main(args: list[str]) -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    try:
        suite = SHA384
        if args[:1] == ["build"] and args[-1] == "--sha512":
            suite, args = SHA512, args[:-1]
        match args:
            case ["build", path, words, *rest] if len(rest) <= 1:
                _build(path, words, *rest, suite=suite)
            case ["search" | "typed" as mode, path, word, *rest] if len(rest) <= 2:
                _search(mode, path, word, *rest)
            case ["info", path]:
                _info(path)
            case _:
                print(__doc__, file=sys.stderr)
                return 2
    except (SfiError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


def command() -> int:
    """The installed `sfi` command."""
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(command())
