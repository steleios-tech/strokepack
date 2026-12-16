"""Word lists: UTF-8 text, one word per line or word<TAB>language."""

from __future__ import annotations

from .errors import SfiError
from .index import first_problem
from .planes import MAX_WORD_LENGTH

# Check a word list's size against this before reading it into memory.
MAX_WORD_LIST_BYTES = 512 * 1024 * 1024


def parse_word_list(data: bytes, language: str = "en") -> tuple[list[tuple[str, str]], int]:
    """The entries of a word list, and how many words were left out.

    `language` is for lines that name none. Empty lines are ignored, and words
    of over 24 characters are left out and counted. Any other bad line is an
    error that gives its number.
    """
    try:
        text = data.decode("utf-8-sig")  # drops a byte order mark at the start
    except UnicodeDecodeError:
        raise SfiError("word list is not valid UTF-8") from None
    entries: list[tuple[str, str]] = []
    lines: list[int] = []
    too_long = 0
    tabs = 0  # the first line with too many
    for number, line in enumerate(text.split("\n"), 1):
        word, *rest = line.removesuffix("\r").split("\t")
        if not word and not rest:
            continue
        if len(word) > MAX_WORD_LENGTH:
            too_long += 1
            continue
        if len(rest) > 1:
            tabs = number
            break
        entries.append((word, rest[0] if rest else language))
        lines.append(number)
    if problem := first_problem(entries):
        i, error = problem
        raise SfiError(f"word list line {lines[i]}: {error}")
    if tabs:
        raise SfiError(f"word list line {tabs}: too many tabs")
    return entries, too_long
