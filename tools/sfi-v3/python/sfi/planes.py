"""Which plane each character is on, from the shared table planes.txt.

Python's own `unicodedata` is not used: its Unicode version depends on the
Python version, and then two readers could disagree.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from .errors import SfiError

MAX_WORD_LENGTH = 24

_RULES = frozenset({"*latin", "*han", "*arabic", "*cyrillic"})
_MARKS = frozenset({"-", "ja", "ur", "fa", "uk"})


@dataclass(frozen=True)
class CharInfo:
    plane: str  # a plane's code, or a rule such as "*latin"
    mark: str  # what it decides about the shared scripts in its word, or "-"


class PlaneTable:
    def __init__(self, text: str) -> None:
        head, *rows = [x for x in text.splitlines() if not x.startswith("#")]
        name, *languages = head.split(" ")
        self.languages = frozenset(languages)
        self._first: list[int] = []
        self._last: list[int] = []
        self._info: list[CharInfo] = []
        for row in rows:
            first, last, plane, mark = row.split(" ")
            self._first.append(int(first, 16))
            self._last.append(int(last, 16))
            self._info.append(CharInfo(plane, mark))
        ends = [-1, *self._last]
        if (
            name != "languages"
            or not rows
            or any(a > b for a, b in zip(self._first, self._last, strict=True))
            or any(a <= b for a, b in zip(self._first, ends, strict=False))
            or any(i.plane[0] == "*" and i.plane not in _RULES for i in self._info)
            or any(i.mark not in _MARKS for i in self._info)
        ):
            raise ValueError("broken plane table")

    def info(self, character: str) -> CharInfo | None:
        """None for a character that no word may hold."""
        cp = ord(character)
        at = bisect_right(self._first, cp) - 1
        return self._info[at] if at >= 0 and cp <= self._last[at] else None


@cache
def plane_table() -> PlaneTable:
    path = Path(__file__).with_name("planes.txt")
    return PlaneTable(path.read_text(encoding="ascii"))


def resolve(language: str, marks: Iterable[str]) -> dict[str, str]:
    """The plane each rule stands for, in a word with these marks."""
    found = frozenset(marks)
    return {
        "*latin": language,
        "*han": "ja" if "ja" in found else "zh",
        "*arabic": "ur" if "ur" in found else "fa" if "fa" in found else "ar",
        "*cyrillic": "uk" if "uk" in found else "ru",
    }


def word_planes(word: str, language: str) -> list[str]:
    """The plane of each character of `word`, whose own language is `language`."""
    if not isinstance(word, str) or not isinstance(language, str):
        raise SfiError("word and language must be strings")
    table = plane_table()
    if language not in table.languages:
        raise SfiError("unknown language")
    if not 1 <= len(word) <= MAX_WORD_LENGTH:
        raise SfiError(f"word must be 1-{MAX_WORD_LENGTH} characters long")
    infos = [info for c in word if (info := table.info(c))]
    if len(infos) != len(word):
        raise SfiError(
            "unsupported character in word: no whitespace, controls or unassigned code points"
        )
    rules = resolve(language, (i.mark for i in infos))
    return [rules.get(i.plane, i.plane) for i in infos]
