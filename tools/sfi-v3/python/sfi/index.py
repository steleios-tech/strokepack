"""A word index and its search."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from itertools import groupby

from .blocks import Block, bounds, make_blocks
from .errors import SfiError
from .order import in_curve_order
from .planes import MAX_WORD_LENGTH, plane_table, resolve, word_planes
from .score import PACK, STROKES, Characters, Score, best_first, by_score
from .typed import LetterTree, Query

MAX_WORDS = 5_000_000
MAX_ALPHABET = 65_536
MAX_RESULTS = 1_000


@dataclass(frozen=True)
class Entry:
    word: str
    language: str  # of its Latin letters and digits


@dataclass(frozen=True)
class Match:
    word: str
    language: str
    equal: int  # strokes that are equal
    near: int  # strokes that are 45 degrees apart
    cosine: float  # 1 for the same letters in any language; for display only


@dataclass(frozen=True)
class TypedMatch:
    word: str
    language: str
    mistakes: int  # letters missing, extra or wrong, and neighbours swapped


class _TooManyCharactersError(SfiError):
    pass


class WordIndex:
    """Words in file order. `entries` have had their lengths checked.

    Use `WordIndex.build` to make one from your own words.
    """

    def __init__(self, entries: list[tuple[str, str]]) -> None:
        self._entries = entries
        self._characters = Characters(self._check())
        self._blocks = make_blocks(entries)
        # By text, then language; made by the first search that needs it.
        self._sorted: tuple[list[tuple[str, str]], LetterTree] | None = None

    @classmethod
    def build(cls, entries: Iterable[tuple[str, str]]) -> WordIndex:
        """An index of (word, language) pairs, ready to search or to seal.

        A word given again is kept once. Two entries are the same word if their
        characters are on the same planes; the first one wins. The words are
        stored in the order that makes searches fastest.
        """
        try:
            given = [(word, language) for word, language in entries]
        except (TypeError, ValueError):
            raise SfiError("an entry must be a (word, language) pair") from None
        if problem := first_problem(given):
            i, error = problem
            raise SfiError(f"entry {i}: {error}")
        latin = _latin(set().union(*(word for word, _ in given)))
        kept: dict[tuple[str, str], tuple[str, str]] = {}
        for entry in given:
            kept.setdefault(_identity(*entry, latin), entry)
        if not kept:
            raise SfiError("an index needs at least one word")
        if len(kept) > MAX_WORDS:
            raise SfiError(f"an index holds at most {MAX_WORDS} words")
        try:
            return cls(in_curve_order(list(kept.values())))
        except _TooManyCharactersError:
            message = f"an index holds at most {MAX_ALPHABET} different characters"
            raise SfiError(message) from None

    def _check(self) -> frozenset[str]:
        table = plane_table()
        if not {language for _, language in self._entries} <= table.languages:
            raise SfiError("index file: unknown language")
        characters = frozenset().union(*(word for word, _ in self._entries))
        infos = {c: info for c in characters if (info := table.info(c))}
        if len(infos) != len(characters):
            raise SfiError("index file: unsupported character")
        latin = _latin(characters)
        if len({_identity(*entry, latin) for entry in self._entries}) != len(self._entries):
            raise SfiError("index file: repeats a word")

        # Characters of all words that read the rules in the same way.
        marked = {c: i.mark for c, i in infos.items() if i.mark != "-"}
        used: dict[tuple[str, ...], set[str]] = defaultdict(set)
        for word, language in self._entries:
            marks = () if marked.keys().isdisjoint(word) else (marked.get(c, "-") for c in word)
            used[language, *sorted(set(marks))].update(word)
        letters = set()
        for (language, *found), group in used.items():
            rules = resolve(language, found)
            letters |= {(rules.get(p, p), c) for c in group if (p := infos[c].plane)}
        if len(letters) > MAX_ALPHABET:
            raise _TooManyCharactersError("index file: too many characters")
        return characters

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[Entry]:
        return (Entry(*entry) for entry in self._entries)

    def __getitem__(self, i: int) -> Entry:
        return Entry(*self._entries[i])

    def search(self, word: str, language: str, limit: int = 10) -> list[Match]:
        """The `limit` (1-1000) words most similar to `word`, best first.

        The order is the one docs/index-format.md defines.
        """
        return self._search_counted(word, language, limit)[0]

    def _search_counted(self, word: str, language: str, limit: int) -> tuple[list[Match], int]:
        """`search`, and how many words it had to score."""
        _check_limit(limit)
        planes = word_planes(word, language)
        rows = [self._characters.row(q) for q in word]
        best = _Best(limit)
        blocks = bounds(self._blocks, rows)
        count = 0
        for bound in sorted(blocks, key=by_score):
            # The bounds come best first, so no later block can do better.
            if best.worst and best_first(bound, best.worst) > 0:
                break
            for block in blocks[bound]:
                count += len(block.entries)
                best.add(block, rows)

        def tie_break(found: tuple[Score, tuple[str, str]]) -> tuple[int, str, str]:
            text, own = found[1]
            return _off_plane(text, own, planes), text, own

        out: list[Match] = []
        for _, ties in groupby(sorted(best.held, key=by_score), key=by_score):
            group = [(score, entry) for score in ties for entry in best.held[score]]
            for (total, length), (text, own) in sorted(group, key=tie_break):
                equal, near = divmod(total, PACK)
                norm = STROKES * math.sqrt(length * len(word))
                cosine = (equal + near * math.sqrt(0.5)) / norm
                out.append(Match(text, own, equal, near, cosine))
        return out[:limit], count

    def search_typed(self, word: str, language: str, limit: int = 10) -> list[TypedMatch]:
        """The `limit` (1-1000) words that `word` is most likely a typing of.

        Best first: the fewest mistakes, then the same first letter, then the
        fewest wrong letters, then as `search` orders words that score the same.
        Letters are compared without their language.
        """
        _check_limit(limit)
        planes = word_planes(word, language)
        if self._sorted is None:
            entries = sorted(self._entries)
            self._sorted = entries, LetterTree([text for text, _ in entries])
        entries, tree = self._sorted
        query = Query(word)
        found = query.nearest(tree, min(limit, len(entries)))
        # The cheap rules first, to leave few words for the others.
        ranked = sorted((mistakes, entries[i][0][0] != word[0], i) for mistakes, i in found)
        worst = ranked[min(limit, len(ranked)) - 1][:2]
        rest = []
        for mistakes, other_start, i in ranked:
            if (mistakes, other_start) > worst:
                break
            text, own = entries[i]
            ties = query.wrong_letters(text), _off_plane(text, own, planes), text, own
            rest.append((mistakes, other_start, *ties))
        return [TypedMatch(r[-2], r[-1], r[0]) for r in sorted(rest)[:limit]]


def _check_limit(limit: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise SfiError(f"limit must be an integer in 1-{MAX_RESULTS}")


def _off_plane(text: str, language: str, planes: list[str]) -> int:
    """How many lined-up characters are on another plane than the query's."""
    return sum(p != q for p, q in zip(word_planes(text, language), planes, strict=False))


class _Best:
    """The `limit` best words so far, and any that tie with the last of them."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        # By score: many words share one, so only distinct ones are compared.
        self.held: dict[Score, list[tuple[str, str]]] = {}
        self.worst: Score | None = None  # once there are `limit` words
        self._too_low: set[Score] = set()  # what is below `worst` stays below it

    def add(self, block: Block, rows: list[dict[str, int]]) -> None:
        found = defaultdict(list)
        for entry in block.entries:
            text = entry[0]
            total = sum(map(dict.__getitem__, rows, text))  # stops at the shorter
            found[total, len(text)].append(entry)
        changed = False
        for score in found.keys() - self._too_low:
            if self.worst and best_first(score, self.worst) > 0:
                self._too_low.add(score)
            else:
                self.held.setdefault(score, []).extend(found[score])
                changed = True
        if changed:
            self._cut()

    def _cut(self) -> None:
        kept = 0
        self.worst = None
        for score in sorted(self.held, key=by_score):
            if self.worst and best_first(score, self.worst) > 0:
                del self.held[score]
                self._too_low.add(score)
                continue
            kept += len(self.held[score])
            if self.worst is None and kept >= self.limit:
                self.worst = score


def first_problem(entries: Sequence[tuple[str, str]]) -> tuple[int, SfiError] | None:
    """The first entry that cannot be a word, and why."""
    table = plane_table()
    try:
        good = (
            {language for _, language in entries} <= table.languages
            and all(type(w) is str and 1 <= len(w) <= MAX_WORD_LENGTH for w, _ in entries)
            and all(table.info(c) for c in set().union(*(word for word, _ in entries)))
        )
    except TypeError:  # a language that cannot be in a set
        good = False
    if good:  # checking everything at once is much faster than word by word
        return None
    for i, (word, language) in enumerate(entries):
        try:
            word_planes(word, language)
        except SfiError as error:
            return i, error
    return None


def _latin(characters: Iterable[str]) -> set[str]:
    table = plane_table()
    return {c for c in characters if (i := table.info(c)) and i.plane == "*latin"}


def _identity(word: str, language: str, latin: set[str]) -> tuple[str, str]:
    """Equal for two entries that are the same word.

    Only Latin letters and digits take the plane of the word's language, so
    without one the same text is the same word in any language.
    """
    return word, "" if latin.isdisjoint(word) else language
