"""Search for mistyped words: missing, extra, wrong and swapped letters."""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from itertools import pairwise

from .planes import MAX_WORD_LENGTH

# A mistake, in units that leave room for 24 wrong letters below it.
_MISTAKE = 32


class _State:
    """The number of mistakes between one start of a word and the query's.

    Bit i of each number stands for the query's letter i, so one step handles
    the whole query (Hyyrö, "A bit-vector algorithm for computing Levenshtein
    and Damerau edit distances", 2003). Proved in formal/Formal/Mistakes.lean.
    """

    __slots__ = ("_down", "_swap", "_up", "least", "mistakes", "next")

    def __init__(self, mistakes: int, up: int, down: int, swap: int) -> None:
        self.mistakes = mistakes  # against the whole query
        self._up = up  # the count rises by 1 from query letter i - 1 to i
        self._down = down  # it falls by 1
        self._swap = swap  # letters i that, if next, make a useful swap with the last one
        # The fewest against any start of the query. It never falls as letters
        # are added, so a start with too many rules out all its words.
        count = self.least = mistakes
        while up or down:  # from the whole query back to none of it
            top = max(up, down).bit_length() - 1
            count += (down >> top) - (up >> top)
            self.least = min(self.least, count)
            up &= ~(1 << top)
            down &= ~(1 << top)
        self.next: dict[int, _State] = {}  # by the next letter's mask

    def step(self, equal: int, full: int) -> tuple[int, int, int, int]:
        """The next state. `equal` has the query positions of the next letter."""
        up, down = self._up, self._down
        swapped = (self._swap & equal) << 1
        same = (((equal & up) + up) ^ up | equal | down | swapped) & full
        rise = down | full & ~(same | up)
        fall = same & up
        last = full + 1 >> 1
        mistakes = self.mistakes + bool(rise & last) - bool(fall & last)
        rise = (rise << 1 | 1) & full
        fall = fall << 1 & full
        return mistakes, fall | full & ~(same | rise), rise & same, ~same & equal >> 1


# Words from one number up to another that start alike.
_Branches = list[tuple[int, int]]


class LetterTree:
    """Sorted words, and how many letters each shares with the one before.

    Words that start alike are next to each other, so a shared start is counted
    once, and one with too many mistakes rules out all its words.
    """

    def __init__(self, words: list[str]) -> None:
        self.words = words
        self.shared = bytearray(1)
        for last, word in pairwise(words):
            same = 0
            for a, b in zip(last, word, strict=False):
                if a != b:
                    break
                same += 1
            self.shared.append(same)


class Query:
    """Counts mistakes against one query. It works out each state only once."""

    def __init__(self, word: str) -> None:
        self._length = len(word)
        self._full = (1 << len(word)) - 1  # a bit for each letter
        self._masks: dict[str, int] = {}
        for i, c in enumerate(word):
            self._masks[c] = self._masks.get(c, 0) | 1 << i
        self._start = _State(len(word), self._full, 0, 0)
        self._states: dict[tuple[int, int, int, int], _State] = {}

    def _next(self, state: _State, mask: int) -> _State:
        key = state.step(mask, self._full)
        known = self._states.get(key)
        if known is None:
            known = self._states[key] = _State(*key)
        state.next[mask] = known
        return known

    def nearest(self, tree: LetterTree, wanted: int) -> list[tuple[int, int]]:
        """(mistakes, i) of words i, up to the fewest mistakes that give `wanted`."""
        found: list[tuple[int, int]] = []
        waiting: defaultdict[int, _Branches] = defaultdict(list)
        waiting[0] = [(0, len(tree.words))]
        # Words with no mistakes first, then up to one, and so on: every word
        # not found yet has more mistakes than all that are.
        for limit in range(MAX_WORD_LENGTH + 1):
            self._walk(tree, waiting.pop(limit, []), limit, waiting, found)
            if sum(mistakes <= limit for mistakes, _ in found) >= wanted:
                return [f for f in found if f[0] <= limit]
        return found

    def _walk(
        self,
        tree: LetterTree,
        branches: _Branches,
        limit: int,
        waiting: dict[int, _Branches],
        found: list[tuple[int, int]],
    ) -> None:
        """Counts every word of the branches, but leaves what starts with more
        than `limit` mistakes in `waiting`, by how many."""
        words, shared = tree.words, tree.shared
        mask_of = self._masks.get
        for i, end in branches:
            path = [self._start]  # the state after each letter
            same = 0  # letters of the word that `path` has the states for
            while i < end:
                word = words[i]
                del path[same + 1 :]
                state = path[-1]
                for c in word[same:]:
                    mask = mask_of(c, 0)
                    state = state.next.get(mask) or self._next(state, mask)
                    path.append(state)
                    if state.least > limit:
                        # All words that start with these letters wait.
                        start, same = i, len(path) - 1
                        i += 1
                        if i < end and shared[i] >= same:
                            after = word[: same - 1] + chr(ord(word[same - 1]) + 1)
                            i = bisect_left(words, after, i, end)
                        waiting[state.least].append((start, i))
                        break
                else:
                    found.append((state.mistakes, i))
                    i += 1
                if i < end:
                    same = shared[i]

    def wrong_letters(self, word: str) -> int:
        """The fewest wrong letters in any explanation with the fewest mistakes.

        People drop, double and swap letters more often than they replace them.
        """
        masks = [self._masks.get(c, 0) for c in word]
        before: list[int] = []
        previous = [i * _MISTAKE for i in range(self._length + 1)]
        last = 0
        for k, equal in enumerate(masks, 1):
            left = k * _MISTAKE
            row = [left]
            for i in range(self._length):
                across = previous[i] if equal >> i & 1 else previous[i] + _MISTAKE + 1
                left = min(across, previous[i + 1] + _MISTAKE, left + _MISTAKE)
                if i and last >> i & 1 and equal >> (i - 1) & 1:  # `last` starts as 0
                    left = min(left, before[i - 1] + _MISTAKE)
                row.append(left)
            before, previous, last = previous, row, equal
        return previous[-1] % _MISTAKE
