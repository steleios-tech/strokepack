"""Strokes a query and a word have in common, compared without rounding."""

from __future__ import annotations

from collections.abc import Iterable
from functools import cmp_to_key

STROKES = 13
PACK = 1024  # above 13 * 24, so packed counts can be added

# Equal strokes * PACK + strokes 45 degrees apart, and the word's length.
Score = tuple[int, int]


def pair(x: int, y: int, strokes: int = STROKES) -> int:
    """The last strokes two code points have in common, as equal * PACK + near."""
    total = 0
    for _ in range(strokes):
        x, a = divmod(x, 3)  # 0 is '\\', 1 is '|', 2 is '/'
        y, b = divmod(y, 3)
        if a == b:
            total += PACK
        elif 1 in (a, b):
            total += 1
    return total


_LOW = 6  # strokes looked up at once
_LOW_STATES = 3**_LOW


class Characters:
    """The characters of an index, ready to be compared with a query's."""

    def __init__(self, characters: Iterable[str]) -> None:
        self._split = [(c, *divmod(ord(c), _LOW_STATES)) for c in characters]
        self._high = {high for _, high, _ in self._split}

    def row(self, query: str) -> dict[str, int]:
        """`pair` of one query character with each character.

        The strokes are compared in two parts, because few parts are distinct.
        """
        q_high, q_low = divmod(ord(query), _LOW_STATES)
        high = {x: pair(q_high, x, STROKES - _LOW) for x in self._high}
        low = [pair(q_low, x, _LOW) for x in range(_LOW_STATES)]
        return {c: high[h] + low[l] for c, h, l in self._split}


def pair_weight(total: int) -> int:
    """Orders pairs of characters exactly as equal + near / sqrt(2) does.

    With at most 13 strokes, 29/41 is close enough. A test checks all 105.
    """
    equal, near = divmod(total, PACK)
    return 41 * equal + 29 * near


def nonneg_sqrt2(x: int, y: int) -> bool:
    """Decides 0 <= x + y * sqrt(2) exactly."""
    if x >= 0:
        return y >= 0 or 2 * y * y <= x * x
    return y > 0 and x * x <= 2 * y * y


def best_first(p: Score, q: Score) -> int:
    """Negative if p is better (proved in formal/Formal/Alignment.lean)."""
    (m, a), (n, b) = divmod(p[0], PACK), divmod(q[0], PACK)
    # (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
    x = (4 * m * m + 2 * a * a) * q[1] - (4 * n * n + 2 * b * b) * p[1]
    y = 4 * m * a * q[1] - 4 * n * b * p[1]
    if not nonneg_sqrt2(x, y):
        return 1
    return 0 if nonneg_sqrt2(-x, -y) else -1


# The weight of every total two characters can have, and back.
WEIGHTS = {
    total: pair_weight(total)
    for total in (m * PACK + a for m in range(STROKES + 1) for a in range(STROKES + 1 - m))
}
TOTALS = {weight: total for total, weight in WEIGHTS.items()}

by_score = cmp_to_key(best_first)
