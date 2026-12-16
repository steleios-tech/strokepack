"""Words in runs of 256, with a score per run that none of its words can beat.

A search skips a run that cannot reach the results. Skipping never changes
them (proved in formal/Formal/DonutBlocks.lean).
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import accumulate, zip_longest

from .score import TOTALS, WEIGHTS, Score, best_first

BLOCK_SIZE = 256

Entries = list[tuple[str, str]]


@dataclass(frozen=True, slots=True)
class Block:
    entries: Entries
    lengths: tuple[int, ...]  # that occur, ascending
    columns: tuple[str, ...]  # the distinct characters at each position


def make_blocks(entries: Entries) -> list[Block]:
    out = []
    for start in range(0, len(entries), BLOCK_SIZE):
        part = entries[start : start + BLOCK_SIZE]
        words = [word for word, _ in part]
        columns = tuple("".join(set(c)) for c in zip_longest(*words, fillvalue=""))
        out.append(Block(part, tuple(sorted(set(map(len, words)))), columns))
    return out


def bounds(blocks: list[Block], rows: list[dict[str, int]]) -> dict[Score, list[Block]]:
    """The blocks by a score at least as good as any of their words'.

    `rows` has the strokes each query character shares with each character.
    """
    weights = [{c: WEIGHTS[total] for c, total in row.items()} for row in rows]
    best_of: dict[tuple[Score, ...], Score] = {}
    out: dict[Score, list[Block]] = {}
    for block in blocks:
        # The best pair at each position, as if one word had them all.
        tops = [
            TOTALS[max(map(weight.__getitem__, column))]
            for weight, column in zip(weights, block.columns, strict=False)
        ]
        totals = [0, *accumulate(tops)]
        scores = []
        for length in block.lengths:
            scores.append((totals[min(length, len(rows))], length))
            # Longer words have the same total, so they cannot be better.
            if length >= len(rows):
                break
        key = tuple(scores)
        bound = best_of.get(key)
        if bound is None:
            bound = scores[0]
            for score in scores[1:]:
                if best_first(score, bound) < 0:
                    bound = score
            best_of[key] = bound
        out.setdefault(bound, []).append(block)
    return out
