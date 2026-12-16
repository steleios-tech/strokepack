"""The order a builder stores words in (docs/index-format.md, "Word order").

Similar words sit together, so a search can skip more blocks.
"""

from __future__ import annotations

from collections import Counter

CHARACTERS = 5  # leading characters that place a word; its length is one more
BITS = 8
STEPS = 16  # coordinates the characters are spread over


def hilbert(point: list[int]) -> int:
    """A point's position on the Hilbert curve.

    John Skilling, "Programming the Hilbert curve", AIP Conf. Proc. 707 (2004).
    """
    first, *rest = point
    for bit in range(BITS - 1, 0, -1):
        low = (1 << bit) - 1
        if first >> bit & 1:
            first ^= low
        for i, v in enumerate(rest):
            if v >> bit & 1:
                first ^= low
            else:
                t = (first ^ v) & low
                first ^= t
                rest[i] = v ^ t
    x = [first]
    for v in rest:
        x.append(v ^ x[-1])
    turn = 0
    for bit in range(BITS - 1, 0, -1):
        if x[-1] >> bit & 1:
            turn ^= (1 << bit) - 1
    key = 0
    for bit in range(BITS - 1, -1, -1):
        for v in x:
            key = key << 1 | (v ^ turn) >> bit & 1
    return key


def coordinates(words: list[str]) -> dict[str, int]:
    """1 to STEPS for each character, by its place among all characters used."""
    uses = Counter("".join(words))
    total = uses.total()
    out, before = {}, 0
    for c in sorted(uses):
        out[c] = 1 + STEPS * (2 * before + uses[c]) // (2 * total)
        before += uses[c]
    return out


def in_curve_order(entries: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The same entries, similar words side by side. Ties keep their order."""
    # As a string, because translating one is much faster than a loop.
    steps = str.maketrans({c: chr(v) for c, v in coordinates([w for w, _ in entries]).items()})
    known: dict[tuple[str, int], int] = {}

    def key(entry: tuple[str, str]) -> int:
        word = entry[0]
        at = word[:CHARACTERS].translate(steps), len(word)
        found = known.get(at)
        if found is None:
            start = [ord(c) for c in at[0].ljust(CHARACTERS, "\0")]
            found = known[at] = hilbert([*start, 10 * at[1]])
        return found

    return sorted(entries, key=key)
