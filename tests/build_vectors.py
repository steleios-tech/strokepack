"""Writes tests/build-vectors.json from docs/index-format.md and tools/sfi-v3/planes.txt alone.

Every builder must make exactly these files from these entries. It shares no
code with src/ or tools/sfi-v3/.
Needs the `cryptography` package: python tests/build_vectors.py tests/build-vectors.json
"""
import json
import random
import sys
from collections import Counter
from fractions import Fraction
from math import floor

from index_vectors import key, nonce, seal
from search_vectors import planes

BITS = 8


def hilbert(point):
    """The curve index of a point, from Skilling's paper (AIP Conf. Proc. 707, 2004)."""
    x, n = list(point), len(point)
    for bit in range(BITS - 1, 0, -1):
        low = (1 << bit) - 1
        for i in range(n):
            if x[i] >> bit & 1:
                x[0] ^= low
            else:
                t = (x[0] ^ x[i]) & low
                x[0] ^= t
                x[i] ^= t
    for i in range(1, n):
        x[i] ^= x[i - 1]
    t = 0
    for bit in range(BITS - 1, 0, -1):
        if x[-1] >> bit & 1:
            t ^= (1 << bit) - 1
    x = [v ^ t for v in x]
    return int("".join(str(v >> bit & 1) for bit in range(BITS - 1, -1, -1) for v in x), 2)


def build(entries):
    """Drops repeated words, then puts the rest in curve order."""
    words = {}
    for word, language in entries:
        words.setdefault((word, tuple(planes(word, language))), (word, language))
    kept = list(words.values())
    uses = Counter(c for word, _ in kept for c in word)
    total = sum(uses.values())
    step, before = {}, 0
    for c in sorted(uses):
        step[c] = 1 + floor(Fraction(2 * before + uses[c], 2 * total) * 16)
        before += uses[c]
    curve = lambda e: hilbert([*[step[c] for c in e[0][:5]], *[0] * (5 - len(e[0])), 10 * len(e[0])])
    return sorted(kept, key=curve)  # sorted() keeps ties in their first order


def entries():
    """Words in many scripts, with repeats. Seeded, so always the same."""
    r = random.Random(11)
    made = lambda parts, low, high: "".join(r.choice(parts) for _ in range(r.randint(low, high)))
    latin = ["a", "b", "c", "ch", "d", "e", "é", "i", "l", "m", "n", "o", "r", "s", "t", "u", "z", "ß", "1"]
    out = [("a", "en"), ("a", "fr"), ("a", "en"), ("a" * 24, "en"), ("🚀" * 24, "en"), ("\U0010fffd", "en"), ("!", "en")]
    out += [(made(latin, 1, 9)[:24], r.choice(["en", "fr", "de", "vi", "zgh"])) for _ in range(520)]
    for parts in ("अआकखगजयपुरशांति", "和平中国日本語", "のカナ和平", "سلامپدرگٹ", "мирмоваїжакі", "αβγδε", "🚀👍🎉∑+-@"):
        out += [(made(list(parts), 1, 6), r.choice(["en", "fr"])) for _ in range(60)]
    r.shuffle(out)
    return out


if __name__ == "__main__":
    given = entries()
    made = build(given)
    assert 600 < len(made) < len(given) - 20 and len(made) <= 1000
    assert len({w for w, _ in made}) < len(made)  # one text, two languages
    out = {
        "key": key.hex(),
        "nonce": nonce.hex(),
        "words": len(made),
        "files": [{"suite": s, "hex": seal(key, nonce, made, s).hex()} for s in (3, 4)],
        "entries": given,
    }
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False)
