"""Writes tests/typed-vectors.json: the results `searchTyped` must give.

It shares no code with the libraries. It counts mistakes with the textbook
table and sorts every word.
    python tests/typed_vectors.py tests/typed-vectors.json
"""
import json
import random
import sys

from index_vectors import key, nonce, seal
from search_vectors import ENTRIES, QUERIES, planes


def count(a, b):
    """(mistakes, wrong letters): the fewest of the first, then of the second."""
    t = [[(i + j, 0) for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            wrong = int(a[i - 1] != b[j - 1])
            ways = [
                (t[i - 1][j][0] + 1, t[i - 1][j][1]),
                (t[i][j - 1][0] + 1, t[i][j - 1][1]),
                (t[i - 1][j - 1][0] + wrong, t[i - 1][j - 1][1] + wrong),
            ]
            if i > 1 and j > 1 and a[i - 2 : i] == b[j - 2 : j][::-1]:
                ways.append((t[i - 2][j - 2][0] + 1, t[i - 2][j - 2][1]))
            t[i][j] = min(ways)
    return t[-1][-1]


def ranking(query, entries):
    q, ql = query

    def rank(i):
        w, wl = entries[i]
        mistakes, wrong = count(q, w)
        off = sum(x != y for x, y in zip(planes(q, ql), planes(w, wl)))
        return mistakes, w[0] != q[0], wrong, off, [ord(c) for c in w], wl

    return [[i, rank(i)[0]] for i in sorted(range(len(entries)), key=rank)]


rng = random.Random(1)
word = lambda letters, longest: "".join(rng.choices(letters, k=rng.randint(1, longest)))
MADE = sorted({(word("abc", 7), rng.choice(["en", "fr"])) for _ in range(150)} | {(word("ab", 24), "en") for _ in range(50)})
ALL = ENTRIES + [e for e in MADE if e not in ENTRIES]
ASKED = QUERIES + [("caht", "en"), ("cta", "fr"), ("ca", "en"), ("abababababababababababab", "en")]
ASKED += [(word("abc", 8), "en") for _ in range(30)] + [(word("ab", 24), "fr") for _ in range(10)]

if __name__ == "__main__":
    out = {
        "key": key.hex(),
        "entries": ALL,
        "hex": seal(key, nonce, ALL, 3).hex(),
        "queries": [{"word": w, "language": l, "ranking": ranking((w, l), ALL)} for w, l in ASKED],
    }
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False)
