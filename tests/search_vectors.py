"""Writes tests/search-vectors.json from docs/index-format.md and tools/sfi-v3/planes.txt alone.

It shares no code with the TypeScript or Rust readers, and ranks with
fractions and 60 decimal digits instead of their integer comparison.
Needs the `cryptography` package: python tests/search_vectors.py tests/search-vectors.json
"""
import json
import pathlib
import sys
from decimal import Decimal, getcontext
from fractions import Fraction

from index_vectors import key, nonce, seal

getcontext().prec = 60
ROOT2 = Decimal(2).sqrt()

RANGES = []
for line in (pathlib.Path(__file__).parent.parent / "tools/sfi-v3/planes.txt").read_text("ascii").splitlines():
    if not line.startswith(("#", "languages")):
        first, last, plane, mark = line.split(" ")
        RANGES.append((int(first, 16), int(last, 16), plane, mark))


def planes(word, language):
    found = [next((p, m) for a, b, p, m in RANGES if a <= ord(c) <= b) for c in word]
    marks = {m for _, m in found}
    rules = {
        "*latin": language,
        "*han": "ja" if "ja" in marks else "zh",
        "*arabic": "ur" if "ur" in marks else "fa" if "fa" in marks else "ar",
        "*cyrillic": "uk" if "uk" in marks else "ru",
    }
    return [rules.get(p, p) for p, _ in found]


def strokes(c):
    cp = ord(c)
    return [cp // 3**i % 3 for i in range(13)]


def rank(query, entry):
    (q, ql), (w, wl) = query, entry
    pairs = [p for a, b in zip(q, w) for p in zip(strokes(a), strokes(b))]
    m = sum(a == b for a, b in pairs)
    a = sum(x != y and 1 in (x, y) for x, y in pairs)
    # Score squared, times 2 * 13^2 * query length. Equal scores give equal
    # fractions, because the square root of 2 is irrational.
    whole, root = Fraction(2 * m * m + a * a, len(w)), Fraction(2 * m * a, len(w))
    dec = lambda f: Decimal(f.numerator) / Decimal(f.denominator)
    off = sum(x != y for x, y in zip(planes(q, ql), planes(w, wl)))
    return (-(dec(whole) + dec(root) * ROOT2), off, [ord(c) for c in w], wl), m, a


ENTRIES = [
    # The same text in several languages, so only the last rules order it.
    *[("chat", l) for l in ("vi", "fr", "en", "de", "zgh")],
    *[("a", l) for l in ("sw", "en", "chr")],
    *[("2026", l) for l in ("tr", "en", "pt")],
    # Equal scores: the letters past the query's length do not count.
    *[(w, "en") for w in ("cat", "cats", "catz", "cata", "car", "act", "tac", "at", "c", "aa", "ab", "ba")],
    *[(w, "fr") for w in ("chien", "été", "être", "Être", "été", "chats")],
    # Scripts two languages share, alone and with the marks that decide them.
    *[(w, "en") for w in ("和平", "和", "平和の", "の", "カタカナ", "中国", "㋐和")],
    *[(w, "en") for w in ("سلام", "سلامت", "پدر", "گل", "ٹھیک", "پٹ", "س", "م")],
    *[(w, "en") for w in ("мир", "мова", "їжак", "і", "м", "Україна", "и")],
    # One script, one language; and scripts with no language of their own.
    *[(w, "en") for w in ("जयपुर", "शांति", "ειρήνη", "שלום", "평화", "สันติ", "ሰላም", "ⵜⴰⵎ", "ܫܠܡ", "ᏣᎳᎩ", "ꦱ")],
    # Emoji, math, special characters, and mixtures.
    *[(w, "en") for w in ("🚀", "🚀🚀", "👍🏽", "∑", "a+b", "x²", "@home", "$", "a-b", "日本語a", "𝔘", "\U0010fffd")],
    ("a+b", "de"),
    ("日本語a", "fr"),
    ("a" * 24, "en"),
    ("z" * 24, "en"),
]
QUERIES = [
    ("chat", "fr"),
    ("chat", "en"),
    ("chat", "hy"),
    ("cat", "en"),
    ("a", "es"),
    ("2026", "tr"),
    ("été", "fr"),
    ("和", "en"),
    ("和の", "en"),
    ("س", "en"),
    ("گل", "en"),
    ("ٹ", "en"),
    ("м", "en"),
    ("мі", "en"),
    ("जय", "en"),
    ("🚀", "de"),
    ("a+b", "de"),
    ("\U0010fffd", "en"),
    ("!", "en"),
    ("a" * 24, "it"),
]


def top(query):
    ranked = sorted((rank(query, e), i) for i, e in enumerate(ENTRIES))
    return [[i, m, a] for (_, m, a), i in ranked]


if __name__ == "__main__":
    assert len(set(ENTRIES)) == len(ENTRIES)
    out = {
        "key": key.hex(),
        "entries": [[w, l, " ".join(planes(w, l))] for w, l in ENTRIES],
        "hex": seal(key, nonce, ENTRIES, 3).hex(),
        "queries": [{"word": w, "language": l, "ranking": top((w, l))} for w, l in QUERIES],
    }
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False)
