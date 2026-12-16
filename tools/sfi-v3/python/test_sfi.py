"""Shared vectors, then everything that must be refused."""

import hashlib
import hmac
import json
import math
import os
import pathlib
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import sfi
from sfi.planes import PlaneTable
from sfi.score import Characters, best_first, nonneg_sqrt2, pair, pair_weight
from sfi.writer import seal_with_nonce

HERE = pathlib.Path(__file__).parent
TESTS = HERE.parents[2] / "tests"
INDEX = json.loads((TESTS / "index-vectors.json").read_text("utf-8"))
BUILD = json.loads((TESTS / "build-vectors.json").read_text("utf-8"))
SEARCH = json.loads((TESTS / "search-vectors.json").read_text("utf-8"))
KEY = bytes(range(32))
NONCE = bytes(12)
SUITE_IDS = sorted(sfi.SUITES)


# A writer for wrong files, sharing no code with the reader.


def trits(value, width):
    return [value // 3**i % 3 for i in reversed(range(width))]


def hkdf(name, info, length):
    size = hashlib.new(name).digest_size
    secret = hmac.digest(bytes(size), KEY, name)
    assert length <= size  # one block is enough here
    return hmac.digest(secret, info + b"\1", name)[:length]


def pack(stream):
    padded = stream + [0] * (-len(stream) % 5)
    groups = zip(*[iter(padded)] * 5, strict=True)
    return bytes(int("".join(map(str, g)), 3) for g in groups)


def encrypt(stream, suite):
    s = sfi.SUITES[suite]
    key = hkdf(s.hash, f"strokepack/index/v3/enc/{s.name}".encode(), 32)
    raw = Cipher(algorithms.AES(key), modes.CTR(NONCE + bytes(4))).encryptor()
    secret = [t for b in raw.update(bytes(2 * len(stream) + 99)) if b < 243 for t in trits(b, 5)]
    return pack([(p + k) % 3 for p, k in zip(stream, secret, strict=False)])


def sign(packed, count, words, suite):
    s = sfi.SUITES[suite]
    head = b"SFI" + bytes([3, suite]) + words.to_bytes(4) + count.to_bytes(4) + NONCE
    key = hkdf(s.hash, f"strokepack/index/v3/mac/{s.name}".encode(), s.tag_bytes)
    return head + packed + hmac.digest(key, head + packed, s.hash)


def seal(stream, words, suite=3):
    return sign(encrypt(stream, suite), len(stream), words, suite)


def language(code):
    return trits(len(code) - 2, 1) + [t for c in code for t in trits(ord(c) - 97, 3)]


def start(code, *characters):
    out = trits(0, 4) + language(code) + trits(len(characters) - 1, 11)
    return out + [t for cp in characters for t in trits(cp, 13)]


ONE = trits(0, 3)  # a word of one character, when there is one to choose from
SAMPLE = start("en", 97, 98) + [0, 0, 0, 0] + [0, 0, 1, 0, 1]  # "a", "ab"


# Vectors


@pytest.mark.parametrize("v", INDEX["files"], ids=lambda v: f"{v['suite']}-{len(v['entries'])}")
def test_files_open(v):
    data = bytes.fromhex(v["hex"])
    index = sfi.open_index(data, KEY)
    assert [[e.word, e.language] for e in index] == v["entries"]
    i = sfi.info(data)
    assert (i.suite, i.words) == (sfi.SUITES[v["suite"]], len(v["entries"]))


def test_planes():
    for word, code, planes in SEARCH["entries"]:
        assert " ".join(sfi.word_planes(word, code)) == planes


@pytest.mark.parametrize("q", SEARCH["queries"], ids=lambda q: f"{q['word']}-{q['language']}")
def test_rankings_at_every_limit(q):
    index = sfi.open_index(bytes.fromhex(SEARCH["hex"]), KEY)
    want = [(*SEARCH["entries"][i][:2], m, a) for i, m, a in q["ranking"]]
    for limit in range(1, len(want) + 2):
        found = index.search(q["word"], q["language"], limit)
        assert [(m.word, m.language, m.equal, m.near) for m in found] == want[:limit]
    for m in found:
        norm = 13 * math.sqrt(len(m.word) * len(q["word"]))
        assert math.isclose(m.cosine, (m.equal + m.near / math.sqrt(2)) / norm)


# Building


def built():
    return sfi.WordIndex.build(BUILD["entries"])


@pytest.mark.parametrize("v", BUILD["files"], ids=lambda v: str(v["suite"]))
def test_files_are_the_same_as_from_any_builder(v):
    index = built()
    assert len(index) == BUILD["words"]
    file = seal_with_nonce(index, KEY, sfi.SUITES[v["suite"]], bytes.fromhex(BUILD["nonce"]))
    assert file == bytes.fromhex(v["hex"])


@pytest.mark.parametrize("suite", [sfi.SHA384, sfi.SHA512], ids=lambda s: s.name)
def test_sealed_files_open_again(suite):
    index = built()
    file, again = (sfi.seal_index(index, KEY, suite) for _ in range(2))
    assert file[13:25] != again[13:25]  # never the same nonce
    assert file[25:] != again[25:]
    assert list(sfi.open_index(file, KEY)) == list(index)


def test_skipping_blocks_never_changes_a_result():
    """With a limit of every word nothing is skipped, so that ranking is the
    full one. Smaller limits must give its start while scoring fewer words."""
    index = built()
    skipped = 0
    for word, code in BUILD["entries"][::9]:
        every, scored = index._search_counted(word, code, 1000)
        assert len(every) == scored == len(index)
        for limit in (1, 2, 10, 50, 300, 600):
            found, scored = index._search_counted(word, code, limit)
            assert found == every[:limit]
            skipped += len(index) - scored
    assert skipped > 0


def test_rows_are_pairs():
    characters = "aß和🚀\U0010fffd"
    for q in "bé中\0\U0010ffff":
        row = Characters(characters).row(q)
        assert row == {c: pair(ord(q), ord(c)) for c in characters}


def test_pair_weight_orders_every_pair_exactly():
    pairs = [m * 1024 + a for m in range(14) for a in range(14 - m)]
    assert len(pairs) == 105
    for p in pairs:
        for q in pairs:
            heavier = (pair_weight(q) > pair_weight(p)) - (pair_weight(q) < pair_weight(p))
            assert heavier == best_first((p, 1), (q, 1))


@pytest.mark.parametrize(
    "entry",
    [
        ("", "en"),
        ("a b", "en"),
        ("a" * 25, "en"),
        ("a", "xx"),
        ("a", "emoji"),
        (None, "en"),
        (["a"], "en"),
        ("a", None),
        ("a", []),
        ("\ud800", "en"),
    ],
)
def test_bad_entries(entry):
    with pytest.raises(sfi.SfiError, match=r"^entry 1: "):
        sfi.WordIndex.build([("fine", "en"), entry])


def test_building_limits():
    for bad in ([], [("a",)], [5], ["abc"]):
        with pytest.raises(sfi.SfiError, match=r"at least one word|pair"):
            sfi.WordIndex.build(bad)
    # A repeated word is kept once, with the first one's language.
    index = sfi.WordIndex.build([("क", "fr"), ("क", "en"), ("क", "fr")])
    assert list(index) == [sfi.Entry("क", "fr")]
    with pytest.raises(sfi.SfiError, match="32 bytes"):
        sfi.seal_index(index, KEY[1:])


def test_word_lists():
    a24 = "a" * 24
    text = f"\ufeffchat\tfr\r\nchat\n\n\r\nशांति\n{a24}\n{'🚀' * 25}"
    entries, too_long = sfi.parse_word_list(text.encode())
    assert entries == [("chat", "fr"), ("chat", "en"), ("शांति", "en"), (a24, "en")]
    assert too_long == 1
    assert sfi.parse_word_list(b"") == ([], 0)


@pytest.mark.parametrize(
    ("text", "code", "message"),
    [
        (b"fine\n\nnot fine", "en", "line 3: unsupported character"),
        (b"a\ten\tx", "en", "line 1: too many tabs"),
        (b"a b\na\ten\tx", "en", "line 1: unsupported character"),
        (b"a\n\ten", "en", "line 2: word must be 1-24"),
        (b"a\txx", "en", "line 1: unknown language"),
        (b"a\t", "en", "line 1: unknown language"),
        (b"a", "EN", "line 1: unknown language"),
        (b"a\rb", "en", "line 1: unsupported character"),
        (b"caf\xe9", "en", "not valid UTF-8"),
    ],
)
def test_bad_word_lists(text, code, message):
    with pytest.raises(sfi.SfiError, match=message):
        sfi.parse_word_list(text, code)


# Refusals


@pytest.mark.parametrize("suite", SUITE_IDS)
def test_any_changed_bit_is_refused(suite):
    good = seal(SAMPLE, 2, suite)
    assert [e.word for e in sfi.open_index(good, KEY)] == ["a", "ab"]
    for i in range(len(good) * 8):
        bad = bytearray(good)
        bad[i // 8] ^= 1 << i % 8
        # Never "index file": nothing may be decrypted before the tag.
        with pytest.raises(sfi.SfiError, match=r"^(not a sealed index|wrong key or damaged)"):
            sfi.open_index(bytes(bad), KEY)


@pytest.mark.parametrize("suite", SUITE_IDS)
def test_any_other_length_is_refused(suite):
    good = seal(SAMPLE, 2, suite)
    for bad in [*(good[:n] for n in range(len(good))), good + b"\0"]:
        with pytest.raises(sfi.SfiError):
            sfi.open_index(bad, KEY)


def test_wrong_key_and_relabelled_suite():
    good = seal(SAMPLE, 2, 3)
    relabelled = good[:4] + b"\4" + good[5:] + bytes(16)
    for data, key in [(good, bytes(32)), (relabelled, KEY)]:
        with pytest.raises(sfi.SfiError, match=r"^wrong key or damaged index file$"):
            sfi.open_index(data, key)
    with pytest.raises(sfi.SfiError, match="32 bytes"):
        sfi.open_index(good, KEY[1:])


@pytest.mark.parametrize(
    ("at", "value", "message"),
    [
        (0, b"sfi", "wrong magic"),
        *[(3, bytes([v]), f"unsupported version {v}") for v in (0, 1, 2, 4, 255)],
        *[(4, bytes([s]), f"unknown cipher suite {s}") for s in (0, 1, 2, 5, 255)],
        *[(5, n.to_bytes(4), "bad word count") for n in (0, 5_000_001, 2**32 - 1)],
        *[(9, n.to_bytes(4), "too long") for n in (1_000_000_001, 2**32 - 1)],
        *[(9, n.to_bytes(4), "length does not match") for n in (0, 1000, 10**9)],
    ],
)
def test_bad_headers(at, value, message):
    good = seal(SAMPLE, 2)
    bad = good[:at] + value + good[at + len(value) :]
    for read in (sfi.info, lambda d: sfi.open_index(d, KEY)):
        with pytest.raises(sfi.SfiError, match=f"^not a sealed index: .*{message}"):
            read(bad)


TWO = trits(1, 4) + language("en") + language("fr") + trits(0, 11)


@pytest.mark.parametrize("suite", SUITE_IDS)
@pytest.mark.parametrize(
    ("message", "words", "stream"),
    [
        ("ends early", 1, []),
        ("ends early", 2, start("en", 97) + ONE),
        ("ends early", 5_000_000, start("en", 97) + ONE),
        ("unknown language", 1, start("xx", 97) + ONE),
        ("bad language code", 1, trits(0, 4) + [0] + trits(26, 3) + trits(0, 3)),
        ("bad language code", 1, trits(0, 4) + [2]),
        ("not in order", 1, trits(1, 4) + language("fr") + language("en")),
        ("not in order", 1, trits(1, 4) + language("en") + language("en")),
        ("too many characters", 1, trits(0, 4) + language("en") + trits(65_536, 11)),
        ("bad character list", 1, start("en", 0x110000)),
        ("bad character list", 1, start("en", 0xD800, 0xDC00)),
        ("bad character list", 1, start("en", 97, 97)),
        ("bad character list", 1, start("en", 98, 97)),
        ("unsupported character", 1, start("en", 0x20) + ONE),
        ("unsupported character", 1, start("en", 0x378) + ONE),
        ("bad language number", 1, TWO + trits(97, 13) + [2] + ONE),
        ("word is too long", 1, start("en", 97) + trits(24, 3)),
        ("bad character number", 1, start("en", 97, 98) + ONE + [2]),
        ("repeats a word", 2, start("en", 97) + ONE + ONE),
        # A Hindi letter has its own plane, so "en" and "fr" are the same word.
        ("repeats a word", 2, TWO + trits(0x915, 13) + [0, *ONE, 1, *ONE]),
        ("left over", 1, start("en", 97) + ONE + [0]),
    ],
)
def test_signed_files_with_bad_contents(message, words, stream, suite):
    with pytest.raises(sfi.SfiError, match=f"^index file: .*{message}"):
        sfi.open_index(seal(stream, words, suite), KEY)


def test_signed_files_at_the_edge_open():
    both = seal(TWO + trits(97, 13) + [0, *ONE, 1, *ONE], 2)
    assert [e.language for e in sfi.open_index(both, KEY)] == ["en", "fr"]
    longest = seal(start("zgh", 97) + trits(23, 3), 1, 4)
    assert sfi.open_index(longest, KEY)[0] == sfi.Entry("a" * 24, "zgh")


def test_signed_files_with_bad_packing():
    stream = start("en", 97) + ONE
    good = encrypt(stream, 3)
    assert len(stream) % 5
    for bad, message in [
        (good[:-1] + bytes([good[-1] + 1]), "padding"),
        (b"\xf3" + good[1:], "trit group"),
        (b"\xff" + good[1:], "trit group"),
    ]:
        with pytest.raises(sfi.SfiError, match=message):
            sfi.open_index(sign(bad, len(stream), 1, 3), KEY)


def test_too_many_letters():
    """65,536 characters fit; the same Latin letter in a second language does not."""
    table = sfi.planes.plane_table()
    usable = [c for c in map(chr, range(0x110000)) if table.info(c)]
    entries = [(c, "en") for c in usable[:65_536]]
    assert len(sfi.WordIndex(entries)) == 65_536
    entries.append(("a", "fr"))
    with pytest.raises(sfi.SfiError, match="too many characters"):
        sfi.WordIndex(entries)
    with pytest.raises(sfi.SfiError, match="at most 65536 different characters"):
        sfi.WordIndex.build(entries)


HEX = KEY.hex()


@pytest.mark.parametrize("text", [HEX, HEX.upper(), HEX + "\n", HEX + "\r\n"])
def test_key_files(text):
    assert sfi.parse_key_file(text.encode()) == KEY


@pytest.mark.parametrize(
    "text",
    [
        "",
        HEX[1:],
        HEX + "0",
        HEX + "\n\n",
        HEX + "\r",
        " " + HEX,
        "0x" + HEX,
        "﻿" + HEX,
        HEX[:63] + "g",
        HEX[:62] + "а",  # Cyrillic, 2 bytes
        HEX + "\n" + " " * 100,
    ],
)
def test_bad_key_files(text):
    with pytest.raises(sfi.SfiError, match="64 hex") as error:
        sfi.parse_key_file(text.encode())
    assert HEX[:20] not in str(error.value)


def test_bad_queries():
    index = sfi.open_index(seal(SAMPLE, 2), KEY)
    for limit in (0, 1001, -1, 1.0, "1", True, None):
        with pytest.raises(sfi.SfiError, match="limit"):
            index.search("a", "en", limit)
    for word in ("", "a b", "\t", "a" * 25, "\ud800", "͸", None, 5):
        with pytest.raises(sfi.SfiError, match="word"):
            index.search(word, "en")
    for code in ("", "xx", "EN", "math", "*latin", None, []):
        with pytest.raises(sfi.SfiError, match="language"):
            index.search("a", code)
    assert len(index.search("中🚀", "en")) == 2  # not in the index, still allowed


def test_exact_comparison():
    assert nonneg_sqrt2(0, 0)
    assert nonneg_sqrt2(665_857, -470_832)  # less than 0.000001 above 0
    assert not nonneg_sqrt2(-665_857, 470_832)
    assert not nonneg_sqrt2(-1, 0)
    assert best_first((26 * 1024 + 4, 4), (13 * 1024 + 2, 1)) == 0
    assert best_first((1024, 1), (1, 1)) == -1
    assert best_first((1, 1), (1024, 1)) == 1


@pytest.mark.parametrize(
    "text",
    [
        "languages en",
        "codes en\n61 7a *latin -",
        "languages en\n7a 61 *latin -",
        "languages en\n61 7a *latin -\n7a 7b special -",
        "languages en\n61 7a *greek -",
        "languages en\n61 7a *latin xx",
        "languages en\n61 7a *latin",
        "languages en\nzz 7a *latin -",
    ],
)
def test_broken_plane_tables(text):
    with pytest.raises(ValueError):
        PlaneTable(text)


# Command line


def run(*args, key=None):
    env = {k: v for k, v in os.environ.items() if k != "INDEX_KEY_FILE"}
    if key:
        env["INDEX_KEY_FILE"] = str(key)
    return subprocess.run(
        [sys.executable, "-m", "sfi", *map(str, args)],
        cwd=HERE,
        env=env,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def test_build_command(tmp_path):
    key, words, file = tmp_path / "key", tmp_path / "words.txt", tmp_path / "a.sfi"
    key.write_text(HEX)
    words.write_bytes("chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n".encode())
    for flags, suite in [((), sfi.SHA384), (("--sha512",), sfi.SHA512)]:
        done = run("build", file, words, *flags, key=key)
        assert (done.returncode, done.stderr) == (0, "")
        built = json.loads(done.stdout)
        assert (built["suite"], built["words"]) == (suite.name, 5)
        found = run("search", file, "chat", "fr", 3, key=key).stdout
        assert found == "1.0000\tchat\tfr\n1.0000\tchat\ten\n0.9808\tchar\ten\n"
        found = run("typed", file, "chta", "fr", 3, key=key).stdout
        assert found == "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n"

    long = tmp_path / "long.txt"
    long.write_text(f"{'a' * 24}\n{'a' * 25}\n")
    done = run("build", tmp_path / "long.sfi", long, key=key)
    assert json.loads(done.stdout)["words"] == 1
    assert "left out 1 words" in done.stderr

    # A failed build keeps the old file and leaves nothing behind.
    before = file.read_bytes()
    bad, empty = tmp_path / "bad.txt", tmp_path / "empty.txt"
    bad.write_text("fine\n\nnot fine\n")
    empty.write_text("\n")
    # Renaming onto a folder that is not empty is the last step that can fail.
    (tmp_path / "folder.sfi" / "inside").mkdir(parents=True)
    for args, env, code, message in [
        ((file, bad), key, 1, "word list line 3: "),
        ((file, empty), key, 1, "at least one word"),
        ((file, tmp_path / "none"), key, 1, "error"),
        ((words, words), key, 1, "end in .sfi"),
        ((file, words, "xx"), key, 1, "unknown language"),
        ((file, words), None, 1, "INDEX_KEY_FILE"),
        ((tmp_path / "folder.sfi", words), key, 1, "error"),
        ((file,), key, 2, "python -m sfi"),
        ((file, "--sha512"), key, 2, "python -m sfi"),
    ]:
        done = run("build", *args, key=env)
        assert done.returncode == code, done.stderr
        assert message in done.stderr
        assert "Traceback" not in done.stderr
        assert HEX[1:] not in done.stderr
    assert file.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp-*"))


def test_command_line(tmp_path):
    file, key = tmp_path / "a.sfi", tmp_path / "a.key"
    file.write_bytes(bytes.fromhex(SEARCH["hex"]))
    key.write_text(HEX)
    done = run("search", file, "和", "en", 1, key=key)
    assert (done.returncode, done.stdout) == (0, "1.0000\t和\ten\n")
    done = run("info", file)
    assert json.loads(done.stdout)["words"] == len(SEARCH["entries"])

    key.write_text(HEX[1:])
    big = tmp_path / "big.key"
    big.write_text("0" * 129)
    for args, env, code, message in [
        (("search", file, "a"), None, 1, "INDEX_KEY_FILE"),
        (("search", file, "a"), key, 1, "64 hex"),
        (("search", file, "a"), big, 1, "too large"),
        (("search", file, "a", "en", "x"), key, 1, "limit"),
        (("search", file, "a"), tmp_path / "none", 1, "error"),
        (("info", key), None, 1, "not a sealed index"),
        ((), None, 2, "INDEX_KEY_FILE"),
        (("search", file, "a", "en", "1", "more"), key, 2, "python -m sfi"),
        (("typed", file, "a"), None, 1, "INDEX_KEY_FILE"),
        (("typed", file), key, 2, "python -m sfi"),
        (("typed", file, "a", "en", "1", "more"), key, 2, "python -m sfi"),
    ]:
        done = run(*args, key=env)
        assert done.returncode == code, done.stderr
        assert message in done.stderr
        assert "Traceback" not in done.stderr
        assert HEX[1:] not in done.stderr


# Mistyped words

TYPED = json.loads((TESTS / "typed-vectors.json").read_text("utf-8"))


def english(*words):
    return sfi.WordIndex.build((w, "en") for w in words)


def typed(index, word):
    return [(m.word, m.mistakes) for m in index.search_typed(word, "en")]


def test_typed_vectors():
    # The second index has the same words in the order this library stores them.
    opened = sfi.open_index(bytes.fromhex(TYPED["hex"]), bytes.fromhex(TYPED["key"]))
    indexes = [opened, sfi.WordIndex.build(TYPED["entries"])]
    assert len(TYPED["queries"]) >= 60
    for q in TYPED["queries"]:
        want = [(*TYPED["entries"][i], mistakes) for i, mistakes in q["ranking"]]
        assert len(want) == len(opened)
        for limit in (1, 2, 7, 50, len(want), len(want) + 1):
            for index in indexes:
                found = index.search_typed(q["word"], q["language"], limit)
                assert [(m.word, m.language, m.mistakes) for m in found] == want[:limit]


def test_a_mistyped_word_is_nearer_than_another_word():
    index = english("dog", "cats")
    assert index.search("cat", "en", 1)[0].word == "dog"
    assert typed(index, "cat") == [("cats", 1), ("dog", 3)]


def test_mistakes_then_first_letter_then_wrong_letters():
    index = english("bat", "cut", "cats", "cat", "cot", "coats", "at")
    want = ["cat", "cats", "cot", "cut", "at", "bat", "coats"]
    assert [word for word, _ in typed(index, "cat")] == want


@pytest.mark.parametrize(
    ("word", "query", "mistakes"),
    [
        ("cat", "Cat", 1),
        ("café", "cafe", 1),
        ("café", "café", 2),
        ("а", "a", 1),  # the word is Cyrillic
        ("👍🏽", "👍", 1),
        ("ca", "ac", 1),
        ("abc", "ca", 3),  # swapped letters are not changed again
        ("null", "nul", 1),
        ("None", "None", 0),
        ("abcdefghijklmnopqrstuvwx", "漢", 24),
        ("abcdefghijklmnopqrstuvwx", "bcdefghijklmnopqrstuvwxa", 2),
        ("a", "abcdefghijklmnopqrstuvwx", 23),
    ],
)
def test_typed_edges(word, query, mistakes):
    assert typed(english(word), query) == [(word, mistakes)]


@pytest.mark.parametrize("word", [None, 1, b"cat", "", "a b", "a\t", "ca\0t", "͸", "a" * 25])
def test_bad_typed_words(word):
    with pytest.raises(sfi.SfiError):
        english("cat").search_typed(word, "en")


@pytest.mark.parametrize("language", [None, "", "xx", "EN"])
def test_bad_typed_languages(language):
    with pytest.raises(sfi.SfiError):
        english("cat").search_typed("cat", language)


@pytest.mark.parametrize("limit", [None, True, 1.0, "1", -1, 0, 1001])
def test_bad_typed_limits(limit):
    with pytest.raises(sfi.SfiError, match="limit"):
        english("cat").search_typed("cat", "en", limit)


def textbook(query, word):
    """Mistakes * 32 + wrong letters, from the full table."""
    table = {}
    for k in range(len(word) + 1):
        for i in range(len(query) + 1):
            if not k or not i:
                table[k, i] = 32 * (k + i)
                continue
            wrong = 33 * (word[k - 1] != query[i - 1])
            ways = [table[k - 1, i - 1] + wrong, table[k - 1, i] + 32, table[k, i - 1] + 32]
            if k > 1 and i > 1 and (word[k - 1], word[k - 2]) == (query[i - 2], query[i - 1]):
                ways.append(table[k - 2, i - 2] + 32)
            table[k, i] = min(ways)
    return table[len(word), len(query)]


def test_typed_search_against_the_textbook():
    # Few different letters make many ways to explain each word.
    import random

    rng = random.Random(1)

    def make():
        return "".join(rng.choices("abc", k=rng.randint(1, 24)))

    index = english(*(make() for _ in range(120)))
    for _ in range(40):
        query = make()
        costs = {e.word: textbook(query, e.word) for e in index}
        order = sorted(costs, key=lambda w: (costs[w] // 32, w[0] != query[0], costs[w] % 32, w))
        found = index.search_typed(query, "en", 1000)
        assert [(m.word, m.mistakes) for m in found] == [(w, costs[w] // 32) for w in order]
