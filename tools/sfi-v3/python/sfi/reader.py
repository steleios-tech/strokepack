"""Opening a sealed index: header, tag, decryption, then every field."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .cipher import NONCE_BYTES, SUITES, IndexCipher, Suite
from .errors import SfiError
from .index import MAX_ALPHABET, MAX_WORDS, WordIndex
from .planes import MAX_WORD_LENGTH
from .score import STROKES

MAGIC = b"SFI"
VERSION = 3
MAX_TRITS = 1_000_000_000
HEADER = struct.Struct(f">3sBBII{NONCE_BYTES}s")
HEADER_BYTES = HEADER.size
# Check a file's size against this before reading it into memory.
MAX_FILE_BYTES = HEADER_BYTES + MAX_TRITS // 5 + 64


@dataclass(frozen=True)
class SealedInfo:
    """What anyone can see without the key. `info` verifies none of it."""

    suite: Suite
    words: int
    trits: int


def _header(data: bytes) -> tuple[SealedInfo, bytes]:
    def bad(reason: str) -> SfiError:
        return SfiError(f"not a sealed index: {reason}")

    if len(data) < HEADER_BYTES:
        raise bad("too short")
    magic, version, suite_id, words, trits, nonce = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise bad("wrong magic")
    if version != VERSION:
        raise bad(f"unsupported version {version}")
    suite = SUITES.get(suite_id)
    if suite is None:
        raise bad(f"unknown cipher suite {suite_id}")
    if not 1 <= words <= MAX_WORDS:
        raise bad("bad word count")
    if trits > MAX_TRITS:
        raise bad("stroke stream too long")
    if len(data) != HEADER_BYTES + (trits + 4) // 5 + suite.tag_bytes:
        raise bad("length does not match the header")
    return SealedInfo(suite, words, trits), nonce


def info(data: bytes) -> SealedInfo:
    """Reads the header without a key."""
    return _header(data)[0]


def open_index(data: bytes, key: bytes) -> WordIndex:
    """Checks the header, then the tag, and only then decrypts and validates."""
    header, nonce = _header(data)
    cipher = IndexCipher(key, header.suite)
    end = len(data) - header.suite.tag_bytes
    if not cipher.verify(memoryview(data)[:end], data[end:]):
        raise SfiError("wrong key or damaged index file")
    plain = cipher.decrypt(data[HEADER_BYTES:end], header.trits, nonce)
    return WordIndex(_read_stream(plain, header.words))


class _TritReader:
    def __init__(self, digits: bytes) -> None:
        self._digits = digits
        self.at = 0

    def read(self, width: int) -> int:
        """The next `width` strokes as a number."""
        start = self.at
        self.at = start + width
        if self.at > len(self._digits):
            raise SfiError("index file: stroke stream ends early")
        return int(self._digits[start : self.at], 3) if width else 0


def width_for(count: int) -> int:
    """The fewest strokes that can number `count` things."""
    width = 0
    while 3**width < count:
        width += 1
    return width


def _bad(reason: str) -> SfiError:
    return SfiError(f"index file: {reason}")


def _read_languages(source: _TritReader) -> list[str]:
    languages: list[str] = []
    for _ in range(source.read(4) + 1):
        length = source.read(1) + 2
        if length > 3:
            raise _bad("bad language code")
        letters = [source.read(3) for _ in range(length)]
        if max(letters) > 25:
            raise _bad("bad language code")
        code = "".join(chr(ord("a") + x) for x in letters)
        if languages and code <= languages[-1]:
            raise _bad("languages are not in order")
        languages.append(code)
    return languages


def _read_alphabet(source: _TritReader) -> list[str]:
    count = source.read(11) + 1
    if count > MAX_ALPHABET:
        raise _bad("too many characters")
    alphabet: list[str] = []
    previous = -1
    for _ in range(count):
        cp = source.read(STROKES)
        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF or cp <= previous:
            raise _bad("bad character list")
        alphabet.append(chr(cp))
        previous = cp
    return alphabet


def _read_stream(plain: bytes, words: int) -> list[tuple[str, str]]:
    """A good tag proves who wrote the stream, not that it is right."""
    source = _TritReader(plain)
    languages = _read_languages(source)
    alphabet = _read_alphabet(source)
    language_width = width_for(len(languages))
    width = width_for(len(alphabet))
    # Every good field by its strokes: a lookup is faster than a number.
    characters = {_digits(i, width): c for i, c in enumerate(alphabet)}
    heads = {
        _digits(i, language_width) + _digits(length - 1, 3): (language, length)
        for i, language in enumerate(languages)
        for length in range(1, MAX_WORD_LENGTH + 1)
    }
    head_width = language_width + 3
    at = source.at
    entries = []
    for _ in range(words):
        start = at + head_width
        head = heads.get(plain[at:start])
        if head is None:
            source.at = at
            if source.read(language_width) >= len(languages):
                raise _bad("bad language number")
            source.read(3)
            raise _bad("word is too long")
        language, length = head
        at = start + length * width
        if at > len(plain):
            raise _bad("stroke stream ends early")
        places = range(start, at, width) if width else [start] * length
        try:
            word = "".join([characters[plain[p : p + width]] for p in places])
        except KeyError:
            raise _bad("bad character number") from None
        entries.append((word, language))
    if at != len(plain):
        raise _bad("strokes left over")
    return entries


def _digits(value: int, width: int) -> bytes:
    """`value` as `width` strokes."""
    return bytes(ord("0") + value // 3**i % 3 for i in reversed(range(width)))
