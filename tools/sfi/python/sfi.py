"""Sealed Flat Index (SFI v2) reader for Python: docs/sfi/README.md.

Opens an SFI file in memory (verify the tag, then decrypt) and searches it
with the exact integer ranking. Needs the `cryptography` package for
ChaCha20, AES-256-CTR and HKDF; HMAC and SHA-256/384/512 come from the
standard library. The cipher suite is read from the file header; it sets
the keystream, the hash (HKDF and HMAC) and the tag length.
"""

from __future__ import annotations

import hmac
import re
import unicodedata
from dataclasses import dataclass
from functools import cmp_to_key
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512, HashAlgorithm
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"SFI"
VERSION = 2
KDF_LABEL = "lang-sphere/surface-cipher/v2"
NONCE_BYTES = 12
MAX_TAG_BYTES = 64
MAX_WORDS = 5_000_000
MAX_WORD_LENGTH = 24
MAX_ALPHABET = 243
STROKES = 13
MAX_TRITS = 5 + MAX_ALPHABET * STROKES + MAX_WORDS * (3 + MAX_WORD_LENGTH * 5)
LANG = re.compile(r"^[a-z]{2,3}$")


class SfiError(ValueError):
    """Any problem with a key or an index file."""


DAMAGED = "wrong key or damaged index file"


def parse_key_file(text: bytes) -> bytes:
    """64 hex characters, optionally followed by one line ending."""
    if len(text) > 128:
        raise SfiError("key file must hold 64 hex characters")
    if text.endswith(b"\r\n"):
        text = text[:-2]
    elif text.endswith(b"\n"):
        text = text[:-1]
    if not re.fullmatch(rb"[0-9a-fA-F]{64}", text):
        raise SfiError("key file must hold 64 hex characters")
    return bytes.fromhex(text.decode("ascii"))


_HKDF_HASHES: dict[str, type[HashAlgorithm]] = {
    "sha256": SHA256,
    "sha384": SHA384,
    "sha512": SHA512,
}


def _subkey(key: bytes, label: str, hash_name: str = "sha256", length: int = 32) -> bytes:
    return HKDF(
        algorithm=_HKDF_HASHES[hash_name](),
        length=length,
        salt=None,  # RFC 5869: no salt = HashLen zero bytes, same as an empty salt
        info=f"{KDF_LABEL}/{label}".encode(),
    ).derive(key)


def _aes_256_ctr(key: bytes, nonce: bytes):
    # Counter block = nonce || 32-bit big-endian block counter from 0.
    return Cipher(algorithms.AES(key), modes.CTR(nonce + bytes(4))).encryptor()


def _chacha20(key: bytes, nonce: bytes):
    # RFC 8439 block counter 0. `cryptography` takes a 16-byte nonce:
    # the 32-bit little-endian counter followed by the 96-bit nonce.
    return Cipher(algorithms.ChaCha20(key, bytes(4) + nonce), mode=None).encryptor()


@dataclass(frozen=True)
class Suite:
    name: str
    stream: object  # keystream factory (key, nonce) -> encryptor
    hash: str  # HKDF and HMAC hash
    tag_bytes: int  # full HMAC output, never truncated
    mac_label: str


# id -> suite. Ids are never reused.
SUITES = {
    1: Suite("aes-256-ctr", _aes_256_ctr, "sha256", 32, "mac"),
    2: Suite("chacha20", _chacha20, "sha256", 32, "mac"),
    3: Suite("aes-256-ctr-sha384", _aes_256_ctr, "sha384", 48, "mac/aes-256-ctr-sha384"),
    4: Suite("aes-256-ctr-sha512", _aes_256_ctr, "sha512", 64, "mac/aes-256-ctr-sha512"),
}
SUITE_IDS = {s.name: sid for sid, s in SUITES.items()}


class SurfaceCipher:
    def __init__(self, key: bytes, suite: str = "aes-256-ctr-sha384") -> None:
        if len(key) != 32:
            raise SfiError("key must be 32 bytes")
        if suite not in SUITE_IDS:
            raise SfiError(f"cipher must be one of: {', '.join(SUITE_IDS)}")
        s = SUITES[SUITE_IDS[suite]]
        self.suite = suite
        self.hash = s.hash
        self.tag_bytes = s.tag_bytes
        self._stream = s.stream
        self.enc_key = _subkey(key, f"enc/{suite}", s.hash, 32)
        self.mac_key = _subkey(key, s.mac_label, s.hash, s.tag_bytes)

    def keystream(self, nonce: bytes, count: int) -> list[int]:
        if len(nonce) != NONCE_BYTES:
            raise SfiError("nonce must be 12 bytes")
        enc = self._stream(self.enc_key, nonce)
        out: list[int] = []
        while len(out) < count:
            for b in enc.update(bytes(65536)):
                if b >= 243:
                    continue  # rejection sampling keeps every trit uniform
                out.extend(_TRITS[b])
                if len(out) >= count:
                    break
        return out[:count]

    def verify(self, data: bytes, tag: bytes) -> bool:
        good = hmac.new(self.mac_key, data, getattr(hashlib, self.hash)).digest()
        return len(tag) == self.tag_bytes and hmac.compare_digest(good, tag)

    def decrypt(self, trits: list[int], nonce: bytes) -> list[int]:
        k = self.keystream(nonce, len(trits))
        return [(c - x) % 3 for c, x in zip(trits, k)]


_TRITS = [
    [(b // 81) % 3, (b // 27) % 3, (b // 9) % 3, (b // 3) % 3, b % 3]
    for b in range(243)
]


def unpack_trits(data: bytes, count: int) -> list[int]:
    if len(data) != (count + 4) // 5:
        raise SfiError("packed length does not match the trit count")
    out: list[int] = []
    for b in data:
        if b >= 243:
            raise SfiError("byte is not a packed trit group")
        out.extend(_TRITS[b])
    if any(out[count:]):
        raise SfiError("non-zero padding after the last trit")
    return out[:count]


def on_language_plane(cp: int) -> bool:
    return unicodedata.category(chr(cp))[0] in "LMN"


def stroke_digits(cp: int) -> list[int]:
    d = []
    for _ in range(STROKES):
        d.append(cp % 3)
        cp //= 3
    return d[::-1]


@dataclass(frozen=True)
class Match:
    word: str
    m: int
    a: int


def nonneg_sqrt2(x: int, y: int) -> bool:
    if x >= 0:
        return y >= 0 or 2 * y * y <= x * x
    return y > 0 and x * x <= 2 * y * y


def at_least(m1: int, a1: int, l1: int, m2: int, a2: int, l2: int) -> bool:
    return nonneg_sqrt2(
        (4 * m1 * m1 + 2 * a1 * a1) * l2 - (4 * m2 * m2 + 2 * a2 * a2) * l1,
        4 * m1 * a1 * l2 - 4 * m2 * a2 * l1,
    )


class FlatIndex:
    def __init__(self, alphabet: list[int], words: list[list[int]]) -> None:
        self.alphabet = alphabet
        self.words = words  # alphabet positions
        self._digits = [stroke_digits(cp) for cp in alphabet]

    def word(self, i: int) -> str:
        return "".join(chr(self.alphabet[p]) for p in self.words[i])

    def nearest(self, query: str, limit: int = 10) -> list[Match]:
        if not 1 <= limit <= 1000:
            raise SfiError("limit must be 1-1000")
        q = [ord(c) for c in query]
        if not 1 <= len(q) <= MAX_WORD_LENGTH or not all(map(on_language_plane, q)):
            raise SfiError("query must be 1-24 letters, marks or digits")
        rows = []
        for cp in q:
            qd = stroke_digits(cp)
            row = []
            for ad in self._digits:
                m = sum(1 for x, y in zip(qd, ad) if x == y)
                a = sum(1 for x, y in zip(qd, ad) if x != y and (x == 1 or y == 1))
                row.append((m, a))
            rows.append(row)
        scored = []
        for i, w in enumerate(self.words):
            m = a = 0
            for k in range(min(len(w), len(q))):
                dm, da = rows[k][w[k]]
                m += dm
                a += da
            scored.append((m, a, len(w), i))

        def cmp(x, y):
            xy = at_least(x[0], x[1], x[2], y[0], y[1], y[2])
            yx = at_least(y[0], y[1], y[2], x[0], x[1], x[2])
            if xy and yx:  # exact tie: code point order (alphabet is sorted)
                wa, wb = self.words[x[3]], self.words[y[3]]
                return -1 if wa < wb else 1 if wa > wb else 0
            return -1 if xy else 1

        scored.sort(key=cmp_to_key(cmp))
        return [Match(self.word(i), m, a) for m, a, _, i in scored[:limit]]


def open_index(data: bytes, key: bytes) -> tuple[FlatIndex, str]:
    """Header checks, then the tag (constant time), then decrypt in memory."""

    def bad(msg: str):
        raise SfiError(f"not a sealed index: {msg}")

    if len(data) < 6 or data[:3] != MAGIC:
        bad("wrong magic")
    if data[3] != VERSION:
        bad(f"unknown version {data[3]}")
    if data[4] not in SUITES:
        bad(f"unknown cipher suite {data[4]}")
    suite = SUITES[data[4]].name
    tag_bytes = SUITES[data[4]].tag_bytes
    lang_len = data[5]
    if lang_len not in (2, 3):
        bad("bad language")
    header = 6 + lang_len + 8 + NONCE_BYTES
    if len(data) < header + tag_bytes:
        bad("too short")
    language = data[6 : 6 + lang_len].decode("ascii", "replace")
    if not LANG.fullmatch(language):  # fullmatch: "$" also matches before a final newline
        bad("bad language")
    at = 6 + lang_len
    words = int.from_bytes(data[at : at + 4], "big")
    trits = int.from_bytes(data[at + 4 : at + 8], "big")
    if not 1 <= words <= MAX_WORDS:
        bad("bad word count")
    if trits > MAX_TRITS:
        bad("stroke stream too long")
    if len(data) != header + (trits + 4) // 5 + tag_bytes:
        bad("length does not match the header")
    nonce = data[at + 8 : at + 8 + NONCE_BYTES]

    cipher = SurfaceCipher(key, suite)
    if not cipher.verify(data[:-tag_bytes], data[-tag_bytes:]):
        raise SfiError(DAMAGED)
    plain = cipher.decrypt(unpack_trits(data[header:-tag_bytes], trits), nonce)

    pos = 0

    def read(width: int) -> int:
        nonlocal pos
        if pos + width > len(plain):
            raise SfiError("trit stream ends early")
        v = 0
        for t in plain[pos : pos + width]:
            v = v * 3 + t
        pos += width
        return v

    size = read(5) + 1
    alphabet = [read(STROKES) for _ in range(size)]
    if any(b <= a for a, b in zip(alphabet, alphabet[1:])):
        raise SfiError("alphabet must be sorted with no repeats")
    if not all(0 <= cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF and on_language_plane(cp) for cp in alphabet):
        raise SfiError("alphabet character not on the language plane")
    out: list[list[int]] = []
    for _ in range(words):
        n = read(3) + 1
        if n > MAX_WORD_LENGTH:
            raise SfiError("word longer than 24")
        w = [read(5) for _ in range(n)]
        if any(p >= size for p in w):
            raise SfiError("alphabet position beyond the alphabet")
        out.append(w)
    if pos != len(plain):
        raise SfiError("index stream has trailing strokes")
    if len({tuple(w) for w in out}) != len(out):
        raise SfiError("repeated word")
    return FlatIndex(alphabet, out), language
