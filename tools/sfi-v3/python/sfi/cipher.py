"""Key files, sub-keys, the tag, encryption and decryption."""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import SfiError

KEY_BYTES = 32
NONCE_BYTES = 12
MAX_KEY_FILE_BYTES = 128
KDF_LABEL = "strokepack/index/v3"
CHUNK = 64 * 1024

_KEY_FILE = re.compile(rb"([0-9a-fA-F]{64})(?:\r?\n)?")
_REJECTED = bytes(range(243, 256))
# _TRIT[j] maps a packed byte to its trit j, most significant first.
_TRIT = [bytes(b // 3 ** (4 - j) % 3 for b in range(256)) for j in range(5)]
_DIGIT = bytes(ord("0") + b % 3 for b in range(256))
_VALUE = bytes((b - ord("0")) % 3 for b in range(256))  # of an ASCII digit
# _PLACE[j] maps a sum of two trits to what it adds, mod 3, as trit j of a byte.
_PLACE = [bytes(b % 3 * 3 ** (4 - j) for b in range(256)) for j in range(5)]


@dataclass(frozen=True)
class Suite:
    id: int  # in the file; 1 and 2 belong to format version 2
    name: str
    hash: str
    tag_bytes: int  # the full HMAC output, never truncated


SHA384 = Suite(3, "aes-256-ctr-sha384", "sha384", 48)
SHA512 = Suite(4, "aes-256-ctr-sha512", "sha512", 64)
SUITES = {suite.id: suite for suite in (SHA384, SHA512)}


def parse_key_file(data: bytes) -> bytes:
    """Exactly 64 ASCII hex characters, then at most one line ending."""
    match = _KEY_FILE.fullmatch(data) if len(data) <= MAX_KEY_FILE_BYTES else None
    if match is None:
        raise SfiError("key file must hold 64 hex characters")
    return bytes.fromhex(match[1].decode("ascii"))


class IndexCipher:
    """The two sub-keys of one master key and one suite."""

    def __init__(self, key: bytes, suite: Suite) -> None:
        if len(key) != KEY_BYTES:
            raise SfiError(f"key must be {KEY_BYTES} bytes")
        self._suite = suite
        self._enc = self._derive(key, "enc", KEY_BYTES)
        self._mac = self._derive(key, "mac", suite.tag_bytes)

    def _derive(self, key: bytes, purpose: str, length: int) -> bytes:
        info = f"{KDF_LABEL}/{purpose}/{self._suite.name}".encode("ascii")
        algorithm = hashes.SHA384() if self._suite.hash == "sha384" else hashes.SHA512()
        return HKDF(algorithm=algorithm, length=length, salt=None, info=info).derive(key)

    def verify(self, data: bytes | memoryview, tag: bytes) -> bool:
        """Checks a full-length tag in constant time."""
        return hmac.compare_digest(self.tag(data), tag)

    def tag(self, data: bytes | memoryview) -> bytes:
        return hmac.digest(self._mac, data, self._suite.hash)

    def encrypt(self, digits: bytes, nonce: bytes) -> bytes:
        """Strokes, as the ASCII digits 0, 1 and 2, to packed secret strokes.

        A nonce must never be used twice with one key.
        """
        count = (len(digits) + 4) // 5
        padding = count * 5 - len(digits)
        values = digits.translate(_VALUE) + bytes(padding)
        secret = self._keystream(nonce, count)
        out = bytearray()
        for start in range(0, count, CHUNK):
            k = secret[start : start + CHUNK]
            packed = 0
            for j, (trit, place) in enumerate(zip(_TRIT, _PLACE, strict=True)):
                p = values[start * 5 + j : (start + len(k)) * 5 : 5]
                # No byte ever goes above 4 here, or above 242 in `packed`.
                total = int.from_bytes(p) + int.from_bytes(k.translate(trit))
                packed += int.from_bytes(total.to_bytes(len(k)).translate(place))
            out += packed.to_bytes(len(k))
        if padding:
            out[-1] -= out[-1] % 3**padding  # padding stays 0
        return bytes(out)

    def decrypt(self, packed: bytes, count: int, nonce: bytes) -> bytes:
        """`count` strokes as the ASCII digits 0, 1 and 2.

        Call it only after `verify`. It works on whole blocks, because a
        Python loop over every stroke would be slow.
        """
        if packed.translate(None, _REJECTED) != packed:
            raise SfiError("index file: a byte is not a packed trit group")
        padding = len(packed) * 5 - count
        if not 0 <= padding < 5:
            raise SfiError("packed length does not match the trit count")
        if padding and packed[-1] % 3**padding:
            raise SfiError("index file: padding is not zero")
        secret = self._keystream(nonce, len(packed))
        out = bytearray(len(packed) * 5)
        for start in range(0, len(packed), CHUNK):
            c = packed[start : start + CHUNK]
            k = secret[start : start + CHUNK]
            threes = int.from_bytes(b"\3" * len(c))
            for j, trit in enumerate(_TRIT):
                # Every byte is c + 3 - k, from 1 to 5, so none ever borrows.
                a, b = (int.from_bytes(x.translate(trit)) for x in (c, k))
                digits = (a + threes - b).to_bytes(len(c)).translate(_DIGIT)
                out[start * 5 + j : (start + len(c)) * 5 : 5] = digits
        return bytes(memoryview(out)[:count])

    def _keystream(self, nonce: bytes, count: int) -> bytes:
        """Packed secret strokes. Skipping 243 and above keeps them uniform."""
        # The last 4 bytes of the first counter block count from 0.
        aes = Cipher(algorithms.AES(self._enc), modes.CTR(nonce + bytes(4))).encryptor()
        zeros = bytes(CHUNK)
        out = bytearray()
        while len(out) < count:
            out += aes.update(zeros).translate(None, _REJECTED)
        return bytes(memoryview(out)[:count])
