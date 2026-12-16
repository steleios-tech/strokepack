"""Writing a sealed index, as docs/index-format.md describes it."""

from __future__ import annotations

import secrets

from .cipher import NONCE_BYTES, SHA384, IndexCipher, Suite
from .errors import SfiError
from .index import WordIndex
from .planes import MAX_WORD_LENGTH
from .reader import HEADER, MAGIC, MAX_TRITS, VERSION, width_for
from .score import STROKES


def seal_index(index: WordIndex, key: bytes, suite: Suite = SHA384) -> bytes:
    """Encrypts an index into the bytes of an .sfi file.

    Each call takes a new random nonce from the operating system, so two files
    never look alike.
    """
    return seal_with_nonce(index, key, suite, secrets.token_bytes(NONCE_BYTES))


def seal_with_nonce(index: WordIndex, key: bytes, suite: Suite, nonce: bytes) -> bytes:
    """Must never be given the same nonce twice with one key. Tests pin it."""
    cipher = IndexCipher(key, suite)
    digits = _stream(index)
    if len(digits) > MAX_TRITS:
        raise SfiError("the index is too large to seal")
    header = HEADER.pack(MAGIC, VERSION, suite.id, len(index), len(digits), nonce)
    signed = header + cipher.encrypt(digits, nonce)
    return signed + cipher.tag(signed)


def _trits(value: int, width: int) -> str:
    """A number as exactly `width` base-3 digits, most significant first."""
    out = ""
    for _ in range(width):
        value, digit = divmod(value, 3)
        out = str(digit) + out
    return out


def _stream(index: WordIndex) -> bytes:
    """Every field of the plain stroke stream, as the ASCII digits 0, 1 and 2."""
    entries = [(entry.word, entry.language) for entry in index]
    languages = sorted({language for _, language in entries})
    alphabet = sorted(set().union(*(word for word, _ in entries)))
    out = [_trits(len(languages) - 1, 4)]
    for code in languages:
        out.append(_trits(len(code) - 2, 1))
        out += [_trits(ord(c) - ord("a"), 3) for c in code]
    out.append(_trits(len(alphabet) - 1, 11))
    out += [_trits(ord(c), STROKES) for c in alphabet]

    language_width, width = width_for(len(languages)), width_for(len(alphabet))
    language_at = {code: _trits(i, language_width) for i, code in enumerate(languages)}
    length_at = {n: _trits(n - 1, 3) for n in range(1, MAX_WORD_LENGTH + 1)}
    character_at = str.maketrans({c: _trits(i, width) for i, c in enumerate(alphabet)})
    for word, language in entries:
        out += (language_at[language], length_at[len(word)], word.translate(character_at))
    return "".join(out).encode("ascii")
