"""Builds, opens and searches sealed word indexes (docs/index-format.md).

key = sfi.parse_key_file(open("index.key", "rb").read())
index = sfi.WordIndex.build([("chat", "fr"), ("cat", "en")])
data = sfi.seal_index(index, key)
index = sfi.open_index(data, key)
for hit in index.search("chat", "fr", 5):
    print(hit.cosine, hit.word, hit.language)
"""

from .cipher import SHA384, SHA512, SUITES, Suite, parse_key_file
from .errors import SfiError
from .index import MAX_RESULTS, MAX_WORDS, Entry, Match, TypedMatch, WordIndex
from .planes import MAX_WORD_LENGTH, word_planes
from .reader import MAX_FILE_BYTES, SealedInfo, info, open_index
from .wordlist import MAX_WORD_LIST_BYTES, parse_word_list
from .writer import seal_index

__all__ = [
    "MAX_FILE_BYTES",
    "MAX_RESULTS",
    "MAX_WORDS",
    "MAX_WORD_LENGTH",
    "MAX_WORD_LIST_BYTES",
    "SHA384",
    "SHA512",
    "SUITES",
    "Entry",
    "Match",
    "SealedInfo",
    "SfiError",
    "Suite",
    "TypedMatch",
    "WordIndex",
    "info",
    "open_index",
    "parse_key_file",
    "parse_word_list",
    "seal_index",
    "word_planes",
]
