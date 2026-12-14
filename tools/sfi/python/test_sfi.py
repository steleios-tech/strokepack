"""Conformance tests: python -m unittest discover -s tools/sfi/python"""

import json
import unittest
from pathlib import Path

from sfi import SUITE_IDS, SfiError, SurfaceCipher, open_index, parse_key_file
from sfi import SUITES as SUITES_PY

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "docs" / "sfi" / "vectors.json").read_text(
        encoding="utf-8"
    )
)
KEY = bytes.fromhex(VECTORS["key"])
NONCE = bytes.fromhex(VECTORS["nonce"])
SUITES = {s["name"]: s for s in VECTORS["suites"]}


class Conformance(unittest.TestCase):
    def test_every_suite_published(self):
        self.assertEqual(
            list(SUITES),
            ["aes-256-ctr", "chacha20", "aes-256-ctr-sha384", "aes-256-ctr-sha512"],
        )
        self.assertEqual({n: s["id"] for n, s in SUITES.items()}, SUITE_IDS)
        for name, s in SUITES.items():
            py = SUITES_PY[s["id"]]
            self.assertEqual((py.hash, py.tag_bytes), (s["hash"], s["tagBytes"]), name)
            self.assertEqual(len(bytes.fromhex(s["file"])) > s["tagBytes"], True)

    def test_sub_keys(self):
        for name, s in SUITES.items():
            c = SurfaceCipher(KEY, name)
            self.assertEqual(c.enc_key.hex(), s["encKey"], name)
            self.assertEqual(c.mac_key.hex(), s["macKey"], name)
            self.assertEqual(len(c.mac_key), s["tagBytes"], name)
        # The SHA-256 suites share the top-level MAC key; the others do not.
        self.assertEqual(SUITES["chacha20"]["macKey"], VECTORS["macKey"])
        keys = {s["macKey"] for s in SUITES.values()}
        self.assertEqual(len(keys), 3)

    def test_raw_keystream_bytes(self):
        # OpenSSL's ChaCha20 and AES here, the TypeScript code in the vectors.
        for name, s in SUITES.items():
            factory = SUITES_PY[s["id"]].stream
            enc = factory(bytes.fromhex(s["encKey"]), NONCE)
            self.assertEqual(enc.update(bytes(32)).hex(), s["keystreamBytes"], name)

    def test_keystream(self):
        for name, s in SUITES.items():
            ks = SurfaceCipher(KEY, name).keystream(NONCE, 40)
            self.assertEqual("".join(map(str, ks)), s["keystream"], name)

    def test_open_words_and_alphabet(self):
        for name, s in SUITES.items():
            index, language = open_index(bytes.fromhex(s["file"]), KEY)
            self.assertEqual(language, VECTORS["language"])
            self.assertEqual(index.alphabet, VECTORS["alphabet"])
            self.assertEqual(
                [index.word(i) for i in range(len(index.words))], VECTORS["words"], name
            )

    def test_search_results(self):
        for name, s in SUITES.items():
            index, _ = open_index(bytes.fromhex(s["file"]), KEY)
            for q in VECTORS["queries"]:
                got = [
                    {"word": r.word, "m": r.m, "a": r.a}
                    for r in index.nearest(q["query"], len(VECTORS["words"]))
                ]
                self.assertEqual(got, q["top"], f"{name} {q['query']}")

    def test_other_script_planes(self):
        # Georgian, Burmese, Persian and Tibetan indexes, for every suite.
        planes = VECTORS["planes"]
        self.assertEqual([p["language"] for p in planes], ["ka", "my", "fa", "bo"])
        for p in planes:
            for f in p["files"]:
                label = f"{p['language']} {f['suite']}"
                index, language = open_index(bytes.fromhex(f["file"]), KEY)
                self.assertEqual(language, p["language"], label)
                self.assertEqual(index.alphabet, p["alphabet"], label)
                self.assertEqual(
                    [index.word(i) for i in range(len(index.words))], p["words"], label
                )
                for q in p["queries"]:
                    got = [
                        {"word": r.word, "m": r.m, "a": r.a}
                        for r in index.nearest(q["query"], len(p["words"]))
                    ]
                    self.assertEqual(got, q["top"], f"{label} {q['query']}")

    def test_every_byte_change_is_refused(self):
        for name, s in SUITES.items():
            file = bytes.fromhex(s["file"])
            for i in range(len(file)):
                bad = bytearray(file)
                bad[i] ^= 1
                with self.assertRaises(SfiError, msg=f"{name} byte {i}"):
                    open_index(bytes(bad), KEY)


    def test_default_suite_is_aes_256_ctr_sha384(self) -> None:
        c = SurfaceCipher(KEY)
        self.assertEqual(c.suite, "aes-256-ctr-sha384")
        self.assertEqual((c.hash, c.tag_bytes), ("sha384", 48))
        # Any other suite stays the caller's choice.
        self.assertEqual(SurfaceCipher(KEY, "chacha20").suite, "chacha20")
    def test_unknown_suite_and_old_version(self):
        file = bytearray(bytes.fromhex(SUITES["chacha20"]["file"]))
        for sid in (0, 5, 255):
            bad = bytearray(file)
            bad[4] = sid
            with self.assertRaisesRegex(SfiError, "unknown cipher suite"):
                open_index(bytes(bad), KEY)
        bad = bytearray(file)
        bad[3] = 1
        with self.assertRaisesRegex(SfiError, "unknown version 1"):
            open_index(bytes(bad), KEY)
        with self.assertRaisesRegex(SfiError, "cipher must be one of"):
            SurfaceCipher(KEY, "rc4")

    def test_relabelled_suite_is_refused(self):
        # A longer tag changes the expected length; same length fails the tag.
        for name, s in SUITES.items():
            file = bytes.fromhex(s["file"])
            for sid in (1, 2, 3, 4):
                if sid == s["id"]:
                    continue
                bad = bytearray(file)
                bad[4] = sid
                with self.assertRaises(SfiError, msg=f"{name} as {sid}"):
                    open_index(bytes(bad), KEY)

    def test_truncated_or_extended_tag_is_refused(self):
        for name, s in SUITES.items():
            file = bytes.fromhex(s["file"])
            for bad in (file[:-1], file[:-16], file + b"\0", file[: -s["tagBytes"]]):
                with self.assertRaisesRegex(SfiError, "length does not match|too short"):
                    open_index(bad, KEY)

    def test_wrong_hash_tag_is_refused(self):
        # A SHA-512 tag cut to 48 bytes must not pass as a SHA-384 tag.
        import hashlib
        import hmac as hm

        s = SUITES["aes-256-ctr-sha384"]
        file = bytes.fromhex(s["file"])
        body = file[:-48]
        forged = body + hm.new(bytes.fromhex(s["macKey"]), body, hashlib.sha512).digest()[:48]
        with self.assertRaisesRegex(SfiError, "wrong key or damaged"):
            open_index(forged, KEY)

    def test_language_field(self):
        file = bytes.fromhex(SUITES["chacha20"]["file"])
        # Same length as "en": a newline, an upper-case and a digit code.
        for lang in (b"e\n", b"EN", b"e1"):
            bad = bytearray(file)
            bad[6:8] = lang
            with self.assertRaisesRegex(SfiError, "bad language"):
                open_index(bytes(bad), KEY)
        # langLen 3 holding "en" + newline: re.match with "$" used to accept it.
        bad = bytearray(file[:5]) + bytes([3]) + b"en\n" + file[8:]
        with self.assertRaisesRegex(SfiError, "bad language"):
            open_index(bytes(bad), KEY)
        for n in (0, 1, 4, 255):
            bad = bytearray(file)
            bad[5] = n
            with self.assertRaises(SfiError):
                open_index(bytes(bad), KEY)

    def test_wrong_key(self):
        for s in SUITES.values():
            with self.assertRaisesRegex(SfiError, "wrong key"):
                open_index(bytes.fromhex(s["file"]), bytes(32))

    def test_key_file(self):
        self.assertEqual(parse_key_file(b"07" * 32 + b"\r\n"), KEY)
        for bad in [b"", b"07" * 31, b"zz" * 32, b"07" * 32 + b"\n\n"]:
            with self.assertRaises(SfiError):
                parse_key_file(bad)

    def test_shared_key_file_cases(self):
        # Every reader runs these: ASCII hex in either case decodes;
        # lookalikes, Unicode digits, a byte order mark or any other byte
        # are refused.
        cases = VECTORS["keyFiles"]
        self.assertGreaterEqual(len(cases), 30)
        for c in cases:
            with self.subTest(c["name"]):
                data = bytes.fromhex(c["file"])
                if c["key"] is None:
                    with self.assertRaises(SfiError):
                        parse_key_file(data)
                else:
                    self.assertEqual(parse_key_file(data).hex(), c["key"])


if __name__ == "__main__":
    unittest.main()
