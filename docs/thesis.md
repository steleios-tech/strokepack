# The Language Sphere: A Deterministic Ternary Stroke Encoding of Unicode and Its Application to Encrypted Delta Packaging

Dec 11, 2026 · Stephen Williams

## Abstract

This thesis presents a deterministic, reversible geometric encoding of written text and shows that it supports exact search, formal proof and a practical packaging system for software. Every Unicode code point is written as 13 base-3 digits, each drawn as one of three strokes: `\` (0, slope 135°), `|` (1, slope 90°) and `/` (2, slope 45°). Because 3^13 = 1,594,323 exceeds the largest code point (0x10FFFF), the mapping is total and one-to-one.

Each language or script is assigned a plane through the centre of a unit sphere. All planes share the vertical `|` direction and are spread evenly in longitude, so the script a character belongs to becomes a geometric fact rather than a learned one. Words become fixed 936-dimensional unit vectors (24 character slots × 13 strokes × 3 coordinates), stored in PostgreSQL with pgvector. A Lean 4 development proves that the encoding is injective, that every character has a distinct cell in a 243 × 81 × 81 lattice, and that an integer-only comparison ranks words exactly as pgvector's cosine distance does.

The same stroke alphabet is then applied to arbitrary bytes (6 strokes per byte) to build _strokepack_, a Rust tool that compresses, encrypts (AES-256-GCM), delta-encodes and version-stamps files. On a 116,580-byte web application, a keyed full pack unpacks in 13 ms, faster than gzip, 7-Zip, GnuPG or OpenSSL in the same test, but in the text form used for these measurements it is about 7× larger than their output (the packed form, five strokes per byte, removes most of that cost). A release with three small edits is delivered as a 3,674-byte encrypted delta, and deltas stay near 3 KB for applications from 1 MB to 50 MB. Every single-stroke modification tested was rejected, two rollback attempts were refused, and a damaged release state stopped startup instead of resetting.

The encoding captures identity and spelling, not meaning: it complements learned embeddings rather than replacing them. Packs, manifests and trust roots can carry hybrid Ed25519 + ML-DSA-65 or ML-DSA-87 signatures. The security components follow established designs but have not been independently audited.

## 1 Introduction

The central claim of this thesis is that a fixed, rule-based geometry can represent every character of every writing system exactly, reversibly and verifiably, and that this geometry is useful beyond display. Modern language technology represents text as learned vectors. Learned vectors capture meaning but are opaque, change whenever a model is retrained, and cannot be inverted to recover the exact text. Many tasks need the opposite properties: exact identity, a stable address for every character, provable behaviour and a reliable signal of which script is in use.

### 1.1 Research questions

1. **RQ1.** Can every Unicode character be written with a three-symbol stroke alphabet so that encoding and decoding are exact and provably one-to-one?
2. **RQ2.** Can the script of each character be represented geometrically, as one plane per language on a sphere, so that language identity is visible and computable without training?
3. **RQ3.** Can similarity search over these vectors be made exact, with ranking proven equal to the cosine distance used by a production vector database?
4. **RQ4.** Is the stroke alphabet practical as a storage and transport format for software, and what does it cost in size, speed, memory and security compared with established tools?

### 1.2 Contributions

- **A ternary stroke script for Unicode.** Thirteen strokes per code point, with a byte mode of six strokes per byte for arbitrary files (Chapter 3).
- **The language sphere.** Forty-six language planes and three shared planes (special characters, emoji, mathematics), a script resolver, a reversible single-point placement per character and a one-to-one 3D lattice cell per code point (Chapter 4).
- **Machine-checked proofs.** Lean 4 proofs of injectivity, lattice bounds, planarity, unit length, a closed-form cosine distance and exact ranking (Chapter 5).
- **A working system.** Encoders, a PostgreSQL/pgvector store, a word graph with shortest paths, a browser converter with a live 3D sphere and passphrase encryption (Chapter 6).
- **Strokepack.** Compressed, encrypted, line-delta, release-stamped stroke packages with hostile-input handling, signatures, manifests and trust roots (Chapter 7). A private demo runner, not part of the public release, serves a web application from strokes alone.
- **An evaluation.** Measurements against gzip, bzip2, xz, brotli, zstd, 7-Zip, GnuPG and OpenSSL, scaling from 1 MB to 50 MB, and tamper and rollback tests (Chapters 8 and 9).

### 1.3 Structure of the thesis

Chapter 2 reviews related work. Chapters 3 to 5 define the encoding, the geometry and the proofs. Chapters 6 and 7 describe the implementation and strokepack. Chapters 8 and 9 evaluate performance and security. Chapter 10 discusses applications and commercial potential, Chapter 11 states the limitations and Chapter 12 concludes.

## 2 Background and related work

Every component of this work has precedent; the combination of a ternary stroke script, per-script planes on a sphere and machine-checked exact search is, to the author's knowledge, new. A systematic literature search has not yet been carried out and is listed as future work.

### 2.1 Character encoding and base-N text

Unicode assigns each character a code point from 0 to 0x10FFFF \[1\]. UTF-8 stores code points in one to four bytes. Base64, Base32 and Base85 represent binary data with a restricted set of printable symbols \[2\]; the byte mode of the stroke script is the same idea with three symbols. Balanced and unbalanced ternary have a long history, including the Soviet Setun computer of 1958 \[3\].

### 2.2 Stroke and symbol scripts

Writing with a few repeated marks is old. Ogham, an early medieval Irish alphabet, writes each letter as one to five strokes along a stem line. Morse code uses two symbols plus timing, Braille uses six-dot cells, and tally marks count with strokes. The stroke script differs by covering the whole of Unicode with a fixed width of 13 strokes and by giving every stroke a geometric direction.

### 2.3 Vector representations of language

The vector space model represented documents as term vectors in the 1970s \[4\]. Latent Semantic Analysis (1990) \[5\], word2vec (2013) \[6\], GloVe \[7\], fastText with character n-grams \[8\] and contextual models such as BERT \[9\] learn vectors from corpora. Multilingual models such as LASER and LaBSE place many languages in one space \[10\]. Vectors are commonly normalised to unit length and compared by cosine similarity, which places them on a hypersphere. pgvector adds vector columns and approximate nearest-neighbour indexes (HNSW) to PostgreSQL \[11\].

The language sphere differs from all of these in being deterministic and invertible. It encodes spelling and script, not meaning.

### 2.4 Delta encoding and software updates

rsync (1996) synchronises files by sending only changed blocks \[12\]. VCDIFF (RFC 3284) standardises delta formats \[13\]. bsdiff and Google's Courgette shrink binary updates, Git stores objects as deltas in packfiles, and zstd offers `--patch-from` \[14\]. Strokepack's line-based delta is a simple member of this family.

### 2.5 Authenticated encryption and secure updates

AES-GCM provides confidentiality and integrity in one primitive \[15\]. PBKDF2 slows down passphrase guessing \[16\]. Archivers and tools such as 7-Zip, GnuPG and age encrypt files. The Update Framework (TUF) defines defences against rollback, freeze, mix-and-match and key-compromise attacks on software updates \[17\]; Uptane adapts it to vehicles. Commercial code protectors such as ionCube and PyArmor ship encrypted source code, with the known weakness that the decryption key must exist on the machine that runs the code.

## 3 The stroke script

The stroke script writes any Unicode code point as exactly 13 strokes drawn from a three-symbol alphabet, and any byte as exactly 6 strokes. Both mappings are positional base-3 numerals with a fixed width, so encoding and decoding are exact.

### 3.1 Alphabet

| Stroke | Digit | Slope | Unit direction in its plane |
| ------ | ----- | ----- | --------------------------- |
| `\`    | 0     | 135°  | (−√2/2, √2/2)               |
| `\|`   | 1     | 90°   | (0, 1)                      |
| `/`    | 2     | 45°   | (√2/2, √2/2)                |

The three directions are 45° apart. The dot product of two strokes is therefore 1 when they are equal, √2/2 when one of them is `|` and the other is not, and 0 for `/` against `\`. This small kernel drives every similarity computation in Chapter 5.

### 3.2 Code points

A code point n is written as its 13 base-3 digits, most significant first, using the place values 3^12 = 531,441 down to 3^0 = 1:

```latex
n = \sum_{i=0}^{12} d_i \cdot 3^{12-i}, \qquad d_i \in \{0, 1, 2\}
```

Thirteen digits suffice because 3^13 = 1,594,323 is greater than 0x10FFFF = 1,114,111. Twelve would not, since 3^12 = 531,441. The largest code point is 2002121021101 in base 3.

| Character | Code point | Base 3 | Strokes |
| --- | --- | --- | --- |
| A | U+0041 (65) | 0000000002102 | `\\\\\\\\\/\|\/` |
| a | U+0061 (97) | 0000000010121 | `\\\\\\\\\|\\|/\|` |
| न (Hindi na) | U+0928 (2,344) | 0000010012211 | `\\\\\\|\\\|//\|\|` |
| п (Russian pe) | U+043F (1,087) | 0000001111021 | `\\\\\\\|\|\|\|\/\|` |
| 中 (Chinese zhōng) | U+4E2D (20,013) | 0001000110020 | `\\\\|\\\\|\|\\/\` |
| 😀 (emoji) | U+1F600 (128,512) | 0020112021201 | `\\/\\|\|/\/\|/\\|` |

Characters from the same block share their leading strokes, so the leftmost strokes act as a coarse script signal. Latin capital letters begin with nine `\` strokes and lowercase letters with eight; Hindi letters begin with five and Russian letters with six.

### 3.3 Byte mode

For arbitrary files, each byte is written as 6 strokes, because 3^6 = 729 ≥ 256 > 3^5 = 243. Byte 0 is `\\\\\\` and byte 255 is `|\\||\`. A decoder rejects any 6-stroke group whose value exceeds 255. Strokepack separates groups with a space, so each byte costs 7 characters on disk.

### 3.4 Properties

- **Total and one-to-one.** Every code point has exactly one 13-stroke form and every 13-stroke form decodes to one number (proved in Chapter 5).
- **Fixed width.** No length prefix or terminator is needed, and a stream can be split without parsing.
- **Self-checking in byte mode.** 473 of the 729 six-stroke groups are invalid, so many random corruptions are detected before any cryptographic check (Section 8.6).
- **Not compact.** Each stroke carries log2 3 ≈ 1.585 bits but occupies one 8-bit character when stored as text. Text mode therefore costs 13 or 14 characters per code point, and byte mode 7 characters per byte. Strokepack's packed form stores five strokes per byte instead (Section 5.4).

## 4 The language sphere

The language sphere gives every script its own plane through the centre of a unit sphere, so that a character's language is its longitude and its strokes are directions within that plane. All planes contain the vertical axis (0, 0, 1), which is the direction of the `|` stroke; they differ only by a rotation about that axis.

### 4.1 Planes

The configuration defines 46 language planes (English, Spanish, French, German, Italian, Swahili, Yoruba, Hausa, Zulu, Portuguese, Turkish, Vietnamese, Indonesian, Hindi, Bengali, Tamil, Telugu, Gujarati, Punjabi, Kannada, Malayalam, Odia, Sinhala, Russian, Ukrainian, Greek, Armenian, Georgian, Hebrew, Arabic, Urdu, Persian, Dhivehi, Amharic, Tamazight, Cherokee, Thai, Lao, Khmer, Burmese, Tibetan, Korean, Japanese, Chinese, Aramaic and “Other scripts”) and three shared planes (special characters, emoji, mathematical symbols), 49 in total. Aramaic is the one language written in two scripts here: Syriac, which carries most Aramaic text today and is its plane's main alphabet range (U+0700–074F), and Imperial Aramaic (U+10840–1085F), whose letters get their own points above that range. “Other scripts” is always the last language plane. Adding a plane changes every plane's angle, so stored embeddings must be reseeded (`bun run seed`, `bun run seed:words`). Plane k of n has the angle

```latex
\varphi_k = \frac{\pi k}{n}, \qquad k = 0, 1, \dots, n - 1
```

so the planes are spread evenly over a half turn. A stroke with slope s on plane φ is the unit vector

```latex
p(\varphi, s) = (\cos s \cos \varphi,\; \cos s \sin \varphi,\; \sin s)
```

The plane's unit normal is (sin φ, −cos φ, 0). Rotation about the shared axis preserves dot products, so the stroke kernel of Section 3.1 is the same on every plane.

### 4.2 Resolving a character to a plane

A character is first classified, then mapped to a plane:

1. Control and unassigned code points are rejected.
2. Non-ASCII emoji (Extended\_Pictographic or Emoji\_Component) go to the **emoji** plane.
3. Characters with the Unicode Math property go to the **math** plane.
4. Other characters that are not letters, marks or digits go to the **special** plane.
5. Letters, marks and digits go to the plane of their Unicode script. Latin, Common and Inherited characters go to the Latin-script language the user selects (English by default).
6. A script with no plane goes to **Other scripts**, never to an unrelated language.

Three scripts are shared by more than one language and need the surrounding text:

| Script     | Default plane | Switches to | When the text contains                                                                  |
| ---------- | ------------- | ----------- | --------------------------------------------------------------------------------------- |
| Han (漢字) | Chinese       | Japanese    | any Hiragana or Katakana character                                                      |
| Arabic     | Arabic        | Urdu        | a letter used by Urdu but not Arabic (U+0679, 0688, 0691, 06BA, 06BE, 06C1, 06D2, 06D3) |
| Arabic     | Arabic        | Persian     | no Urdu-only letter, but one of پ چ ژ گ ک ی (U+067E, 0686, 0698, 06AF, 06A9, 06CC)      |
| Cyrillic   | Russian       | Ukrainian   | one of ґ є і ї in either case (U+0490/91, 0404/54, 0406/56, 0407/57)                    |

Urdu is checked before Persian because Urdu uses the Persian letters too. If the configuration has no Persian or Ukrainian plane, those characters go to Arabic or Russian, as they did before those planes existed.

This rule is deterministic and explainable, but it is a heuristic. Han-only Japanese text is classified as Chinese, short Urdu or Persian text without the distinguishing letters is classified as Arabic, and Ukrainian text without ґ, є, і or ї is classified as Russian.

### 4.3 Word vectors

A word of up to 24 characters fills 24 slots. Slot i holds the 13 stroke directions of character i, each a 3D vector on the word's plane: 24 × 13 × 3 = 936 numbers. The vector is scaled by 1/√(13 · len) so that it has unit length. The cosine similarity of two words on the same plane then has a closed form in two integers, the number of aligned strokes that are equal (M) and the number that are 45° apart (A):

```latex
\operatorname{sim}(q, w) = \frac{2M + A\sqrt{2}}{26\sqrt{\mathrm{len}(q)\,\mathrm{len}(w)}}
```

Words are stored in a PostgreSQL `vector(936)` column with an HNSW cosine index. A word graph links words one character edit apart; each edge weighs the angle between the two word vectors, a true metric on the sphere, and a Dijkstra search with a binary heap finds the shortest word ladder between two words.

### 4.4 One point per character

For display, each character is also placed as a single point on its plane. Its longitude is the plane angle and its latitude is a strictly increasing function of the code point. The plane's main alphabet range takes 80% of the half circle, and code points below and above it share 10% at each end:

```latex
f(c) = \begin{cases} 0.1\,\dfrac{c + 1}{lo + 1} & c < lo \\[4pt] 0.1 + 0.8\,\dfrac{c - lo + 0.5}{hi - lo + 1} & lo \le c \le hi \\[4pt] 0.9 + 0.1\,\dfrac{c - hi}{\mathrm{0x10FFFF} - hi + 1} & c > hi \end{cases} \qquad \mathrm{lat}(c) = \pi\,(f(c) - 0.5)
```

For example, the Hindi plane's main range is U+0900 to U+097F, and the Latin range is U+0041 to U+007A. Because f is strictly increasing and stays inside (0, 1), the poles, which every plane shares, are never used. The inverse, `locate`, recovers the plane from the longitude and the code point from the latitude, with rounding.

### 4.5 One cell per code point

A second, discrete placement gives every code point an integer cell in 3D. The 13 digits are dealt like cards: digits 0, 3, 6, 9 and 12 form x; digits 1, 4, 7 and 10 form y; digits 2, 5, 8 and 11 form z. The grid is 3^5 × 3^4 × 3^4 = 243 × 81 × 81 = 1,594,323 cells, exactly one per 13-stroke code. The mapping is exact in both directions, and Chapter 5 proves it one-to-one.

## 5 Formal verification in Lean 4

The core claims of Chapters 3 and 4 are machine-checked in Lean 4 (toolchain v4.37.0-rc2, with Mathlib for the real-number results). The development has 3,138 lines in eleven files, contains no `sorry`, and depends only on Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`). It answers RQ1 and RQ3 positively, within the scope stated in Section 5.12.

### 5.1 The encoding is exact

| Theorem                  | Statement                                                       |
| ------------------------ | --------------------------------------------------------------- |
| `encode_length`          | Every code point encodes to exactly 13 strokes.                 |
| `decode_encode`          | For n < 3^13, decoding the encoding of n returns n.             |
| `encode_injective`       | For n, m < 3^13, equal encodings imply n = m.                   |
| `unicode_codes_distinct` | Distinct code points up to 0x10FFFF have distinct stroke codes. |

### 5.2 The lattice is one-to-one

| Theorem                  | Statement                                                          |
| ------------------------ | ------------------------------------------------------------------ |
| `cellOfStrokes_inj`      | Dealing 13 strokes into (x, y, z) is injective on 13-stroke lists. |
| `cellOf_injective`       | For n, m < 3^13, equal cells imply n = m.                          |
| `unicode_cells_distinct` | Distinct code points up to 0x10FFFF occupy distinct cells.         |
| `cellOf_bounds`          | Every cell lies inside 243 × 81 × 81.                              |

### 5.3 Geometry, vectors and exact ranking

| Theorem               | Statement                                                                                     |
| --------------------- | --------------------------------------------------------------------------------------------- |
| `Stroke.dir_eq_slope` | Each stroke's direction is (cos s, sin s) for its slope s of 135°, 90° or 45°.                |
| `sdot_eq`             | The stroke dot product is 1 for equal strokes, √2/2 for strokes 45° apart, 0 otherwise.       |
| `embed3_on_plane`     | Every embedded stroke lies on its language plane (dot product with the normal is 0).          |
| `embed3_dot`          | Rotating onto a plane preserves the stroke dot product.                                       |
| `dot_flatten`         | Flattening the (slot, stroke, coordinate) index to 936 positions preserves dot products.      |
| `vec_unit`            | Every word vector has unit length.                                                            |
| `cosDist_vec`         | Cosine distance equals 1 − (2M + A√2) / (26√(len(q) len(w))).                                 |
| `atLeast_iff`         | An integer-only comparison of two scores decides the real-number order of their similarities. |
| `rank_correct`        | That comparison ranks candidates exactly as pgvector's cosine distance does.                  |

The last two results matter in practice. Floating-point cosine distances can tie or swap when values are very close. The integer comparison never does, and `rank_correct` proves it agrees with the real-valued ordering that the database approximates.

### 5.4 Strokepack: packing is lossless and canonical

`formal/Formal/Pack.lean` models strokepack's two stroke forms over bytes (naturals below 256): the text form, six strokes per byte, and the packed form, five strokes per byte (`byte = s0·81 + s1·27 + s2·9 + s3·3 + s4`, last group padded with `\`).

| Theorem                        | Statement                                                                                                                             |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| `decodeBytes_encodeBytes`      | Text form: decoding the strokes of any byte list gives the bytes back.                                                                |
| `encodeBytes_of_decodeBytes`   | Text form is canonical: any stroke string the decoder accepts is exactly the encoding of its result, and every result is a byte.      |
| `pack5_lt`, `pack5_length`     | Every packed byte is 0–242, and n strokes take ⌈n/5⌉ bytes.                                                                           |
| `unpack5_pack5`                | Unpacking a packing, with the stroke count, gives the strokes back.                                                                   |
| `pack5_of_unpack5`             | Packed form is canonical: an accepted body is exactly the packing of its result, with the stated count; any other padding is refused. |
| `packedDecode_packedEncode`    | Bytes → packed strokes → bytes is the identity.                                                                                       |
| `packedEncode_of_packedDecode` | An accepted packed file (count, body) is exactly the packed form of the bytes it decodes to.                                          |
| `convert_lossless`             | `strokepack convert` (text → packed) keeps the bytes, so MACs and signatures over them still verify.                                  |
| `unpackFile_packFile`          | Pack then unpack returns the data, through compression, sealing, strokes and packing.                                                 |
| `accepted_is_genuine`          | Every file that unpacks is exactly the file the publisher made for that data.                                                         |

The last two theorems treat compression and sealing (encryption, MAC and signatures) as a `Layers` structure with stated assumptions, not as proved code:

- `unpackFile_packFile` assumes decompression inverts compression, unsealing inverts sealing, and sealing outputs bytes.
- `accepted_is_genuine` assumes the seal is authentic (unsealing accepts only what sealing produced: the unforgeability of the MAC and signatures, a cryptographic assumption) and that compression is canonical (one compressed form per input). Gzip in general is not canonical, so for real packs this theorem says the accepted bytes are the publisher's sealed bytes, which is what the signature covers.

`example`s in the file reproduce the Rust test values (for instance byte 255 packs to `[85, 0]`, and six `/` strokes unpack from `[242, 162]`).

### 5.5 Language planes and placement

`formal/Formal/Planes.lean` holds copies of the configuration (the language list, the script table and the main alphabet ranges); a test (`tests/LanguagePlanes.test.ts`) fails if they drift from `config/languages.json` and the TypeScript tables.

| Theorem                                                  | Statement                                                                                                                 |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `planeAngle_injective`, `planeAngle_lt_pi`               | Distinct planes have distinct angles, all in [0, π).                                                                      |
| `config_planes_nodup`, `config_planes_length`            | The shipped configuration has 49 distinct planes; “Other scripts” is the last language plane.                             |
| `config_ownScripts_distinct`                             | Each script has a plane to itself, except Aramaic's two scripts (Syriac, Imperial Aramaic), which share one.              |
| `resolve_related`, `resolve_latin_only_if_unrelated`     | A character goes on its script's language, that language's fallback, or “Other scripts”; never on an unrelated language.  |
| `fa_compat`, `uk_compat`, `ur_no_fallback`               | Without a Persian or Ukrainian plane, those characters land exactly where they did before; Urdu keeps its old rule.       |
| `context_urdu_first`, `contextFor_valid`                 | Urdu-only letters decide before Persian letters, and every context the text produces is one the resolver accepts.         |
| `fraction_strictMono`, `fraction_pos`, `fraction_lt_one` | Placement along a plane rises strictly with the code point and stays strictly inside (0, 1), so the poles are never used. |
| `placement_sound`                                        | For every shipped range, placement is one-to-one and pole-free.                                                           |

Placement is proved over exact rationals; the TypeScript code computes it in floating point and is tested to invert exactly (`locate`) for every code point of every new main range and at every range edge on all 49 planes.

### 5.6 Update manifests and device state

`formal/Formal/Manifest.lean` models strokepack's signed update manifests and the device state file (described in [manifests](manifests.md) and [the pack format](pack-format.md)).

| Theorem                                                         | Statement                                                                                                                                                      |
| --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ofBE_be64`, `be64_ofBE`                                        | Big-endian u64 fields decode to what was encoded, and 8 bytes that decode are exactly the encoding.                                                            |
| `decodeEntries_encodeEntries`, `encodeEntries_of_decodeEntries` | The entry list round-trips, and anything the parser accepts is exactly the encoding of valid entries.                                                          |
| `authorize_sound`, `authorize_genuine`                          | A pack is accepted only under its listed name, hash and release; with a collision-resistant hash, it is the pack the publisher listed.                         |
| `accept_sound`                                                  | An accepted manifest had a valid signature, a plausible device time, was unexpired, expired at most 366 days later, and was not older than the stored version. |
| `accepted_versions_monotone`                                    | Over any sequence of updates, the versions a device accepts never go down.                                                                                     |
| `floor_never_revives`                                           | A start time or stored time floor can't revive a manifest the device's clock says has expired.                                                                 |
| `floor_bounded`                                                 | The stored time floor only rises, and never past an expiry the publisher signed.                                                                               |
| `decodeState_encodeState`, `encodeState_of_decodeState`         | The device state file round-trips and is canonical, so a damaged file can't load as a different state.                                                         |

Signatures are a Boolean input and the hash is any function, assumed injective only in `authorize_genuine`. `example`s pin the start-date conversion (`--start-time YYYY-MM-DD`) to the values the Rust tests check.

### 5.7 Merkle manifests

`formal/Formal/Merkle.lean` mirrors `tools/strokepack/src/merkle.rs` function by function (`split`, `root`, `path`, `verify_path` as `verify`). The leaf and node hashes are abstract functions; no-collision assumptions appear only in the theorems that need them.

| Theorem                    | Statement                                                                                                                                                                               |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `split_pos`, `split_lt`    | A tree of two or more entries splits into two non-empty parts (at the largest power of two below its size).                                                                             |
| `root_isSome`              | Every non-empty list of entries has a root.                                                                                                                                             |
| `verify_complete`          | Every honest proof verifies: for each entry, the publisher's path exists and the device's check rebuilds exactly the root.                                                              |
| `verify_sound`             | A proof can't lie: if a leaf and siblings rebuild the root (node hashing collision-free), the index is in range, the leaf is the publisher's and the siblings are the publisher's path. |
| `proof_gives_listed_entry` | With collision-free leaf hashing too, the entry in an accepted proof is the entry the publisher listed at that position.                                                                |

The signature over the root and the expiry, version and pack-hash checks after it are those of Section 5.6. `example`s pin `split` to the values the Rust tests check.

### 5.8 Trust roots: key rotation and delegated roles

`formal/Formal/Trust.lean` mirrors `tools/strokepack/src/trust.rs` (described in [trust roots](trust-roots.md)). Which keys produced valid signatures is an input; the signature schemes are assumed.

| Theorem                                                           | Statement                                                                                                                               |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `approvals_eq_card`                                               | The threshold count is the number of distinct approving root keys: repeats can't inflate it.                                            |
| `thief_cannot_rotate`, `thief_cannot_move`                        | Holding fewer than the threshold of the trusted root's keys, a thief can't get any new root accepted, through any chain of updates.     |
| `update_version_mono`, `update_approved`                          | The trusted version never goes down, and every root a device moves to was approved by the threshold of the one before.                  |
| `accepted_in_role`, `root_keys_never_sign`, `revoked_key_ignored` | A manifest is accepted only under a key whose role covers the name; root keys never sign manifests; a key in no role is never a signer. |
| `covers_folder`, `covers_exact`                                   | `planes/` covers exactly the names strictly under `planes/`; a prefix without `/` covers only itself.                                   |

### 5.9 Signature schemes: flags are canonical and there is no downgrade

`formal/Formal/Schemes.lean` mirrors the scheme handling of `tools/strokepack/src/signing.rs`, `pack.rs` and `manifest.rs`. strokepack signs with Ed25519, hybrid Ed25519 + ML-DSA-65, or hybrid Ed25519 + ML-DSA-87. Which signature halves verified is an input; the schemes themselves are assumed.

| Theorem                                                          | Statement                                                                                                                        |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `sigBytes_injective`                                             | Every scheme has its own signature length (64, 3,373, 4,691 bytes).                                                              |
| `packFlags_of_packScheme`, `packScheme_accepts_four`             | Of the eight settings of the pack's three signature bits, exactly the four the packer writes are accepted, each as its own scheme. |
| `manifestFlags_of_manifestScheme`, `manifestScheme_accepts_three` | Of the 256 manifest flag bytes, exactly 0, 1 and 3 are accepted, one per scheme.                                                 |
| `accepts_iff`, `hybrid_accepts_only_its_own`, `ml_dsa_87_key`    | A hybrid key accepts only a signature of its own ML-DSA level, with both halves valid: no downgrade, in either direction.        |
| `accepts_needs_ed`, `accepts_own`                                | Nothing is accepted without a valid Ed25519 half; an honest signature is always accepted.                                        |
| `pack_accepted_level`                                            | When a device with a hybrid key accepts a pack, the pack's header names the device's own scheme.                                 |
| `rootFormat_one_iff`, `rootFormat_eq_two_of_mem`                 | Trust roots whose keys are all ML-DSA-65 keep format 1; any ML-DSA-87 key makes format 2.                                         |

The Rust tests check the same truth table and flag table (`acceptance_rule_truth_table`, `scheme_flags_are_canonical`).

### 5.10 Hash suites: canonical, and never weaker than required

strokepack hashes with SHA-256 by default, or with SHA-384 or SHA-512. The suite is stored in the version byte of each pack, delta, manifest, Merkle root and proof, and in the format of a trust root (1 and 2 for SHA-256, 3 for SHA-384, 4 for SHA-512). `formal/Formal/Hashes.lean` mirrors `tools/strokepack/src/hash.rs`, the format handling of `trust.rs` and the minimum-suite checks. The hash functions themselves are assumed; they are tested against the FIPS 180-4 known answers and cross-checked with OpenSSL.

| Theorem                                                       | Statement                                                                                                         |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `ofVersion_version`, `version_of_ofVersion`                   | The version byte names one suite, and an accepted byte is exactly the one written for its suite.                  |
| `ofVersion_accepts_three`, `formatSuite_accepts_four`         | Exactly three version bytes and four root formats are accepted.                                                   |
| `digestBytes_injective`, `deltaHeader_injective`, `rootBytes_injective` | Each suite has its own hash, delta-header and root-block length.                                       |
| `atLeast_sha256`, `atLeast_sha512`, `atLeast_mono`            | The default minimum refuses nothing, a SHA-512 minimum accepts only SHA-512, and a raised minimum never accepts more. |
| `atLeast_maxSuite`, `covered_pack_at_least`                   | The stronger of `--min-hash` and the root's suite is enforced, and a pack accepted through a manifest meets it too. |
| `formatSuite_rootFormat`, `rootFormat_ge_three`               | A root's format names its suite exactly; a SHA-384 or SHA-512 root is format 3 or 4.                              |
| `chain_suite_mono`, `chain_last_at_least`                     | Along a chain of accepted root rotations the suite never decreases.                                               |
| `under_root_at_least`                                         | Under a trusted root, every accepted manifest and every pack accepted through it meets the root's suite.         |

The Rust tests check the same rules, including FIPS 180-4 and OpenSSL known answers for each hash and for PBKDF2 with each hash.

### 5.11 Hilbert-ordered blocks: skipping is exact

`formal/Formal/Blocks.lean` proves that the block bounds used with Hilbert ordering of the flat index ([Hilbert order](hilbert-order.md)) never change search results.

| Theorem                         | Statement                                                                                                                                      |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `word_le_bound`, `bound_val_ge` | Taking, at each position, the best kernel value over the characters a block holds bounds every word of that length in the block.               |
| `skip_implies_scan_rejects`     | If the exact comparison says the bound is strictly worse than the k-th best, it says so of every word in the block: the scan rejects them all. |
| `not_inTop_of_k_better`         | A word strictly worse than k others is not among the k best.                                                                                   |
| `inTop_erase`, `inTop_sdiff`    | Removing such words (a skipped block) leaves exactly the same k best.                                                                          |

The block order appears in no statement: Hilbert order only changes how many blocks are skipped. That the heap in `TopK` computes the k best, and the Hilbert transform itself, are tested, not proved.

### 5.12 Scope of the proofs

- The proofs model words whose characters share one plane. Mixed-script words are handled by the implementation but not covered.
- Lean has no Unicode category tables, so the executable exact search accepts only ASCII letters and digits.
- The script resolver's Unicode script tests, floating-point placement and the cipher are tested, not proved; the resolver's decision rules and placement over exact rationals are proved (Section 5.5). Strokepack's stroke forms, manifest encoding, device rules, Merkle proofs, trust-root rules, signature-scheme rules and hash-suite rules are proved (Sections 5.4, 5.6-5.10); its compression, cipher and signatures are assumptions there and are tested.
- Signature schemes are assumptions in every proof. ML-DSA-65 and ML-DSA-87 (the RustCrypto `ml-dsa` crate, not independently audited) are checked instead against NIST's ACVP known-answer vectors for key generation, deterministic and hedged signing, and verification, including 12 invalid signatures per level that must be refused, plus edge cases the vectors leave implicit: empty messages, the 255-byte context limit, wrong lengths, malformed hint encodings (the CVE-2026-24850 class) and z at its bound (`tools/strokepack/src/nist_kat.rs`); a hybrid signature also needs Ed25519 to verify.
- The proofs concern mathematical objects. Correspondence with the TypeScript and Rust code rests on shared definitions and tests, not on verified compilation.

## 6 Implementation

The system is implemented in TypeScript on the Bun runtime, with a Rust tool for packaging and Lean for proofs. Business logic lives in small service classes, entry points stay thin, and every input is validated at the boundary and again on each state change.

### 6.1 Components

| Layer     | Component                                                        | Role                                                |
| --------- | ---------------------------------------------------------------- | --------------------------------------------------- |
| Domain    | `unicode`, `validation`, `types`                                 | Code point rules, character classes, shared types   |
| Encoding  | `TernaryStrokeEncoder`, `StrokeWriter`, `ByteStrokeCodec`        | Code points and bytes to strokes and back           |
| Geometry  | `SphereGeometry`, `LanguageSphereService`, `ScriptPlaneResolver` | Planes, stroke vectors, script resolution           |
| Placement | `PlanePlacement`, `TritLattice`                                  | One point and one cell per character, with inverses |
| Search    | `WordEmbeddingService`, `WordGraph`, `PathFinder`, `MinHeap`     | 936-D word vectors, edit graph, shortest paths      |
| Storage   | PostgreSQL 3 migrations, pgvector, HNSW                          | Planes, character and word embeddings               |
| Security  | `StrokeCipher`                                                   | Passphrase encryption in the browser                |
| Web       | `converter`, `tape`, `sphere`, `sphereView`, `cipherPanel`       | Converter page, 3D sphere, encryption panel         |
| Packaging | `strokepack` (Rust), `src/strokepack/` (TypeScript wrapper)      | Signed, encrypted delta packs, manifests, trust roots |
| Proof     | `formal/Formal/` (nine files)                                    | Chapter 5                                           |

### 6.2 The converter page

The browser page converts text to strokes and back as the user types. It shows the strokes as a tape, the write and read times, and a list of every plane the text uses with a count per plane. A canvas renders the sphere with each plane as a great circle; the characters of the current text blink as points on their planes, and the active stroke is highlighted. The page respects reduced-motion settings and resolves theme colours for both light and dark modes.

Conversion of a typical sentence takes 7–15 µs for writing and a similar time for reading, and the sphere renders at 60 frames per second on the development machine.

### 6.3 Passphrase encryption in the browser

`StrokeCipher` derives a 256-bit key with PBKDF2-HMAC-SHA256 (or SHA-384 or SHA-512, chosen per message and recorded in its version byte) at 600,000 iterations, the OWASP 2023 recommendation, then encrypts with AES-256-GCM through the Web Crypto API. The header is passed as associated data, so any change to it fails decryption. Every failure returns the same message, “wrong passphrase or damaged message”, so an attacker learns nothing about which part failed. Key derivation takes about 79 ms, deliberately; the encryption itself is fast.

### 6.4 Quality gates

The TypeScript code has 1,122 tests, including a sweep over every Unicode code point for the lattice and over the whole English plane for placement. The Rust tool has 240 tests, including NIST known-answer tests for ML-DSA-65 and ML-DSA-87. Biome lint and format, the TypeScript type checker and the full test suites must pass before a change is accepted.

## 7 Strokepack: shipping software as strokes

Strokepack applies the stroke script to whole files. It asks a practical question: can a web application be stored and shipped only as strokes, and still start quickly, resist tampering and update cheaply? The tool is written in Rust with a small number of pinned crates.

> **Note:** Sections 7.2, 7.6 and 7.7 and the measurements in Sections 8.1, 8.5 and 8.7 used a demo runner (`test_run`) that serves a web app from its packs. That runner is not part of the public release, so those parts describe the experiment but cannot be reproduced from this repository. Everything else in this chapter is in the `strokepack` tool.

### 7.1 Pack format

A pack is a short binary header and a payload. The whole result is written as strokes, six per byte, with a space between bytes.

| Field                                   | Size                | Present when           |
| --------------------------------------- | ------------------- | ---------------------- |
| Magic `SPK`                             | 3 bytes             | always                 |
| Version                                 | 1 byte              | always (1)             |
| Flags                                   | 1 byte              | always                 |
| Release number                          | 8 bytes, big-endian | bit 4 set              |
| Passphrase header: iterations, salt, IV | 4 + 16 + 12 bytes   | bit 1 set, bit 3 clear |
| Key-file header: IV                     | 12 bytes            | bits 1 and 3 set       |
| Payload                                 | rest                | always                 |
| Signature                               | 64, 3,373 or 4,691 bytes | bit 5 set         |

The flag bits are: 0 compressed (gzip), 1 encrypted, 2 delta, 3 keyed, 4 released, 5 signed, 6 hybrid (Ed25519 + ML-DSA-65), 7 ML-DSA-87 (with bit 6, the ML-DSA half is ML-DSA-87). A pack that uses none of bits 2–7 is byte-for-byte the original version 1 format, so old packs still open. The full layout is in [the pack format](pack-format.md). When the pack is encrypted the whole header is passed to AES-GCM as associated data; changing any flag, the release number or the IV makes decryption fail.

The order of operations is compress, then encrypt, then sign, then write strokes. Compression must come before encryption, because ciphertext looks random and does not compress. Strokes come last, so they never reach the compressor.

### 7.2 One archive

In the demo runner, the first version packed each of the app's 31 files separately, and startup took 2.7 s, because every pack paid for its own key derivation. The runner now joins the files into one bundle (`SPB1`: a count, then a path, a length and bytes per entry), and packs that. The bundle reader rejects absolute paths, `..`, duplicate names, empty names, lengths past the end and bundles over 64 MiB. Startup fell to 0.12 s with one key derivation.

### 7.3 Key files

PBKDF2 at 600,000 rounds is right for a password a person types, but it is the cost that dominates a server's startup. The `keygen` command writes a random 256-bit key as 64 hexadecimal characters to a new file; it refuses to overwrite and sets mode 0600 on Unix. A keyed pack skips derivation and stores only the 12-byte IV. The loader accepts exactly 64 hexadecimal characters with one optional line ending, rejects an all-zero key and caps the file at 128 bytes. Secrets are read from a file or the environment, never from the command line, where other users could see them in the process list. With a key file, startup unpacking fell to 65 ms.

### 7.4 Delta packs

Most updates change a small part of an app. A delta pack stores only the difference from a base pack the server already has.

The delta format is `SPD`, a version (the hash suite), the hash of the base, the hash of the output, the output length, then a list of operations:

- **COPY** start, count: copy whole lines from the base.
- **ADD** length, bytes: insert new bytes.

To build a delta, the tool indexes every line of the base in a hash map, keeping at most 64 positions per distinct line so repetitive files cannot make it slow. For each line of the target it first tries to extend the previous copy, which keeps runs together, then looks up the line in the index. Runs shorter than 12 bytes are written as ADD, because a COPY costs 9 bytes.

Applying a delta is where the safety lies. The tool checks that the base's hash matches, that every COPY stays within the base, that the output does not exceed the declared length or a hard cap, and finally that the output's hash matches. A delta for the wrong base, a delta with a forged operation and a truncated delta are all rejected. The delta is then compressed and encrypted like any other payload, so it gains the same authentication.

### 7.5 Release counter

Encryption proves a pack came from the key holder, but not that it is the newest. An attacker who can write to the server could put back an old, genuine pack with a known bug. This is a rollback attack.

Each encrypted pack can carry a release number in its header, which is authenticated with the rest. strokepack keeps the highest release a device has accepted in a state file outside the pack folder. At startup it unpacks, reads the release after authentication, refuses anything lower than the state, and only then records the new value with an atomic write. A damaged state file is an error, not a reset to zero. Packs without encryption cannot carry a release, because an unauthenticated number proves nothing.

### 7.6 Runner

The demo runner's folder holds `base.spk` and, optionally, `update.spk`. To publish, the packer builds a new bundle, makes a delta against the current base, and writes a fresh base instead when the delta is more than half the size of the base. To serve, the runner reads the secret, opens the base, applies the update if there is one, checks the release, writes the files to `unpacked/`, verifies them, records the release and starts the server. A manifest is written for people to read, but the runner ignores it, so it cannot be used to mislead the runner.

### 7.7 Running from memory

The runner of Section 7.6 writes the decrypted app to disk and builds it there, so for as long as the server runs a readable copy of the code sits in `unpacked/`. A second runner removes this copy. It packs the built application (three files: `index.html`, `app.js` and `styles.css`) rather than its source, so no build step is needed at startup. At startup strokepack decrypts the pack to its standard output, which the runner reads straight into memory. The runner checks the release, validates the bundle against a fixed list of exactly those three names, compresses each file once with gzip, and serves the files from memory buffers.

Only three things are stored on disk: the encrypted strokes, the key (kept elsewhere) and the release state file. The plain code exists only in the server's memory. The memory runner refuses any other path in the bundle or in a request, sends gzip only when the client accepts it, and was covered by its own tests. Startup took 18 ms, of which 14 ms was the strokepack unpack step.

### 7.8 Whole programs as strokes

The byte mode places no limit on what a pack may contain. As a test, the strokepack executable itself (1,701,600 bytes) was packed with a key file into 4,571,846 bytes of strokes, rebuilt from them and run. The rebuilt file had the same SHA-256 hash as the original, and it ran normally. This shows that any software (an executable, a library or a whole app) can be stored and shipped entirely as strokes. The processor, however, always runs the rebuilt binary, never the strokes themselves.

## 8 Evaluation

All measurements were taken on one Windows 11 development machine, using release builds and Bun 1.4.4. Each time is the median of repeated runs. The numbers show orders of magnitude and the trade-offs between methods; they are not a controlled benchmark across machines.

### 8.1 Startup

| Version                       | Startup unpack | Stored size |
| ----------------------------- | -------------- | ----------- |
| 31 separate packs, passphrase | 2.7 s          | 319 KB      |
| One archive, passphrase       | 0.12 s         | 245 KB      |
| One archive, key file         | 65 ms          | 245 KB      |

The gain comes from two changes: one key derivation instead of 31, and then no derivation at all.

### 8.2 Against established tools

The input was the app's 116,580-byte bundle. Each tool was used with its usual settings.

| Tool                   | Output (bytes) | Pack   | Unpack | Authenticated |
| ---------------------- | -------------- | ------ | ------ | ------------- |
| gzip                   | 34,928         | 40 ms  | 42 ms  | no            |
| bzip2                  | 31,042         | 57 ms  | 34 ms  | no            |
| xz                     | 31,360         | 104 ms | 54 ms  | no            |
| brotli                 | 29,827         | 183 ms | 28 ms  | no            |
| zstd (in-process)      | 32,215         | 35 ms  | 1 ms   | no            |
| 7-Zip, AES             | 31,521         | 58 ms  | 84 ms  | yes           |
| GnuPG, symmetric       | 35,209         | 208 ms | 207 ms | yes           |
| OpenSSL, AES-CBC       | 34,960         | 476 ms | 462 ms | no            |
| strokepack, passphrase | 245,258        | 83 ms  | 84 ms  | yes           |
| strokepack, key file   | 245,118        | 15 ms  | 13 ms  | yes           |

Strokes cost size: in the text form measured here, about seven times a binary archive, because each byte becomes six strokes and a separator. The packed form (`--packed`, five strokes per byte) is 13 + ⌈6n/5⌉ bytes for a payload of n bytes, so it removes most of this cost. With a key file, strokepack was the fastest authenticated tool in this test. The OpenSSL command line gives no authentication; a changed byte was caught only by gzip's checksum after decryption.

### 8.3 Updates

The second release changed three small things in the app.

| Method                     | Update size  | Encrypted |
| -------------------------- | ------------ | --------- |
| zstd patch-from            | 159 bytes    | no        |
| 7-Zip, full archive again  | 31,585 bytes | yes       |
| strokepack delta, key file | 3,674 bytes  | yes       |

The strokepack delta is 67 times smaller than its full pack, and it took 14 ms to pack and 12 ms to apply. zstd's binary patch is far smaller, but it is neither encrypted nor authenticated, and it has no rollback protection.

### 8.4 Scaling

Synthetic apps of 1, 10 and 50 MB, with the same three-edit update:

| Input | Full pack | Delta       | Pack / unpack (50 MB) |
| ----- | --------- | ----------- | --------------------- |
| 1 MB  | 1.07 MB   | 2,953 bytes |                       |
| 10 MB | 11 MB     | 3,219 bytes |                       |
| 50 MB | 62 MB     | 3,415 bytes | 2.3 s / 0.5 s         |

The delta grows with the size of the change, not the size of the app. Peak memory at 50 MB was about 180 MB.

### 8.5 Serving

Three servers ran side by side: the normal app (port 5173), the app unpacked from the release 1 base pack (5174) and the app unpacked from base plus release 2 delta (5176).

| Measure                     | Normal   | Release 1 | Release 2 delta |
| --------------------------- | -------- | --------- | --------------- |
| Requests per second         | \~7,000  | \~7,000   | \~7,000         |
| CPU per 3,000 requests      | 563 ms   | 594 ms    | 573 ms          |
| Working set                 | 32.9 MB  | 37.8 MB   | 37.8 MB         |
| Total storage while running | \~176 KB | \~421 KB  | \~425 KB        |

Once unpacked, the app is served as ordinary files, so request speed does not change. The cost is paid once at startup (at most 16 ms of CPU and 5 MB of memory for unpacking) and in storage.

### 8.6 Tamper and rollback tests

- Every single-stroke change to a pack was rejected.
- Putting back an older genuine pack was refused.
- Deleting `update.spk` to fall back to release 1 was refused.
- A damaged release state file stopped startup instead of resetting it.

### 8.7 Four ways of serving

Four servers ran the same app side by side: the normal app (port 5173), the app unpacked to disk from release 1 (5174), the same from base plus release 2 delta (5176), and the app decrypted into memory (5177). Each was sent 6,000 requests, 32 at a time, with gzip allowed; each figure is the median of three runs.

| Measure                | Normal           | Strokes on disk          | Delta on disk            | Strokes in memory      |
| ---------------------- | ---------------- | ------------------------ | ------------------------ | ---------------------- |
| Requests per second    | 7,006            | 6,871                    | 6,894                    | 31,458                 |
| CPU per 3,000 requests | 531 ms           | 602 ms                   | 547 ms                   | 94 ms                  |
| Data per request       | 19.7 KB          | 19.7 KB                  | 19.7 KB                  | 6.5 KB                 |
| Working set            | 36.7 MB          | 36.9 MB                  | 35.8 MB                  | 36.4 MB                |
| Startup                | 376 ms (build)   | 65 ms + 323 ms build     | 41 ms + 323 ms build     | 18 ms                  |
| Stored on disk         | 176 KB, readable | 245 KB + 176 KB readable | 249 KB + 176 KB readable | 138 KB, encrypted only |

The memory server was 4.5 times faster and used 5.6 times less CPU. The gain comes from the serving method, not from the strokes: the other servers read a file from disk for every request and send it uncompressed, whereas the memory server sends a buffer it compressed once. A normal app served the same way would gain the same. What the strokes do is make this design natural, because the code must be decrypted into memory in any case. Memory use was the same for all four servers, because nearly all of it is the Bun runtime; the app itself adds 80 KB.

### 8.8 Programs

For the executable of Section 7.8, the rebuilt and original programs ran at the same speed, as expected, since they are identical files: start-up took 9.4 ms and 8.3 ms, and a 1.7 MB packing task 152.6 ms and 151.4 ms (medians of 15 runs). Rebuilding the program from encrypted strokes took 5.7 ms of strokepack's own work, of which decryption was 0.34 ms and decompression 5.3 ms. The whole step, including launching the unpacker and writing the file, took 39 ms.

## 9 Security analysis

The [security model](security.md) and [trust roots](trust-roots.md) guides are the maintained reference; where they and this chapter ever differ, they take precedence.

### 9.1 Strokes are not a cipher

A new notation can look hard to read, but it gives no protection. The stroke code is fixed, public and fully described in Chapter 3; anyone who sees a pack can decode it in a few lines of code. This follows Kerckhoffs's principle: a system must stay secure when everything except the key is known \[18\]. All protection in strokepack comes from standard, reviewed primitives: AES-256-GCM, PBKDF2-HMAC, SHA-256, SHA-384 or SHA-512 \[19\], Ed25519 \[20\] and ML-DSA-65 or ML-DSA-87 \[21\] signatures, and RFC 6962 Merkle trees \[22\].

### 9.2 Threat model

The attacker can read and write the pack folder, for example through a misconfigured upload or a stolen backup. The attacker does not have the key file, the passphrase or the signing keys, and cannot change the strokepack program or the device's state, verify-key and trust-root files. The table covers packs; signed manifests, mix-and-match and trust roots are covered in the [security model](security.md).

| Attack                                | Defence                               | Result in tests                            |
| ------------------------------------- | ------------------------------------- | ------------------------------------------ |
| Read the app's code from a pack       | AES-256-GCM                           | Not possible without the key               |
| Change any byte or stroke             | GCM tag over header and payload       | Rejected                                   |
| Forge a pack without the signing key  | Ed25519 or hybrid Ed25519 + ML-DSA    | Rejected                                   |
| Change a flag or the release number   | Header is associated data             | Rejected                                   |
| Delta for another base                | Base hash check                       | Rejected                                   |
| Forged COPY outside the base          | Bounds check                          | Rejected                                   |
| Oversized output                      | Declared length and hard cap          | Rejected                                   |
| Old genuine pack (rollback)           | Authenticated release + state file    | Refused                                    |
| Delete the update to fall back        | Release state                         | Refused                                    |
| Guess a passphrase                    | 600,000 PBKDF2 rounds                 | Slow, but only as strong as the passphrase |
| Path tricks in a bundle               | Path validation                       | Rejected                                   |
| Read the secret from the process list | Secrets only from file or environment | Not exposed                                |

### 9.3 Comparison with The Update Framework

The Update Framework (TUF) is the established design for secure software updates. It guards against rollback, freeze, mix-and-match and arbitrary-software attacks, using signed metadata, separate roles, threshold signatures and key rotation. Strokepack now covers most of this for a single publisher: signed packs and manifests, roles limited to name prefixes, threshold-signed trust roots with key rotation, expiring metadata and per-device rollback counters. It does not have TUF's separate snapshot and timestamp roles, and it has not been independently audited.

### 9.4 Known gaps

- **Freeze within the lifetime.** Manifests expire (at most 366 days) and trust roots expire (at most about 3 years); an attacker can still serve a valid manifest until it expires.
- **Shared key, no signatures** (since closed). Anyone who can unpack could also make packs. Packs are now signed: the build server holds the private key and devices only the public key, so a captured device can read packs but cannot publish one. New keys are hybrid, Ed25519 plus ML-DSA-65 (FIPS 204), and a device with a hybrid key accepts a pack only when both signatures verify, so forging an update needs breaking both a classical and a post-quantum algorithm. Ed25519-only keys remain for devices not yet migrated.
- **Shared manifest counter.** One device state holds one manifest version for all signers, so a stolen role key can sign a very high version and block every later manifest on that device until the state is reset (see the [security model](security.md)).
- **Signatures need a verify key.** Signatures are enforced only when the device has a verify key or a trust root.
- **Plaintext on disk.** Whatever unpacks a pack to disk leaves a readable copy there. `strokepack unpack <in> -` writes to standard output instead, so a runner can keep the plain code only in memory, as the demo runner of Section 7.7 did.
- **Size leaks.** Encryption hides content but not length; the size of an update shows roughly how much changed.
- **State file trust.** The state file's checksum detects damage but is not a MAC. Whoever can write the state, trust-root or verify-key file controls the device's rollback and signature checks.
- **No external audit.** The code has tests and passed lint and type checks, but nobody outside the project has reviewed it.

In short, strokepack is sound for its stated threat model, but until it has been independently audited it should not be treated as a replacement for a mature, audited update framework.

## 10 Applications and commercial potential

This chapter asks where strokepack would be useful in practice, and whether it could be sold as a tool. It is an assessment by the author, not the result of market research; no potential customers have yet been interviewed.

### 10.1 Where it helps

| Setting                                                                  | Problem addressed                                                                      |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| Self-hosted and on-premise software                                      | No readable code on disks, in backups or in copied folders                             |
| Edge and IoT devices (kiosks, routers, sensors, point-of-sale terminals) | Updates of a few kilobytes that are encrypted, authenticated and protected against rollback while the device state file is intact |
| Container images and cloud deployments                                   | A leaked image, snapshot or backup holds only encrypted strokes                        |
| Stolen or retired disks                                                  | Only encrypted strokes are stored, provided the key is kept on separate storage        |
| Slow or costly networks (ships, rural sites, satellite links)            | The size of an update follows the size of the change, not of the app                   |
| Regulated sectors (health, finance, government)                          | Evidence that code at rest is encrypted, authenticated and versioned                   |

### 10.2 What it does not solve

A machine that runs the software must hold the key, so whoever controls that machine can extract the key or read the program from memory. Strokepack therefore protects against outsiders, leaks and tampering, not against the owner of the machine. Tools that try to protect code from its own users, such as obfuscators and software protectors, address a different and harder problem. Hardware memory encryption (AMD SEV, Intel TDX) would narrow the gap further, but it does not remove the key from the machine. As Chapter 9 shows, the strokes themselves add no security.

### 10.3 Existing tools

| Need                             | Established tools                      |
| -------------------------------- | -------------------------------------- |
| Updates for devices              | Mender, balena, RAUC, SWUpdate, Uptane |
| Secure update design and signing | TUF, Sigstore and cosign               |
| Compressed executables           | UPX                                    |
| Protecting code from its users   | VMProtect, Themida, Jscrambler         |
| Encrypting whole disks           | BitLocker, LUKS                        |

Most of these do one of strokepack's jobs, or need a server platform to run. Strokepack's distinguishing feature is that one small program combines encryption, post-quantum hybrid signatures, delta updates and rollback protection, with no infrastructure.

### 10.4 Steps before a product

Signatures (hybrid Ed25519 + ML-DSA-65 or ML-DSA-87), key rotation, expiring metadata, the packed form and an open-source licence (Apache-2.0) are done. What remains:

1. An independent security audit; without one, security buyers are unlikely to trust the tool.
2. Hardware key storage: TPM and cloud key services.
3. Builds for several platforms.

### 10.5 Business model and assessment

Security tools are hard to sell closed, because buyers want to inspect them. A plausible model is an open-source core (pack, unpack and run) with a paid tier for an update server, a dashboard, staged rollout to fleets of devices, key management, audit logs and support. The most promising first customers are small companies that ship software to devices or customer sites.

| Question                  | Assessment                                                                     |
| ------------------------- | ------------------------------------------------------------------------------ |
| Does the technology work? | Yes, as measured in Chapter 8                                                  |
| What is distinctive?      | The combination and its simplicity, not the strokes                            |
| Is it ready to sell?      | Not yet: an independent audit, hardware key storage and wider platform builds are needed |
| Best first market         | Updates for edge devices and self-hosted software                              |

As research, the work stands now. As a product, it needs several months of hardening, and interviews with a handful of possible users before further building.

## 11 Limitations and future work

### 11.1 Limitations

- **Size.** The text form takes about seven times the space of binary data. The packed form (`--packed`, five strokes per byte) removes most of this cost; the measurements in Chapter 8 use the text form.
- **Form, not meaning.** The sphere places words by how they are written, not by what they mean. “Cat” is close to “car” and far from “kitten”. Search finds spelling neighbours, not synonyms.
- **Hand-chosen layout.** The plane order, the 0.1 / 0.8 / 0.1 split for placement and the lattice digit dealing are design choices. They are proven consistent, but not shown to be the best.
- **Scope of the proofs.** The Lean proofs cover the encoding, lattice, geometry, plane rules, Hilbert block skipping and strokepack's stroke forms, manifests, Merkle proofs, trust-root rules, signature-scheme rules and hash-suite rules. They do not cover the TypeScript or Rust code itself, the database, compression or cryptography, which are assumptions (Section 5.12); agreement between the proofs and the code rests on tests.
- **One machine.** All timings come from one development machine. They show relative cost, not performance in production.
- **Small data.** Word search was tested on dictionary-sized sets, not on millions of words.
- **No user study.** Nobody has yet tried to learn to read or write the stroke script by hand.

### 11.2 Future work

- Give each signing role its own manifest counter, so a stolen role key can no longer block other roles' updates.
- Combine the form-based sphere with a meaning-based embedding, and compare the two on search tasks.
- Extend the Lean proofs to the delta format, showing that apply(base, diff(base, target)) = target.
- Run a small study of how quickly people can learn to read strokes.

## 12 Conclusion

This thesis presented a three-stroke script that can write any Unicode text and any binary file. It placed every writing system on a plane through the centre of one sphere and gave every character a single point and a single lattice cell. The central claims are proven in Lean 4 without unproven steps: encoding is reversible, distinct characters get distinct strokes and cells, and the geometry is consistent. The design was implemented in TypeScript, PostgreSQL with pgvector, and Rust, with 1,122 and 240 tests.

Strokepack showed that a real web app can be stored and shipped only as strokes. With one archive and a key file it starts in 65 ms, rejected every single-stroke change tested, refuses rollbacks, and ships a three-edit update in 3.7 KB, whether the app is 116 KB or 50 MB. Once running it serves requests as fast as the normal app. Decrypted into memory instead of onto disk, the same app keeps no readable code on disk, starts in 18 ms and, served from memory buffers, handled 4.5 times as many requests. Whole programs can be stored the same way: an executable rebuilt from its strokes was identical to the original and ran at the same speed.

The main costs are clear: the text form is about seven times larger than binary (the packed form removes most of this), the sphere captures form rather than meaning, and security comes entirely from standard cryptography, not from the script. Within those limits, the work shows that an unusual, visual notation can be made exact, provable and practical.

## References

1. The Unicode Consortium. _The Unicode Standard_, Version 15.1. Mountain View, CA, 2023.
2. S. Josefsson. _The Base16, Base32, and Base64 Data Encodings_. RFC 4648, IETF, 2006.
3. N. P. Brusentsov et al. Setun, a ternary computer. Moscow State University, 1958. See also D. E. Knuth, _The Art of Computer Programming_, Vol. 2, §4.1 on balanced ternary.
4. G. Salton, A. Wong and C. S. Yang. A vector space model for automatic indexing. _Communications of the ACM_ 18(11), 1975.
5. S. Deerwester, S. T. Dumais, G. W. Furnas, T. K. Landauer and R. Harshman. Indexing by latent semantic analysis. _Journal of the American Society for Information Science_ 41(6), 1990.
6. T. Mikolov, K. Chen, G. Corrado and J. Dean. Efficient estimation of word representations in vector space. arXiv:1301.3781, 2013.
7. J. Pennington, R. Socher and C. D. Manning. GloVe: Global vectors for word representation. _EMNLP_, 2014.
8. P. Bojanowski, E. Grave, A. Joulin and T. Mikolov. Enriching word vectors with subword information. _TACL_ 5, 2017.
9. J. Devlin, M.-W. Chang, K. Lee and K. Toutanova. BERT: Pre-training of deep bidirectional transformers for language understanding. _NAACL_, 2019.
10. M. Artetxe and H. Schwenk. Massively multilingual sentence embeddings for zero-shot cross-lingual transfer and beyond. _TACL_ 7, 2019; F. Feng et al. Language-agnostic BERT sentence embedding. _ACL_, 2022.
11. pgvector: open-source vector similarity search for PostgreSQL. github.com/pgvector/pgvector. HNSW: Y. A. Malkov and D. A. Yashunin, _IEEE TPAMI_ 42(4), 2020.
12. A. Tridgell and P. Mackerras. The rsync algorithm. Technical report TR-CS-96-05, Australian National University, 1996.
13. D. Korn, J. MacDonald, J. Mogul and K. Vo. _The VCDIFF Generic Differencing and Compression Data Format_. RFC 3284, IETF, 2002.
14. C. Percival. Naive differences of executable code (bsdiff), 2003; Google, Courgette, 2009; Git packfile documentation; Zstandard manual, `--patch-from`.
15. M. Dworkin. _Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC_. NIST SP 800-38D, 2007.
16. K. Moriarty, B. Kaliski and A. Rusch. _PKCS #5: Password-Based Cryptography Specification Version 2.1_. RFC 8018, IETF, 2017; OWASP Password Storage Cheat Sheet, 2023.
17. J. Samuel, N. Mathewson, J. Cappos and R. Dingledine. Survivable key compromise in software update systems. _ACM CCS_, 2010 (The Update Framework); T. Karthik et al. Uptane: Securing software updates for automobiles. _escar Europe_, 2016.

18. A. Kerckhoffs. La cryptographie militaire. _Journal des sciences militaires_ IX, 1883.
19. NIST. _Secure Hash Standard (SHS)_. FIPS 180-4, 2015.
20. S. Josefsson and I. Liusvaara. _Edwards-Curve Digital Signature Algorithm (EdDSA)_. RFC 8032, IETF, 2017.
21. NIST. _Module-Lattice-Based Digital Signature Standard_. FIPS 204, 2024.
22. B. Laurie, A. Langley and E. Kasper. _Certificate Transparency_. RFC 6962, IETF, 2013.

## Appendix A: Reproducing the results

### A.1 Environment

| Item               | Version                                              |
| ------------------ | ---------------------------------------------------- |
| Operating system   | Windows 11 Pro                                       |
| JavaScript runtime | Bun 1.4.4                                            |
| Lean               | v4.37.0-rc2 with Mathlib                             |
| Rust               | stable; crates pinned in `Cargo.lock`                |
| Database           | PostgreSQL with pgvector (HNSW, cosine)              |

### A.2 Commands

| Task                             | Command                                                  |
| -------------------------------- | -------------------------------------------------------- |
| TypeScript lint, types and tests | `bun run check`                                          |
| Rust tests                       | `cargo test` in `tools/strokepack`                       |
| Rust lint                        | `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` |
| Lean proofs                      | `lake exe cache get && lake build Formal` in `formal/`   |
| Build the web app                | `bun run web/build.ts`                                   |
| Make a key file                  | `strokepack keygen <file>`                               |

### A.3 Settings

strokepack reads its secret from `--key-file` or `STROKEPACK_KEY_FILE`, or from `STROKEPACK_PASSPHRASE` when no key file is set. Secrets are never passed on the command line. Every option and environment variable is listed in the [CLI reference](cli.md).
