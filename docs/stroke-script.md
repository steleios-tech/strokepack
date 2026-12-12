# The stroke script

The stroke script writes data with three strokes: `\`, `|` and `/`. Each stroke is one base-3 digit. A Unicode code point is always 13 strokes and a byte is always 6 strokes, so encoding and decoding are exact and need no length markers. This page explains the alphabet, the two modes (text and byte), the properties you can rely on, and how to use the TypeScript library.

## The alphabet

There are three strokes. Each one is a digit and a direction.

- `\` is digit **0**. Its slope is 135°.
- `|` is digit **1**. Its slope is 90°.
- `/` is digit **2**. Its slope is 45°.

The three directions are 45° apart. Two equal strokes have a dot product of 1. A `|` against either slanted stroke gives √2/2. A `/` against a `\` gives 0. This small kernel is what the word similarity in [language-planes.md](language-planes.md) is built on.

Digits are written most significant first, like ordinary numbers.

## Text mode: code points

Text mode writes every Unicode code point as **13 strokes**. The code point is written in base 3, padded with leading zeros to 13 digits, and each digit is drawn as its stroke.

Thirteen digits are enough because 3^13 = 1,594,323 is larger than the highest code point, 0x10FFFF (1,114,111). Twelve would not be enough, since 3^12 = 531,441. The highest code point, U+10FFFF, is `2002121021101` in base 3.

The place values are 3^12 = 531,441 for the first stroke down to 3^0 = 1 for the last.

```text
Char  Code point  Base 3          Strokes
A     U+0041      0000000002102   \\\\\\\\\/|\/
a     U+0061      0000000010121   \\\\\\\\|\|/|
न     U+0928      0000010012211   \\\\\|\\|//||
п     U+043F      0000001111021   \\\\\\||||\/|
中    U+4E2D      0001000110020   \\\|\\\||\\/\
😀    U+1F600     0020112021201   \\/\||/\/|/\|
```

In a written text, the 13-stroke glyphs are separated by **one space**. One glyph is written per code point, so an emoji sequence such as a family emoji (joined with U+200D) becomes one glyph per code point, joiners included.

Characters from the same Unicode block share their leading strokes. The left end of a glyph is a rough signal of the script.

### What text mode accepts

The writer (`StrokeWriter`) accepts any text of 1 to 10,000 code points, as long as every code point is *writable*:

- It must be a Unicode scalar value: 0 to 0x10FFFF, not a surrogate.
- It must not be a control character (general category Cc). This includes newline and tab.
- It must not be unassigned (general category Cn). This also excludes the 66 noncharacters.

Private-use characters are allowed. Whitespace other than controls (for example a normal space) is allowed.

The reader is strict. It splits on single spaces, and every glyph must be exactly 13 strokes that decode to a writable code point. Anything else is rejected with a validation error that names the glyph's position.

> Text mode cannot hold a newline or a tab, because those are control characters. To store arbitrary data, use byte mode.

## Byte mode: raw bytes

Byte mode writes each byte as **6 strokes**. Six is the smallest width that fits a byte: 3^6 = 729 is at least 256, but 3^5 = 243 is not.

```text
Byte  Base 3  Strokes
0     000000  \\\\\\
72    002200  \\//\\
255   100110  |\\||\
```

The encoder (`ByteStrokeCodec`) separates the 6-stroke groups with spaces. The decoder ignores all whitespace, so text that was wrapped or re-spaced still decodes. A 6-stroke group whose value is above 255 is rejected; for example `//////` is 728. Of the 729 possible groups, 473 are invalid, so many random corruptions are caught even before any cryptographic check.

Byte mode is limited to 128 KiB (131,072 bytes) per call. This is a guard against very large inputs.

Byte mode is what strokepack calls the *text form* of a pack: 6 strokes per byte, 7 characters on disk with the space. Strokepack also has a *packed form* that stores 5 strokes per byte. See [pack-format.md](pack-format.md) and [stroke-modes.md](stroke-modes.md) for the pack formats and their measured sizes.

## Properties

- **Exact.** Every code point up to 0x10FFFF has exactly one 13-stroke form, and every 13-stroke form decodes to one number. Every byte has exactly one 6-stroke form. Both directions are proved in Lean (see [proofs.md](proofs.md)).
- **Canonical.** There is only one valid way to write a given value. Byte-mode decoding accepts only stroke strings that are exactly the encoding of the bytes they decode to, so no two different stroke strings stand for the same bytes (apart from whitespace in byte mode, which is ignored).
- **Fixed width.** No length prefix or terminator is needed. A stream can be split into glyphs without parsing.
- **Self-checking in byte mode.** Most 6-stroke groups are not valid bytes, so damage is often detected early.
- **Not compact.** Each stroke carries about 1.585 bits, but takes a full character when stored as text. Text mode costs 14 characters per code point (13 strokes and a space). Byte mode costs 7 characters per byte.
- **Not secret.** The strokes are an encoding, not a cipher. Anyone can read them. Encrypt first if the data is private (see [security.md](security.md)).

## Using the library

The stroke script lives in `src/services`:

- `TernaryStrokeEncoder` turns one code point into its 13 base-3 digits (`toTernary`) or strokes (`toStrokes`).
- `StrokeWriter` writes and reads whole texts (`write`, `read`).
- `ByteStrokeCodec` writes and reads bytes (`encode`, `decode`).

All of them throw a `ValidationError` on bad input. Run this from the repository root with `bun run example.ts`:

```ts
import { ByteStrokeCodec } from "./src/services/ByteStrokeCodec.ts";
import { StrokeWriter } from "./src/services/StrokeWriter.ts";
import { TernaryStrokeEncoder } from "./src/services/TernaryStrokeEncoder.ts";

const encoder = new TernaryStrokeEncoder();
console.log(encoder.toTernary(0x41));
console.log(encoder.toStrokes(0x41).join(""));

const writer = new StrokeWriter();
const script = writer.write("Hi 中");
console.log(script);
console.log(writer.read(script));

const codec = new ByteStrokeCodec();
const strokes = codec.encode(new Uint8Array([0, 72, 255]));
console.log(strokes);
console.log(codec.decode(strokes));

try {
  writer.write("a\tb");
} catch (error) {
  console.log((error as Error).message);
}
```

Output:

```text
0000000002102
\\\\\\\\\/|\/
\\\\\\\\\//\\ \\\\\\\\|\//\ \\\\\\\\\|\|/ \\\|\\\||\\/\
Hi 中
\\\\\\ \\//\\ |\\||\
Uint8Array(3) [ 0, 72, 255 ]
unsupported character U+0009: controls, unassigned code points and lone surrogates are not allowed
```

The space in `"Hi 中"` is itself a code point (U+0020), so the text has four glyphs.

The tests in `tests/TernaryStrokeEncoder.test.ts`, `tests/StrokeWriter.test.ts`, `tests/ByteStrokeCodec.test.ts` and `tests/unicode.test.ts` cover round trips (accents, CJK, math, emoji sequences, flags, private use) and every rejection rule. Run them with `bun test`.

## Where to go next

- [language-planes.md](language-planes.md) places each character on the language sphere.
- [pack-format.md](pack-format.md) shows how strokepack stores files as strokes.
- [typescript-api.md](typescript-api.md) lists the TypeScript API.
- [thesis.md](thesis.md), chapter 3, gives the full background.
