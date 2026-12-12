# Language planes

The language sphere gives each language its own plane through the centre of a unit sphere. A character's language picks the plane, and its 13 strokes become directions inside that plane. The shipped configuration, `config/languages.json`, lists 46 language planes: 45 languages and `und` ("Other scripts"). Three shared planes for special characters, emoji and math symbols are added after them, for 49 planes in all. This page explains how a character is assigned to a plane, the geometry in brief, and lists every plane.

## The configuration

`config/languages.json` is a list of `{ "code", "name" }` objects. The order matters: it fixes each plane's angle. `und` must be the last language. `LanguageSphereService.build` validates the list and appends the shared planes `special`, `emoji` and `math`.

> Adding, removing or reordering a language changes every plane's angle. Stored embeddings must then be rebuilt (`bun run seed` and `bun run seed:words`).

The Lean model keeps its own copy of this list. `tests/LanguagePlanes.test.ts` fails if the copy and `config/languages.json` drift apart.

## How a character finds its plane

`ScriptPlaneResolver.planeFor(codePoint)` decides the plane in this order. The first matching rule wins.

1. Control characters and unassigned code points are rejected.
2. Non-ASCII emoji (Unicode `Extended_Pictographic` or `Emoji_Component`) go to the **emoji** plane. ASCII digits, `#` and `*` are not treated as emoji.
3. Characters with the Unicode `Math` property go to the **math** plane.
4. Anything that is not a letter, mark or digit goes to the **special** plane.
5. Latin, Common and Inherited script letters, marks and digits go to the Latin-script language you choose when you build the resolver (for example `en`).
6. Other letters, marks and digits go to the plane of their Unicode script.
7. A script with no plane of its own goes to **Other scripts** (`und`), never to an unrelated language.

Steps 1 to 4 are the character's *class*, computed by `classify` in `src/domain/unicode.ts`.

### Scripts shared by several languages

Three scripts are used by more than one language here. The surrounding text decides, through a `ScriptContext` built by `scriptContextFor(text)`:

- **Han** goes to Chinese (`zh`), or to Japanese (`ja`) when the text contains any Hiragana or Katakana.
- **Arabic** goes to Urdu (`ur`) when the text has a letter that Urdu uses and Arabic does not (ٹ ڈ ڑ ں ھ ہ ے ۓ). Otherwise it goes to Persian (`fa`) when the text has one of پ چ ژ گ ک ی. Otherwise it goes to Arabic (`ar`). Urdu is checked first because Urdu also uses the Persian letters.
- **Cyrillic** goes to Ukrainian (`uk`) when the text has ґ, є, і or ї (either case). Otherwise it goes to Russian (`ru`).

Without a context, the resolver uses the defaults: `zh`, `ar` and `ru`. If a configuration has no Persian or Ukrainian plane, those characters fall back to Arabic or Russian.

This rule is deterministic and easy to explain, but it is a heuristic. Han-only Japanese text is read as Chinese. Short Urdu or Persian text without the telling letters is read as Arabic. Ukrainian text without ґ, є, і or ї is read as Russian.

Aramaic is the one language with two scripts: Syriac and Imperial Aramaic both go to `arc`.

### Example

Run from the repository root with `bun run example.ts`:

```ts
import languages from "./config/languages.json";
import { LanguageSphereService } from "./src/services/LanguageSphereService.ts";
import { PlanePlacement } from "./src/services/PlanePlacement.ts";
import {
  ScriptPlaneResolver,
  scriptContextFor,
} from "./src/services/ScriptPlaneResolver.ts";

const planes = new LanguageSphereService().build(languages);
console.log(planes.length);

const text = "Привіт";
const resolver = new ScriptPlaneResolver(planes, "en", scriptContextFor(text));
const plane = resolver.planeFor(text.codePointAt(0) ?? 0);
console.log(plane.code, plane.name);

const placement = new PlanePlacement(planes);
const point = placement.pointFor(plane, 0x041f);
const back = placement.locate(point);
console.log(back.plane.code, back.codePoint.toString(16));
```

Output:

```text
49
uk Ukrainian
uk 41f
```

The text contains `і`, so its Cyrillic letters go to the Ukrainian plane. `locate` turns the point back into the same plane and code point.

## Sphere geometry in brief

**Planes.** All planes contain the vertical axis (0, 0, 1), which is the direction of the `|` stroke. They differ only by a rotation about that axis. Plane *k* of *n* has the angle π·k/n, so the planes are spread evenly over a half turn. With 49 planes, neighbours are about 3.67° apart. The code is in `SphereGeometry`.

**Strokes.** A stroke with slope *s* on a plane at angle φ is the unit vector (cos s · cos φ, cos s · sin φ, sin s). Rotation about the shared axis keeps dot products, so the stroke kernel from [stroke-script.md](stroke-script.md) is the same on every plane.

**One point per character.** For display, `PlanePlacement` puts each character at a single point on its plane. The longitude is the plane angle. The latitude rises strictly with the code point. The plane's main alphabet range takes 80% of the half circle, and code points below and above it share 10% at each end. The poles, which every plane shares, are never used. `locate` is the exact inverse of `pointFor`. Latin-script planes use U+0041 to U+007A as their main range. `und` and the shared planes use the whole code space.

**One cell per code point.** `TritLattice` gives every code point an integer cell in a 243 × 81 × 81 grid. The 13 digits are dealt like cards: digits 0, 3, 6, 9 and 12 form *x*; digits 1, 4, 7 and 10 form *y*; digits 2, 5, 8 and 11 form *z*. The grid has exactly 3^13 cells, one per 13-stroke code, and the mapping is proved one-to-one (see [proofs.md](proofs.md)).

## Word vectors in brief

`LanguageSphereService.embedCharacter` turns one character into 39 numbers: its 13 strokes, each a 3D unit vector on its plane, scaled to unit length.

`WordEmbeddingService` turns a word into 936 numbers. A word has 1 to 24 code points and no whitespace. Slot *i* (39 numbers) holds character *i*; letters sit on the word's language plane and emoji, math and special characters on their shared planes. Unused slots are zero, and the vector is scaled to unit length.

For two words on one plane, the cosine similarity depends only on two counts over the aligned strokes: *M*, the strokes that are equal, and *A*, the strokes that are 45° apart:

```text
similarity = (2M + A·√2) / (26·√(len(q)·len(w)))
```

Words are stored in a PostgreSQL `vector(936)` column with an HNSW cosine index. The same counts drive the exact integer ranking used by the sealed flat index readers (see [readers.md](readers.md)). The integer ranking is proved to match the cosine order.

## All planes

Angles are for the shipped configuration of 49 planes. "Main range" is the range that gets 80% of the plane's half circle.

| # | Code | Name | Script | Main range | Angle |
| --- | --- | --- | --- | --- | --- |
| 0 | `en` | English | Latin, when chosen | U+0041–U+007A | 0.00° |
| 1 | `es` | Spanish | Latin, when chosen | U+0041–U+007A | 3.67° |
| 2 | `fr` | French | Latin, when chosen | U+0041–U+007A | 7.35° |
| 3 | `de` | German | Latin, when chosen | U+0041–U+007A | 11.02° |
| 4 | `hi` | Hindi | Devanagari | U+0900–U+097F | 14.69° |
| 5 | `ru` | Russian | Cyrillic (default) | U+0400–U+04FF | 18.37° |
| 6 | `ja` | Japanese | Hiragana, Katakana; Han with kana | U+3040–U+30FF | 22.04° |
| 7 | `ar` | Arabic | Arabic (default) | U+0600–U+06FF | 25.71° |
| 8 | `ur` | Urdu | Arabic, by context | U+0600–U+06FF | 29.39° |
| 9 | `el` | Greek | Greek | U+0370–U+03FF | 33.06° |
| 10 | `he` | Hebrew | Hebrew | U+0590–U+05FF | 36.73° |
| 11 | `ko` | Korean | Hangul | U+AC00–U+D7AF | 40.41° |
| 12 | `th` | Thai | Thai | U+0E00–U+0E7F | 44.08° |
| 13 | `bn` | Bengali | Bengali | U+0980–U+09FF | 47.76° |
| 14 | `ta` | Tamil | Tamil | U+0B80–U+0BFF | 51.43° |
| 15 | `te` | Telugu | Telugu | U+0C00–U+0C7F | 55.10° |
| 16 | `gu` | Gujarati | Gujarati | U+0A80–U+0AFF | 58.78° |
| 17 | `pa` | Punjabi | Gurmukhi | U+0A00–U+0A7F | 62.45° |
| 18 | `it` | Italian | Latin, when chosen | U+0041–U+007A | 66.12° |
| 19 | `zh` | Chinese | Han (default) | U+4E00–U+9FFF | 69.80° |
| 20 | `sw` | Swahili | Latin, when chosen | U+0041–U+007A | 73.47° |
| 21 | `yo` | Yoruba | Latin, when chosen | U+0041–U+007A | 77.14° |
| 22 | `ha` | Hausa | Latin, when chosen | U+0041–U+007A | 80.82° |
| 23 | `zu` | Zulu | Latin, when chosen | U+0041–U+007A | 84.49° |
| 24 | `am` | Amharic | Ethiopic | U+1200–U+137F | 88.16° |
| 25 | `zgh` | Tamazight | Tifinagh | U+2D30–U+2D7F | 91.84° |
| 26 | `pt` | Portuguese | Latin, when chosen | U+0041–U+007A | 95.51° |
| 27 | `tr` | Turkish | Latin, when chosen | U+0041–U+007A | 99.18° |
| 28 | `vi` | Vietnamese | Latin, when chosen | U+0041–U+007A | 102.86° |
| 29 | `id` | Indonesian | Latin, when chosen | U+0041–U+007A | 106.53° |
| 30 | `uk` | Ukrainian | Cyrillic, by context | U+0400–U+04FF | 110.20° |
| 31 | `fa` | Persian | Arabic, by context | U+0600–U+06FF | 113.88° |
| 32 | `kn` | Kannada | Kannada | U+0C80–U+0CFF | 117.55° |
| 33 | `ml` | Malayalam | Malayalam | U+0D00–U+0D7F | 121.22° |
| 34 | `or` | Odia | Oriya | U+0B00–U+0B7F | 124.90° |
| 35 | `si` | Sinhala | Sinhala | U+0D80–U+0DFF | 128.57° |
| 36 | `my` | Burmese | Myanmar | U+1000–U+109F | 132.24° |
| 37 | `km` | Khmer | Khmer | U+1780–U+17FF | 135.92° |
| 38 | `lo` | Lao | Lao | U+0E80–U+0EFF | 139.59° |
| 39 | `ka` | Georgian | Georgian | U+10A0–U+10FF | 143.27° |
| 40 | `hy` | Armenian | Armenian | U+0530–U+058F | 146.94° |
| 41 | `bo` | Tibetan | Tibetan | U+0F00–U+0FFF | 150.61° |
| 42 | `dv` | Dhivehi | Thaana | U+0780–U+07BF | 154.29° |
| 43 | `chr` | Cherokee | Cherokee | U+13A0–U+13FF | 157.96° |
| 44 | `arc` | Aramaic | Syriac, Imperial Aramaic | U+0700–U+074F | 161.63° |
| 45 | `und` | Other scripts | any script without its own plane | whole code space | 165.31° |
| 46 | `special` | Special characters | shared: not a letter, mark or digit | whole code space | 168.98° |
| 47 | `emoji` | Emoji | shared: non-ASCII emoji | whole code space | 172.65° |
| 48 | `math` | Mathematical symbols | shared: Unicode Math property | whole code space | 176.33° |

"Latin, when chosen" means the plane receives Latin, Common and Inherited letters and digits only when it is the Latin-script language given to the resolver. Imperial Aramaic (U+10840–U+1085F) sits above the Aramaic main range, in the top 10% of that plane.

## See also

- [stroke-script.md](stroke-script.md) for the stroke alphabet.
- [proofs.md](proofs.md) for the Lean proofs about planes and placement.
- [thesis.md](thesis.md), chapter 4, for the full description.
