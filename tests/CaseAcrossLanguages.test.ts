import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { StrokeWriter } from "../src/services/StrokeWriter.ts";
import { VectorDecoder } from "../src/services/VectorDecoder.ts";
import { WordEmbeddingService } from "../src/services/WordEmbeddingService.ts";

// Case across every language: the stroke code is lossless, so text keeps
// its exact case in every script (nothing is folded, guessed or
// normalised), and the names a command takes (modes, language codes) are
// exact, so a mistyped one is refused rather than guessed.

const ROOT = join(import.meta.dir, "..");
const languages: { code: string; name: string }[] = await Bun.file(
	join(ROOT, "config/languages.json"),
).json();
const planes = new LanguageSphereService().build(languages);
const decoder = new VectorDecoder(planes);
const writer = new StrokeWriter();

// Case pairs from every cased script, and the special cases where case
// mapping depends on the language or changes the length.
const CASED: [string, string][] = [
	["HELLO", "hello"], // Latin
	["İSTANBUL", "istanbul"], // Turkish dotted capital I
	["ISPARTA", "ısparta"], // Turkish dotless small i
	["STRASSE", "straße"], // German: ß has no one-letter capital
	["ẞ", "ß"], // capital sharp s
	["ΣΟΦΟΣ", "σοφος"], // Greek, final sigma
	["σοφοσ", "σοφος"], // medial and final sigma differ
	["МОСКВА", "москва"], // Cyrillic
	["ЇЖАК", "їжак"], // Ukrainian
	["ՀԱՅԱՍՏԱՆ", "հայաստան"], // Armenian
	["ᲡᲐᲥᲐᲠᲗᲕᲔᲚᲝ", "საქართველო"], // Georgian Mtavruli / Mkhedruli
	["Ǆ", "ǆ"], // Latin digraph
	["ǅ", "ǆ"], // titlecase digraph
	["Ꭰ", "ꭰ"], // Cherokee
	["𞤀", "𞤢"], // Adlam (outside the BMP)
	["𐐀", "𐐨"], // Deseret (outside the BMP)
];

// Scripts with no case: nothing to fold, and nothing changes.
const CASELESS = [
	"नमस्ते",
	"مرحبا",
	"שלום",
	"你好",
	"こんにちは",
	"안녕하세요",
	"สวัสดี",
	"ሰላም",
	"ⵜⴰⵎⴰⵣⵉⵖⵜ",
];

const roundTrip = (text: string) => writer.read(writer.write(text));

describe("case is kept exactly in every script", () => {
	test("each side of every case pair round-trips unchanged", () => {
		for (const [upper, lower] of CASED) {
			for (const word of [upper, lower]) {
				expect(roundTrip(word)).toBe(word);
			}
		}
	});

	test("case variants never share strokes", () => {
		for (const [upper, lower] of CASED) {
			expect(writer.write(upper)).not.toBe(writer.write(lower));
		}
	});

	test("caseless scripts round-trip unchanged", () => {
		for (const word of CASELESS) {
			expect(roundTrip(word)).toBe(word);
			expect(word.toUpperCase()).toBe(word);
		}
	});

	test("no Unicode normalisation: composed and decomposed stay apart", () => {
		const composed = "é"; // U+00E9
		const decomposed = "é"; // e + combining acute
		expect(roundTrip(composed)).toBe(composed);
		expect(roundTrip(decomposed)).toBe(decomposed);
		expect(writer.write(composed)).not.toBe(writer.write(decomposed));
	});

	test("on every language plane, a word and its case variants read back exactly", () => {
		for (const { code } of languages) {
			const service = new WordEmbeddingService(planes, code);
			for (const word of ["Hello", "HELLO", "hello", "İı", "Σς"]) {
				const decoded = decoder.decode(service.embed(word).embedding);
				expect(decoded.text).toBe(word);
			}
		}
	});
});

describe("names are exact in every language", () => {
	test("every language code is lowercase and accepted as written", () => {
		expect(languages.length).toBeGreaterThanOrEqual(46);
		for (const { code } of languages) {
			expect(code).toBe(code.toLowerCase());
			expect(() => new WordEmbeddingService(planes, code)).not.toThrow();
		}
	});

	test("case variants and lookalikes of every code are refused", () => {
		for (const { code } of languages) {
			const variants = [
				code.toUpperCase(),
				code[0]?.toUpperCase() + code.slice(1),
				` ${code}`,
				`${code} `,
				`${code}​`, // zero-width space
				code
					.normalize("NFKD")
					.replace(/[a-z]/, (c) =>
						String.fromCodePoint((c.codePointAt(0) ?? 0x61) - 0x61 + 0xff41),
					), // full-width first letter
			];
			for (const v of variants) {
				if (v === code) continue;
				expect(() => new WordEmbeddingService(planes, v)).toThrow(
					"no language plane",
				);
			}
		}
	});

	test("Cyrillic and Greek lookalikes of Latin codes are refused", () => {
		// "еn" with Cyrillic е, "ru" with Cyrillic у is not "ru", "el" with
		// Greek ε.
		for (const v of ["еn", "rу", "εl", "іd"]) {
			expect(() => new WordEmbeddingService(planes, v)).toThrow(
				"no language plane",
			);
		}
	});
});

describe("CLI modes are exact", () => {
	const run = (args: string[]) =>
		Bun.spawnSync(["bun", "run", join(ROOT, "src/cli/write.ts"), ...args], {
			cwd: ROOT,
		});

	test("write and read work as written", () => {
		const w = run(["write", "Straße"]);
		expect(w.exitCode).toBe(0);
		const strokes = w.stdout.toString().trim();
		const r = run(["read", strokes]);
		expect(r.exitCode).toBe(0);
		expect(r.stdout.toString().trim()).toBe("Straße");
	});

	test("case variants and lookalikes of a mode are refused", () => {
		for (const mode of [
			"WRITE",
			"Write",
			"READ",
			"Read",
			"wrіte", // Cyrillic і
			"ｗｒｉｔｅ", // full-width
			"write​",
		]) {
			const out = run([mode, "x"]);
			expect(out.exitCode).toBe(1);
			expect(out.stdout.toString()).toBe("");
			expect(out.stderr.toString()).toContain("usage:");
		}
	});
});
