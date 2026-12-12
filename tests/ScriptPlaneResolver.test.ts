import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import {
	SCRIPT_LANGUAGE_CODES,
	ScriptPlaneResolver,
	scriptContextFor,
} from "../src/services/ScriptPlaneResolver.ts";

const ALL = [
	{ code: "en", name: "English" },
	{ code: "fr", name: "French" },
	{ code: "hi", name: "Hindi" },
	{ code: "ru", name: "Russian" },
	{ code: "ja", name: "Japanese" },
	{ code: "ar", name: "Arabic" },
	{ code: "el", name: "Greek" },
	{ code: "he", name: "Hebrew" },
	{ code: "zh", name: "Chinese" },
	{ code: "ur", name: "Urdu" },
	{ code: "am", name: "Amharic" },
	{ code: "zgh", name: "Tamazight" },
	{ code: "und", name: "Other scripts" },
];
const planes = new LanguageSphereService().build(ALL);
const en = new ScriptPlaneResolver(planes, "en");
const planeOf = (r: ScriptPlaneResolver, ch: string) =>
	r.planeFor(ch.codePointAt(0) ?? -1).code;

describe("ScriptPlaneResolver", () => {
	test("picks the language plane from the letter's script", () => {
		expect(planeOf(en, "भ")).toBe("hi");
		expect(planeOf(en, "Я")).toBe("ru");
		expect(planeOf(en, "の")).toBe("ja");
		expect(planeOf(en, "カ")).toBe("ja");
		expect(planeOf(en, "日")).toBe("zh"); // Han defaults to Chinese
		expect(planeOf(en, "ب")).toBe("ar");
		expect(planeOf(en, "λ")).toBe("el");
	});

	test("Devanagari vowel signs and digits stay on the Hindi plane", () => {
		expect(planeOf(en, "ं")).toBe("hi"); // U+0902
		expect(planeOf(en, "ँ")).toBe("hi"); // U+0901
		expect(planeOf(en, "३")).toBe("hi");
	});

	test("Latin letters and ASCII digits go on the chosen Latin language", () => {
		expect(planeOf(en, "a")).toBe("en");
		expect(planeOf(en, "7")).toBe("en");
		const fr = new ScriptPlaneResolver(planes, "fr");
		expect(planeOf(fr, "é")).toBe("fr");
	});

	test("special, emoji and math characters use the shared planes", () => {
		expect(planeOf(en, " ")).toBe("special");
		expect(planeOf(en, ".")).toBe("special");
		expect(planeOf(en, "😀")).toBe("emoji");
		expect(planeOf(en, "∑")).toBe("math");
		expect(planeOf(en, "+")).toBe("math");
	});

	test("Han is Chinese unless the text has kana, then Japanese", () => {
		const zh = new ScriptPlaneResolver(
			planes,
			"en",
			scriptContextFor("我住在印度"),
		);
		expect(planeOf(zh, "我")).toBe("zh");
		const ja = new ScriptPlaneResolver(
			planes,
			"en",
			scriptContextFor("日本語のテキスト"),
		);
		expect(planeOf(ja, "日")).toBe("ja");
		expect(planeOf(ja, "の")).toBe("ja");
	});

	test("Arabic script is Arabic unless the text has Urdu-only letters", () => {
		const ar = new ScriptPlaneResolver(
			planes,
			"en",
			scriptContextFor("أنا أعيش في الهند"),
		);
		expect(planeOf(ar, "ع")).toBe("ar");
		const ur = new ScriptPlaneResolver(
			planes,
			"en",
			scriptContextFor("میں بھارت میں رہتا ہوں"),
		);
		expect(planeOf(ur, "م")).toBe("ur");
		expect(planeOf(ur, "ہ")).toBe("ur");
	});

	test("each Urdu-only letter switches the context to Urdu", () => {
		for (const ch of ["ٹ", "ڈ", "ڑ", "ں", "ھ", "ہ", "ے", "ۓ"]) {
			expect(scriptContextFor(`سلام ${ch}`).arabic).toBe("ur");
		}
		expect(scriptContextFor("سلام").arabic).toBe("ar");
		expect(scriptContextFor("")).toEqual({
			han: "zh",
			arabic: "ar",
			cyrillic: "ru",
		});
	});

	test("Arabic script is Persian when the text has Persian letters", () => {
		for (const ch of ["پ", "چ", "ژ", "گ", "ک", "ی"]) {
			expect(scriptContextFor(`سلام ${ch}`).arabic).toBe("fa");
		}
		// Urdu shares the Persian letters, so Urdu-only letters win.
		expect(scriptContextFor("گھر").arabic).toBe("ur");
		expect(scriptContextFor("كتاب").arabic).toBe("ar"); // Arabic kaf
	});

	test("Cyrillic is Ukrainian when the text has Ukrainian-only letters", () => {
		for (const ch of ["ґ", "Ґ", "є", "Є", "і", "І", "ї", "Ї"]) {
			expect(scriptContextFor(`мова ${ch}`).cyrillic).toBe("uk");
		}
		expect(scriptContextFor("язык").cyrillic).toBe("ru");
	});

	test("Persian and Ukrainian fall back to Arabic and Russian without their planes", () => {
		const fa = new ScriptPlaneResolver(planes, "en", scriptContextFor("گپ"));
		expect(planeOf(fa, "گ")).toBe("ar");
		const uk = new ScriptPlaneResolver(planes, "en", scriptContextFor("їжа"));
		expect(planeOf(uk, "ї")).toBe("ru");
		// Urdu keeps its old rule: no Urdu plane means Other scripts.
		const noUrdu = new LanguageSphereService().build([
			{ code: "en", name: "English" },
			{ code: "ar", name: "Arabic" },
			{ code: "und", name: "Other scripts" },
		]);
		const ur = new ScriptPlaneResolver(noUrdu, "en", scriptContextFor("ہے"));
		expect(planeOf(ur, "ہ")).toBe("und");
	});

	test("rejects a script context scriptContextFor could not return", () => {
		const good = scriptContextFor("");
		for (const bad of [
			null,
			"zh",
			{},
			{ ...good, han: "ko" },
			{ ...good, arabic: "he" },
			{ ...good, cyrillic: "bg" },
			{ han: "zh", arabic: "ar" },
		]) {
			expect(
				() =>
					new ScriptPlaneResolver(planes, "en", bad as unknown as typeof good),
			).toThrow(ValidationError);
		}
		expect(() => new ScriptPlaneResolver(planes, "en", good)).not.toThrow();
	});

	test("scriptContextFor rejects non-strings", () => {
		expect(() => scriptContextFor(1 as unknown as string)).toThrow(
			ValidationError,
		);
	});

	test("African scripts: Ethiopic is Amharic, Tifinagh is Tamazight", () => {
		expect(planeOf(en, "አ")).toBe("am");
		expect(planeOf(en, "ⵜ")).toBe("zgh");
	});

	test("Hebrew goes on the Hebrew plane, not English", () => {
		expect(planeOf(en, "ה")).toBe("he");
		expect(planeOf(en, "ש")).toBe("he");
	});

	test("a script with no language plane goes on Other scripts", () => {
		expect(planeOf(en, "ა")).toBe("und"); // Georgian: mapped, but not in this config
		expect(planeOf(en, "ᠮ")).toBe("und"); // Mongolian: no entry at all
		expect(planeOf(en, "ก")).toBe("und"); // Thai: mapped, but not in this config
	});

	test("without an Other scripts plane, unknown scripts fall back to Latin", () => {
		const small = new LanguageSphereService().build([
			{ code: "en", name: "English" },
		]);
		const r = new ScriptPlaneResolver(small, "en");
		expect(planeOf(r, "Я")).toBe("en");
		expect(planeOf(r, "ა")).toBe("en");
	});

	test("rejects an unknown or non-language Latin choice", () => {
		expect(() => new ScriptPlaneResolver(planes, "xx")).toThrow(
			ValidationError,
		);
		expect(() => new ScriptPlaneResolver(planes, "math")).toThrow(
			ValidationError,
		);
	});

	test("rejects unwritable code points", () => {
		expect(() => en.planeFor(0)).toThrow(ValidationError);
		expect(() => en.planeFor(0xd800)).toThrow(ValidationError);
		expect(() => en.planeFor(-1)).toThrow(ValidationError);
	});

	test("script-chosen languages are listed", () => {
		expect([...SCRIPT_LANGUAGE_CODES].sort()).toEqual([
			"am",
			"ar",
			"arc",
			"bn",
			"bo",
			"chr",
			"dv",
			"el",
			"fa",
			"gu",
			"he",
			"hi",
			"hy",
			"ja",
			"ka",
			"km",
			"kn",
			"ko",
			"lo",
			"ml",
			"my",
			"or",
			"pa",
			"ru",
			"si",
			"ta",
			"te",
			"th",
			"uk",
			"und",
			"ur",
			"zgh",
			"zh",
		]);
	});
});
