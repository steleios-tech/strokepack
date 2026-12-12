import type { Plane } from "../domain/types.ts";
import { classify } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";

/**
 * Unicode script -> language plane, for scripts that identify one language.
 * Latin (and Common, e.g. ASCII digits) can't tell English from French, so
 * those letters go on the caller's chosen Latin-script language. Han and
 * Arabic script are shared by two languages each and are decided by context.
 */
const SCRIPT_LANGUAGE: readonly { script: RegExp; code: string }[] = [
	{ script: /^\p{Script=Devanagari}$/u, code: "hi" },
	{ script: /^[\p{Script=Hiragana}\p{Script=Katakana}]$/u, code: "ja" },
	{ script: /^\p{Script=Greek}$/u, code: "el" },
	{ script: /^\p{Script=Hebrew}$/u, code: "he" },
	{ script: /^\p{Script=Hangul}$/u, code: "ko" },
	{ script: /^\p{Script=Thai}$/u, code: "th" },
	{ script: /^\p{Script=Bengali}$/u, code: "bn" },
	{ script: /^\p{Script=Tamil}$/u, code: "ta" },
	{ script: /^\p{Script=Telugu}$/u, code: "te" },
	{ script: /^\p{Script=Gujarati}$/u, code: "gu" },
	{ script: /^\p{Script=Gurmukhi}$/u, code: "pa" },
	{ script: /^\p{Script=Ethiopic}$/u, code: "am" },
	{ script: /^\p{Script=Tifinagh}$/u, code: "zgh" },
	{ script: /^\p{Script=Kannada}$/u, code: "kn" },
	{ script: /^\p{Script=Malayalam}$/u, code: "ml" },
	{ script: /^\p{Script=Oriya}$/u, code: "or" },
	{ script: /^\p{Script=Sinhala}$/u, code: "si" },
	{ script: /^\p{Script=Myanmar}$/u, code: "my" },
	{ script: /^\p{Script=Khmer}$/u, code: "km" },
	{ script: /^\p{Script=Lao}$/u, code: "lo" },
	{ script: /^\p{Script=Georgian}$/u, code: "ka" },
	{ script: /^\p{Script=Armenian}$/u, code: "hy" },
	{ script: /^\p{Script=Tibetan}$/u, code: "bo" },
	{ script: /^\p{Script=Thaana}$/u, code: "dv" },
	{ script: /^\p{Script=Cherokee}$/u, code: "chr" },
	// Aramaic: Syriac (most Aramaic written today) and Imperial Aramaic.
	{
		script: /^[\p{Script=Syriac}\p{Script=Imperial_Aramaic}]$/u,
		code: "arc",
	},
];

const HAN = /^\p{Script=Han}$/u;
const KANA = /[\p{Script=Hiragana}\p{Script=Katakana}]/u;
const ARABIC = /^\p{Script=Arabic}$/u;
/** Letters Urdu uses and Arabic doesn't: ٹ ڈ ڑ ں ھ ہ ے ۓ */
const URDU_ONLY = /[ٹڈڑںھہےۓ]/u;
/**
 * Letters Persian uses and Arabic doesn't: پ چ ژ گ and the Persian forms of
 * kaf and yeh (ک ی). Urdu uses them too, so Urdu-only letters are checked first.
 */
const PERSIAN = /[پچژگکی]/u;
const CYRILLIC = /^\p{Script=Cyrillic}$/u;
/** Letters Ukrainian uses and Russian doesn't: ґ є і ї (either case). */
const UKRAINIAN = /[ҐґЄєІіЇї]/u;

/**
 * Where text picked as Persian or Ukrainian goes when the config has no plane
 * for it: the script's main language, as before those planes existed.
 */
const SHARED_SCRIPT_DEFAULT: Readonly<Record<string, string>> = {
	fa: "ar",
	uk: "ru",
};

/** ISO 639 "undetermined": the plane for scripts with no language of their own. */
export const OTHER_SCRIPTS_CODE = "und";

/** Languages chosen by script (never by the Latin picker). */
export const SCRIPT_LANGUAGE_CODES: ReadonlySet<string> = new Set([
	...SCRIPT_LANGUAGE.map((s) => s.code),
	"ru",
	"uk",
	"zh",
	"ar",
	"ur",
	"fa",
	OTHER_SCRIPTS_CODE,
]);
const LATIN_LIKE = /^[\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}]$/u;

/** How to read the scripts two languages share. */
export interface ScriptContext {
	/** Han characters: Chinese, or Japanese when the text has kana. */
	han: "zh" | "ja";
	/**
	 * Arabic script: Urdu when the text has Urdu-only letters, else Persian
	 * when it has Persian letters, else Arabic.
	 */
	arabic: "ar" | "ur" | "fa";
	/** Cyrillic: Ukrainian when the text has Ukrainian-only letters, else Russian. */
	cyrillic: "ru" | "uk";
}

export const DEFAULT_CONTEXT: ScriptContext = {
	han: "zh",
	arabic: "ar",
	cyrillic: "ru",
};

const CONTEXT_CHOICES: Readonly<
	Record<keyof ScriptContext, readonly string[]>
> = {
	han: ["zh", "ja"],
	arabic: ["ar", "ur", "fa"],
	cyrillic: ["ru", "uk"],
};

/** Fails closed on a context that is not one `scriptContextFor` can return. */
function assertContext(context: unknown): asserts context is ScriptContext {
	if (typeof context !== "object" || context === null) {
		throw new ValidationError("script context must be an object");
	}
	const record = context as Record<string, unknown>;
	for (const [key, allowed] of Object.entries(CONTEXT_CHOICES)) {
		const value = record[key];
		if (typeof value !== "string" || !allowed.includes(value)) {
			throw new ValidationError(
				`script context ${key} must be one of ${allowed.join(", ")}`,
			);
		}
	}
}

/** Decides the shared scripts from the surrounding text. */
export function scriptContextFor(text: string): ScriptContext {
	if (typeof text !== "string") {
		throw new ValidationError("context must be a string");
	}
	return {
		han: KANA.test(text) ? "ja" : "zh",
		arabic: URDU_ONLY.test(text) ? "ur" : PERSIAN.test(text) ? "fa" : "ar",
		cyrillic: UKRAINIAN.test(text) ? "uk" : "ru",
	};
}

/**
 * Picks the plane a character is written on: shared planes for special,
 * emoji and math; otherwise the language its script belongs to; Latin-script
 * letters on `latinLanguage`. A script with no language plane goes on the
 * "Other scripts" (und) plane, or on `latinLanguage` if the config has none.
 */
export class ScriptPlaneResolver {
	private readonly byCode: ReadonlyMap<string, Plane>;

	constructor(
		planes: readonly Plane[],
		private readonly latinLanguage: string,
		private readonly context: ScriptContext = DEFAULT_CONTEXT,
	) {
		this.byCode = new Map(planes.map((p) => [p.code, p]));
		assertContext(context);
		const latin = this.byCode.get(latinLanguage);
		if (latin?.kind !== "language") {
			throw new ValidationError(
				`unknown language ${JSON.stringify(latinLanguage)}`,
			);
		}
	}

	planeFor(codePoint: number): Plane {
		const kind = classify(codePoint); // throws for unwritable code points
		if (kind !== "language") {
			const shared = this.byCode.get(kind);
			if (!shared) throw new ValidationError(`no ${kind} plane configured`);
			return shared;
		}
		const char = String.fromCodePoint(codePoint);
		if (LATIN_LIKE.test(char)) return this.latinPlane();
		// A script with no language plane goes on "Other scripts", never on a
		// real language it doesn't belong to; Latin only if that plane is absent.
		const code = this.codeFor(char);
		const fallback =
			code === undefined ? undefined : SHARED_SCRIPT_DEFAULT[code];
		const plane =
			(code === undefined ? undefined : this.byCode.get(code)) ??
			(fallback === undefined ? undefined : this.byCode.get(fallback)) ??
			this.byCode.get(OTHER_SCRIPTS_CODE);
		return plane?.kind === "language" ? plane : this.latinPlane();
	}

	private codeFor(char: string): string | undefined {
		if (HAN.test(char)) return this.context.han;
		if (ARABIC.test(char)) return this.context.arabic;
		if (CYRILLIC.test(char)) return this.context.cyrillic;
		return SCRIPT_LANGUAGE.find((s) => s.script.test(char))?.code;
	}

	private latinPlane(): Plane {
		return this.byCode.get(this.latinLanguage) as Plane;
	}
}
