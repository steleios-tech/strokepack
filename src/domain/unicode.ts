import { ValidationError } from "./validation.ts";

export const MAX_CODE_POINT = 0x10ffff;

/** Which plane family a character belongs to. */
export type CharClass = "language" | "special" | "emoji" | "math";

const CONTROL = /^\p{Cc}$/u;
const UNASSIGNED = /^\p{Cn}$/u; // also covers the 66 noncharacters
const PRIVATE_USE = /^\p{Co}$/u;
const WHITE_SPACE = /^\p{White_Space}$/u;
const EMOJI = /^[\p{Extended_Pictographic}\p{Emoji_Component}]$/u;
const MATH = /^\p{Math}$/u;
const WRITING = /^[\p{L}\p{M}\p{N}]$/u;

/** A Unicode scalar value: 0..10FFFF, not a UTF-16 surrogate. */
export function isScalarValue(cp: number): boolean {
	return (
		Number.isInteger(cp) &&
		cp >= 0 &&
		cp <= MAX_CODE_POINT &&
		!(cp >= 0xd800 && cp <= 0xdfff)
	);
}

/** Allowed in text: assigned or private-use, never a control or unassigned. */
export function isWritable(cp: number): boolean {
	if (!isScalarValue(cp)) return false;
	const s = String.fromCodePoint(cp);
	return !CONTROL.test(s) && !UNASSIGNED.test(s);
}

/** Allowed in a word: writable and not whitespace. */
export function isWordCodePoint(cp: number): boolean {
	return isWritable(cp) && !WHITE_SPACE.test(String.fromCodePoint(cp));
}

/** Assigned by Unicode (private use excluded): what gets seeded. */
export function isAssigned(cp: number): boolean {
	return isWritable(cp) && !PRIVATE_USE.test(String.fromCodePoint(cp));
}

export function formatCodePoint(cp: number): string {
	return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/**
 * Plane family, first match wins: emoji (pictographs and emoji components,
 * ASCII excluded so digits/#/* stay put), math (Unicode Math property),
 * language (letters, marks, digits), otherwise special.
 */
export function classify(cp: number): CharClass {
	if (!isWritable(cp)) {
		throw new ValidationError(
			`${isScalarValue(cp) ? formatCodePoint(cp) : String(cp)} is not a writable Unicode character`,
		);
	}
	const s = String.fromCodePoint(cp);
	if (cp > 0x7f && EMOJI.test(s)) return "emoji";
	if (MATH.test(s)) return "math";
	if (WRITING.test(s)) return "language";
	return "special";
}

/** Every assigned code point, in order. */
export function* assignedCodePoints(): Generator<number> {
	for (let cp = 0; cp <= MAX_CODE_POINT; cp++) {
		if (isAssigned(cp)) yield cp;
	}
}
