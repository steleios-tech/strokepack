import { formatCodePoint, isWritable } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import { STROKE_COUNT, TernaryStrokeEncoder } from "./TernaryStrokeEncoder.ts";

/** Maximum code points per text. */
export const MAX_TEXT_LENGTH = 10_000;
const STROKE_TO_DIGIT: Readonly<Record<string, string>> = {
	"\\": "0",
	"|": "1",
	"/": "2",
};

/**
 * Writes text in stroke script: every Unicode code point becomes 13 strokes,
 * separated by single spaces. Emoji sequences become one glyph per code point.
 */
export class StrokeWriter {
	constructor(private readonly encoder = new TernaryStrokeEncoder()) {}

	write(text: string): string {
		const codePoints = this.codePointsOf(text);
		return codePoints
			.map((cp) => this.encoder.toStrokes(cp).join(""))
			.join(" ");
	}

	read(script: string): string {
		if (typeof script !== "string" || script.length === 0) {
			throw new ValidationError("script must be a non-empty string");
		}
		const glyphs = script.split(" ");
		if (glyphs.length > MAX_TEXT_LENGTH) {
			throw new ValidationError(
				`script is longer than ${MAX_TEXT_LENGTH} characters`,
			);
		}
		return glyphs
			.map((glyph, i) => {
				if (
					glyph.length !== STROKE_COUNT ||
					![...glyph].every((s) => s in STROKE_TO_DIGIT)
				) {
					throw new ValidationError(
						`glyph ${i} must be exactly ${STROKE_COUNT} of \\ | /`,
					);
				}
				const codePoint = Number.parseInt(
					[...glyph].map((s) => STROKE_TO_DIGIT[s]).join(""),
					3,
				);
				if (!isWritable(codePoint)) {
					throw new ValidationError(
						`glyph ${i} is not a writable Unicode character`,
					);
				}
				return String.fromCodePoint(codePoint);
			})
			.join("");
	}

	private codePointsOf(text: string): number[] {
		if (typeof text !== "string" || text.length === 0) {
			throw new ValidationError("text must be a non-empty string");
		}
		// A code point is at most 2 UTF-16 units: reject huge input before splitting it.
		if (text.length > MAX_TEXT_LENGTH * 2) {
			throw new ValidationError(
				`text is longer than ${MAX_TEXT_LENGTH} characters`,
			);
		}
		const codePoints = [...text].map((ch) => ch.codePointAt(0) ?? -1);
		if (codePoints.length > MAX_TEXT_LENGTH) {
			throw new ValidationError(
				`text is longer than ${MAX_TEXT_LENGTH} characters`,
			);
		}
		for (const cp of codePoints) {
			if (!isWritable(cp)) {
				throw new ValidationError(
					`unsupported character ${formatCodePoint(cp)}: controls, unassigned code points and lone surrogates are not allowed`,
				);
			}
		}
		return codePoints;
	}
}
