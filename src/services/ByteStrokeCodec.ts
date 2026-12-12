import { ValidationError } from "../domain/validation.ts";

/** 3^6 = 729 >= 256, so 6 strokes hold one byte. */
export const BYTE_STROKES = 6;
/** Largest byte string the codec accepts (DoS guard). */
export const MAX_CODEC_BYTES = 128 * 1024;

const DIGIT_TO_STROKE = ["\\", "|", "/"] as const;
const STROKE_TO_DIGIT: Readonly<Record<string, number>> = {
	"\\": 0,
	"|": 1,
	"/": 2,
};
const WHITE_SPACE = /\s+/g;

/**
 * Writes raw bytes (e.g. ciphertext) as strokes: 6 per byte, bytes separated
 * by spaces. Reading ignores all whitespace, so wrapped or re-spaced text
 * still decodes. Encoding only: it hides nothing on its own.
 */
export class ByteStrokeCodec {
	encode(bytes: Uint8Array): string {
		if (!(bytes instanceof Uint8Array)) {
			throw new ValidationError("bytes must be a Uint8Array");
		}
		if (bytes.length > MAX_CODEC_BYTES) {
			throw new ValidationError(`more than ${MAX_CODEC_BYTES} bytes`);
		}
		const glyphs: string[] = [];
		for (const byte of bytes) {
			let glyph = "";
			let value = byte;
			for (let i = 0; i < BYTE_STROKES; i++) {
				glyph = DIGIT_TO_STROKE[value % 3] + glyph;
				value = Math.floor(value / 3);
			}
			glyphs.push(glyph);
		}
		return glyphs.join(" ");
	}

	decode(script: string): Uint8Array<ArrayBuffer> {
		if (typeof script !== "string") {
			throw new ValidationError("strokes must be a string");
		}
		// Generous bound before any regex work: 6 strokes + some spacing per byte.
		if (script.length > MAX_CODEC_BYTES * 16) {
			throw new ValidationError(`more than ${MAX_CODEC_BYTES} bytes`);
		}
		const strokes = script.replace(WHITE_SPACE, "");
		if (strokes.length === 0) {
			throw new ValidationError("strokes must not be empty");
		}
		if (strokes.length % BYTE_STROKES !== 0) {
			throw new ValidationError(
				`stroke count must be a multiple of ${BYTE_STROKES}`,
			);
		}
		const length = strokes.length / BYTE_STROKES;
		if (length > MAX_CODEC_BYTES) {
			throw new ValidationError(`more than ${MAX_CODEC_BYTES} bytes`);
		}
		const bytes = new Uint8Array(length);
		for (let b = 0; b < length; b++) {
			let value = 0;
			for (let i = 0; i < BYTE_STROKES; i++) {
				const digit = STROKE_TO_DIGIT[strokes[b * BYTE_STROKES + i] ?? ""];
				if (digit === undefined) {
					throw new ValidationError(
						`stroke ${b * BYTE_STROKES + i} must be one of \\ | /`,
					);
				}
				value = value * 3 + digit;
			}
			if (value > 255) {
				throw new ValidationError(`byte ${b} is out of range (${value} > 255)`);
			}
			bytes[b] = value;
		}
		return bytes;
	}
}
