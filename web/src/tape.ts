import { formatCodePoint, isWritable } from "../../src/domain/unicode.ts";
import { TernaryStrokeEncoder } from "../../src/services/TernaryStrokeEncoder.ts";

/** Most glyphs drawn on the tape. */
export const MAX_TAPE_GLYPHS = 400;

const STROKE_W = 9;
const STROKE_H = 22;
const GLYPH_GAP = 16;
const TOP = 10;
const GLYPH_W = 13 * STROKE_W;
export const TAPE_HEIGHT = TOP + STROKE_H + 44;

export interface Tape {
	svg: string;
	width: number;
	glyphs: number;
	truncated: boolean;
}

const XML_ESCAPES: Readonly<Record<string, string>> = {
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	'"': "&quot;",
	"'": "&#39;",
};

export function escapeXml(s: string): string {
	return s.replace(/[&<>"']/g, (c) => XML_ESCAPES[c] ?? c);
}

const MARK = /^\p{M}$/u;
const SPACE = /^\s$/u;

/** What to print under a glyph: visible stand-ins for spaces and lone marks. */
export function glyphLabel(char: string): string {
	if (char === " ") return "␠";
	if (char === "\t") return "⇥";
	if (SPACE.test(char)) return "·";
	if (MARK.test(char)) return `◌${char}`;
	return char;
}

/**
 * Draws text as paper tape: 13 strokes per code point. Leading `\` strokes
 * (zero padding) get class `pad`, the rest `ink`. Only label text comes from
 * the input, and it is always escaped.
 */
export function renderTape(
	text: string,
	encoder = new TernaryStrokeEncoder(),
): Tape {
	const chars = [...text].filter((c) => c !== "\n" && c !== "\r");
	const shown = chars
		.slice(0, MAX_TAPE_GLYPHS)
		.filter((c) => isWritable(c.codePointAt(0) ?? -1));
	const parts: string[] = [];
	shown.forEach((char, g) => {
		const cp = char.codePointAt(0) ?? 0;
		const x0 = g * (GLYPH_W + GLYPH_GAP) + GLYPH_GAP / 2;
		const ternary = encoder.toTernary(cp);
		const firstDigit = ternary.search(/[12]/);
		const padEnd = firstDigit === -1 ? ternary.length : firstDigit;
		const lines = [...ternary].map((d, i) => {
			const x = x0 + i * STROKE_W + STROKE_W / 2;
			const half = (STROKE_W - 2) / 2;
			const y1 = TOP;
			const y2 = TOP + STROKE_H;
			// 0 = '\', 1 = '|', 2 = '/'
			const [xa, xb] =
				d === "0"
					? [x - half, x + half]
					: d === "2"
						? [x + half, x - half]
						: [x, x];
			const cls = i < padEnd ? "pad" : "ink";
			return `<line class="${cls}" x1="${xa}" y1="${y1}" x2="${xb}" y2="${y2}"/>`;
		});
		const cx = x0 + GLYPH_W / 2;
		parts.push(
			`<g>${lines.join("")}<text class="ch" x="${cx}" y="${TOP + STROKE_H + 20}">${escapeXml(glyphLabel(char))}</text><text class="cp" x="${cx}" y="${TOP + STROKE_H + 36}">${formatCodePoint(cp)}</text></g>`,
		);
	});
	const width = Math.max(shown.length * (GLYPH_W + GLYPH_GAP), 1);
	return {
		svg: `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${TAPE_HEIGHT}" viewBox="0 0 ${width} ${TAPE_HEIGHT}" role="img" aria-label="Stroke tape">${parts.join("")}</svg>`,
		width,
		glyphs: shown.length,
		truncated: chars.length > MAX_TAPE_GLYPHS,
	};
}
