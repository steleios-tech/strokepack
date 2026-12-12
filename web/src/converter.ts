import {
	type CharClass,
	classify,
	formatCodePoint,
} from "../../src/domain/unicode.ts";
import { ValidationError } from "../../src/domain/validation.ts";
import {
	MAX_TEXT_LENGTH,
	StrokeWriter,
} from "../../src/services/StrokeWriter.ts";
import { TernaryStrokeEncoder } from "../../src/services/TernaryStrokeEncoder.ts";

/** Most rows shown in the word and character tables. */
export const MAX_ROWS = 200;
/** Most lines in one input. */
export const MAX_LINES = 1_000;
const LINE_BREAK = /\r\n|\r|\n/;
const WHITE_SPACE = /\s+/u;

export interface WordRow {
	word: string;
	characters: number;
	strokes: number;
	writeMicros: number;
	readsBack: boolean;
}

export interface CharRow {
	char: string;
	codePoint: string;
	ternary: string;
	strokes: string;
	plane: CharClass;
}

export type Clock = () => number;

/**
 * Browser-side converter. Wraps the same StrokeWriter the CLI uses, so the
 * page and `bun run write` always agree. Works line by line, so empty lines
 * survive a round trip even though StrokeWriter rejects empty input.
 */
export class StrokeConverter {
	constructor(
		private readonly writer = new StrokeWriter(),
		private readonly encoder = new TernaryStrokeEncoder(),
		private readonly clock: Clock = () => performance.now(),
	) {}

	writeText(text: string): string {
		return this.lines(text, "text")
			.map((line, i) =>
				line.length === 0 ? "" : this.atLine(i, () => this.writer.write(line)),
			)
			.join("\n");
	}

	readStrokes(script: string): string {
		return this.lines(script, "strokes")
			.map((line, i) => {
				const glyphs = line.trim();
				if (glyphs.length === 0) return "";
				return this.atLine(i, () =>
					this.writer.read(glyphs.split(WHITE_SPACE).join(" ")),
				);
			})
			.join("\n");
	}

	/** One row per whitespace-separated word, with its measured write time. */
	words(text: string, budgetMs = 2): WordRow[] {
		this.lines(text, "text");
		return text
			.split(WHITE_SPACE)
			.filter((w) => w.length > 0)
			.slice(0, MAX_ROWS)
			.map((word) => {
				const script = this.writer.write(word);
				const glyphs = script.split(" ").length;
				return {
					word,
					characters: glyphs,
					strokes: glyphs * 13,
					writeMicros: this.benchmark(() => this.writer.write(word), budgetMs),
					readsBack: this.writer.read(script) === word,
				};
			});
	}

	/** One row per code point (whitespace included), first MAX_ROWS only. */
	characters(text: string): CharRow[] {
		this.lines(text, "text");
		const rows: CharRow[] = [];
		for (const char of text) {
			if (rows.length >= MAX_ROWS) break;
			if (char === "\n" || char === "\r") continue;
			const cp = char.codePointAt(0) ?? -1;
			rows.push({
				char,
				codePoint: formatCodePoint(cp),
				ternary: this.encoder.toTernary(cp),
				strokes: this.encoder.toStrokes(cp).join(""),
				plane: classify(cp),
			});
		}
		return rows;
	}

	/** Mean microseconds per call, repeating fn until budgetMs has passed. */
	benchmark(fn: () => unknown, budgetMs: number): number {
		if (!Number.isFinite(budgetMs) || budgetMs <= 0 || budgetMs > 1_000) {
			throw new ValidationError("budgetMs must be in (0, 1000]");
		}
		fn(); // warm up
		let runs = 0;
		const start = this.clock();
		let elapsed = 0;
		do {
			fn();
			runs++;
			elapsed = this.clock() - start;
		} while (elapsed < budgetMs && runs < 1_000_000);
		return (elapsed * 1_000) / runs;
	}

	private lines(input: string, what: string): string[] {
		if (typeof input !== "string") {
			throw new ValidationError(`${what} must be a string`);
		}
		// Each glyph is 13 strokes + 1 separator, so strokes may be 14x longer.
		const max = what === "strokes" ? MAX_TEXT_LENGTH * 14 : MAX_TEXT_LENGTH * 2;
		if (input.length > max) {
			throw new ValidationError(
				`${what} is longer than ${MAX_TEXT_LENGTH} characters`,
			);
		}
		// The whole text, not just each line, is capped at MAX_TEXT_LENGTH code
		// points, so every text we write gives strokes the reader accepts
		// (<= 13 strokes + 1 separator per character = MAX_TEXT_LENGTH * 14).
		if (what === "text" && [...input].length > MAX_TEXT_LENGTH) {
			throw new ValidationError(
				`${what} is longer than ${MAX_TEXT_LENGTH} characters`,
			);
		}
		const lines = input.split(LINE_BREAK);
		if (lines.length > MAX_LINES) {
			throw new ValidationError(`${what} has more than ${MAX_LINES} lines`);
		}
		return lines;
	}

	private atLine<T>(index: number, fn: () => T): T {
		try {
			return fn();
		} catch (error) {
			if (error instanceof ValidationError) {
				throw new ValidationError(`Line ${index + 1}: ${error.message}`);
			}
			throw error;
		}
	}
}
