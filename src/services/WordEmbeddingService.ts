import type { Plane } from "../domain/types.ts";
import { formatCodePoint, isWordCodePoint } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import {
	CHAR_DIMENSIONS,
	LanguageSphereService,
} from "./LanguageSphereService.ts";

/** Maximum code points per word. */
export const MAX_WORD_LENGTH = 24;
export const WORD_DIMENSIONS = MAX_WORD_LENGTH * CHAR_DIMENSIONS; // 936
const CACHE_LIMIT = 10_000;

/** A word: 1-24 writable Unicode code points, no whitespace. */
export function validateWord(word: unknown): string {
	if (typeof word !== "string") {
		throw new ValidationError("word must be a string");
	}
	const codePoints = [...word].map((ch) => ch.codePointAt(0) ?? -1);
	if (codePoints.length === 0 || codePoints.length > MAX_WORD_LENGTH) {
		throw new ValidationError(
			`word must be 1-${MAX_WORD_LENGTH} characters long`,
		);
	}
	const bad = codePoints.find((cp) => !isWordCodePoint(cp));
	if (bad !== undefined) {
		throw new ValidationError(
			`unsupported character ${formatCodePoint(bad)} in word: no whitespace, controls or unassigned code points`,
		);
	}
	return word;
}

export interface WordEmbedding {
	readonly text: string;
	readonly embedding: readonly number[];
}

/**
 * Embeds words written in one language. Code point i fills slot i (39 dims)
 * with its character embedding on its own plane: letters on the language
 * plane, emoji/math/special characters on the shared planes. Unused slots
 * stay 0; the vector is scaled by 1/sqrt(length) to unit length.
 */
export class WordEmbeddingService {
	private readonly cache = new Map<string, readonly number[]>();

	constructor(
		private readonly planes: readonly Plane[],
		private readonly languageCode: string,
		private readonly sphere = new LanguageSphereService(),
	) {
		if (!planes.some((p) => p.code === languageCode && p.kind === "language")) {
			throw new ValidationError(
				`no language plane for ${JSON.stringify(languageCode)}`,
			);
		}
	}

	embed(word: string): WordEmbedding {
		const text = validateWord(word);
		const codePoints = [...text].map((ch) => ch.codePointAt(0) ?? -1);
		const embedding = new Array<number>(WORD_DIMENSIONS).fill(0);
		const scale = 1 / Math.sqrt(codePoints.length);
		codePoints.forEach((cp, slot) => {
			this.charEmbedding(cp).forEach((x, j) => {
				embedding[slot * CHAR_DIMENSIONS + j] = x * scale;
			});
		});
		return { text, embedding };
	}

	private charEmbedding(codePoint: number): readonly number[] {
		const plane = this.sphere.planeFor(
			this.planes,
			this.languageCode,
			codePoint,
		);
		const key = `${plane.code}:${codePoint}`;
		const cached = this.cache.get(key);
		if (cached) return cached;
		if (this.cache.size >= CACHE_LIMIT) this.cache.clear();
		const { embedding } = this.sphere.embedCharacter(plane, codePoint);
		this.cache.set(key, embedding);
		return embedding;
	}
}
