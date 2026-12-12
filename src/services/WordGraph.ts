import { ValidationError } from "../domain/validation.ts";
import {
	MAX_WORD_LENGTH,
	validateWord,
	type WordEmbeddingService,
} from "./WordEmbeddingService.ts";

const VECTOR_CACHE_LIMIT = 50_000;

/**
 * Implicit graph over a dictionary. Nodes are words; an edge joins two words
 * one character edit apart (substitute, insert or delete one code point), so
 * paths are word ladders through real words. Edge weights are the angle
 * between the words' unit vectors on the sphere, a true metric.
 */
export class WordGraph {
	private readonly words: ReadonlySet<string>;
	private readonly alphabet: readonly string[];
	private readonly vectors = new Map<string, readonly number[]>();

	constructor(
		words: Iterable<string>,
		private readonly embedder: WordEmbeddingService,
	) {
		const set = new Set<string>();
		const chars = new Set<string>();
		for (const word of words) {
			set.add(validateWord(word));
			for (const ch of word) chars.add(ch);
		}
		if (set.size === 0) {
			throw new ValidationError("the word graph needs at least one word");
		}
		this.words = set;
		this.alphabet = [...chars].sort();
	}

	get size(): number {
		return this.words.size;
	}

	has(word: string): boolean {
		return this.words.has(word);
	}

	/** Dictionary words exactly one character edit away, sorted. */
	neighbors(word: string): string[] {
		this.assertKnown(word);
		const chars = [...word];
		const found = new Set<string>();
		const consider = (candidate: string[]) => {
			if (candidate.length === 0 || candidate.length > MAX_WORD_LENGTH) return;
			const w = candidate.join("");
			if (w !== word && this.words.has(w)) found.add(w);
		};
		for (let i = 0; i < chars.length; i++) {
			consider([...chars.slice(0, i), ...chars.slice(i + 1)]);
			for (const c of this.alphabet) {
				if (c !== chars[i]) {
					consider([...chars.slice(0, i), c, ...chars.slice(i + 1)]);
				}
			}
		}
		for (let i = 0; i <= chars.length; i++) {
			for (const c of this.alphabet) {
				consider([...chars.slice(0, i), c, ...chars.slice(i)]);
			}
		}
		return [...found].sort();
	}

	/**
	 * Angle between two words' vectors in radians, 2·asin(|a − b| / 2):
	 * the great-circle distance on the unit sphere (stable for tiny angles).
	 */
	angle(a: string, b: string): number {
		const u = this.vector(a);
		const v = this.vector(b);
		const n = Math.max(u.length, v.length);
		let sum = 0;
		for (let i = 0; i < n; i++) {
			const d = (u[i] ?? 0) - (v[i] ?? 0);
			sum += d * d;
		}
		return 2 * Math.asin(Math.min(1, Math.sqrt(sum) / 2));
	}

	assertKnown(word: string): void {
		if (!this.words.has(word)) {
			throw new ValidationError(
				`${JSON.stringify(word)} is not in the dictionary`,
			);
		}
	}

	/** Only the used slots are kept: the rest of the 936 numbers are zero. */
	private vector(word: string): readonly number[] {
		const cached = this.vectors.get(word);
		if (cached) return cached;
		if (this.vectors.size >= VECTOR_CACHE_LIMIT) this.vectors.clear();
		const full = this.embedder.embed(word).embedding;
		let end = full.length;
		while (end > 0 && full[end - 1] === 0) end--;
		const trimmed = full.slice(0, end);
		this.vectors.set(word, trimmed);
		return trimmed;
	}
}
