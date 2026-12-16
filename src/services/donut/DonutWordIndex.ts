import { ValidationError } from "../../domain/validation.ts";
import { BLOCK_SIZE, DonutBlocks } from "./DonutBlocks.ts";
import {
	DonutCoordinates,
	PLANE_STRIDE,
	type WordCoordinates,
} from "./DonutCoordinates.ts";
import { compareTotals, cosineOf, pairTotal } from "./DonutKernel.ts";
import { hilbertOrder } from "./DonutOrder.ts";
import { LetterTree } from "./LetterTree.ts";
import { queryMasks, wrongLetters } from "./Mistakes.ts";
import { TopK } from "./TopK.ts";
import { type WordParts, WordTable } from "./WordTable.ts";

export { MAX_ALPHABET, MAX_INDEX_WORDS } from "./WordTable.ts";
export const MAX_RESULTS = 1_000;

export interface DonutEntry {
	readonly word: string;
	/** Language for the word's Latin letters and ASCII digits, such as "en". */
	readonly language: string;
}

export interface DonutMatch extends DonutEntry {
	/**
	 * 1 for the same letters in any language. For display only; the order
	 * comes from exact integer comparison.
	 */
	readonly cosine: number;
}

export interface TypedMatch extends DonutEntry {
	/** Letters missing, extra or wrong, and neighbours swapped. */
	readonly mistakes: number;
}

interface TypedCandidate {
	readonly i: number;
	readonly mistakes: number;
	/** 1 when the word starts with another letter than the query. */
	readonly otherStart: number;
	readonly wrong: number;
}

interface Candidate {
	readonly i: number;
	readonly total: number;
	readonly len: number;
}

function checkEntry(entry: unknown): DonutEntry {
	if (typeof entry !== "object" || entry === null) {
		throw new ValidationError("an entry must be { word, language }");
	}
	const { word, language } = entry as Record<string, unknown>;
	if (typeof word !== "string") {
		throw new ValidationError("word must be a string");
	}
	if (typeof language !== "string") {
		throw new ValidationError("language must be a string");
	}
	return { word, language };
}

/**
 * Nearest-word search over any mix of languages, emoji, math and special
 * characters. Words are compared with their planes lined up, so language
 * never changes a score; it only breaks ties. A word is stored as its
 * characters' positions in the sorted list of donut addresses the index uses:
 * two bytes per character.
 */
export class DonutWordIndex {
	/** Made by the first search that needs them. */
	private madeBlocks: DonutBlocks | undefined;
	private madeTree: LetterTree | undefined;

	private constructor(
		private readonly coordinates: WordCoordinates,
		/** Distinct donut addresses, ascending. */
		private readonly alphabet: Uint32Array,
		private readonly chars: Uint16Array,
		/** Word i is chars[offsets[i]] .. chars[offsets[i + 1]]. */
		private readonly offsets: Uint32Array,
		private readonly languages: readonly string[],
	) {}

	/**
	 * Entries that land on the same addresses are the same word (a Hindi word
	 * given as "en" and as "fr", say) and are kept once; the first one wins.
	 */
	static build(
		coordinates: WordCoordinates,
		entries: Iterable<DonutEntry>,
	): DonutWordIndex {
		const table = new WordTable();
		for (const entry of entries) {
			const { word, language } = checkEntry(entry);
			table.add(coordinates.wordAddresses(word, language), language);
		}
		return DonutWordIndex.of(coordinates, table);
	}

	/** The index of the words in `table`, whose addresses `coordinates` made. */
	static of(coordinates: WordCoordinates, table: WordTable): DonutWordIndex {
		const { alphabet, chars, offsets, languages } = table.finish();
		return new DonutWordIndex(coordinates, alphabet, chars, offsets, languages);
	}

	/**
	 * The same words, stored so that similar ones sit together. Searches give
	 * the same results, usually much sooner. A sealed file keeps the order.
	 */
	hilbertOrdered(): DonutWordIndex {
		const order = hilbertOrder(
			this.chars,
			this.offsets,
			this.alphabet.map((address) => address % PLANE_STRIDE),
		);
		const chars = new Uint16Array(this.chars.length);
		const offsets = new Uint32Array(this.offsets.length);
		const languages: string[] = [];
		let at = 0;
		order.forEach((i, j) => {
			const word = this.chars.subarray(this.offsets[i], this.offsets[i + 1]);
			chars.set(word, at);
			at += word.length;
			offsets[j + 1] = at;
			languages.push(this.languages[i] as string);
		});
		return new DonutWordIndex(
			this.coordinates,
			this.alphabet,
			chars,
			offsets,
			languages,
		);
	}

	get size(): number {
		return this.offsets.length - 1;
	}

	/** The words as numbers, for writing them to a file. Not to be changed. */
	get parts(): WordParts {
		return {
			alphabet: this.alphabet,
			chars: this.chars,
			offsets: this.offsets,
			languages: this.languages,
		};
	}

	private get blocks(): DonutBlocks {
		this.madeBlocks ??= DonutBlocks.build(
			this.chars,
			this.offsets,
			this.alphabet.length,
		);
		return this.madeBlocks;
	}

	private get tree(): LetterTree {
		this.madeTree ??= LetterTree.build(
			this.chars,
			this.offsets,
			this.alphabet.length,
		);
		return this.madeTree;
	}

	/** Bytes held for the words, their alphabet and their blocks, without language labels. */
	get byteSize(): number {
		return (
			this.chars.byteLength +
			this.offsets.byteLength +
			this.alphabet.byteLength +
			this.blocks.byteSize
		);
	}

	entry(i: number): DonutEntry {
		if (!Number.isInteger(i) || i < 0 || i >= this.size) {
			throw new ValidationError(`word ${String(i)} is out of range`);
		}
		let word = "";
		const end = this.offsets[i + 1] as number;
		for (let k = this.offsets[i] as number; k < end; k++) {
			const address = this.alphabet[this.chars[k] as number] as number;
			word += String.fromCodePoint(DonutCoordinates.locate(address).codePoint);
		}
		return { word, language: this.languages[i] as string };
	}

	/**
	 * The `limit` words most similar to the query, best first. Exact ties go
	 * first to words on the query's own planes, then by code point, then by
	 * language code. The result does not depend on the machine, the order of
	 * the words or the order of the language list.
	 */
	search(query: DonutEntry, limit = 10): DonutMatch[] {
		return this.searchCounted(query, limit).matches;
	}

	/** `search`, and how many words it had to score. */
	searchCounted(
		query: DonutEntry,
		limit = 10,
	): { matches: DonutMatch[]; scored: number } {
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_RESULTS) {
			throw new ValidationError(`limit must be an integer in 1-${MAX_RESULTS}`);
		}
		const { word, language } = checkEntry(query);
		const q = this.coordinates.wordAddresses(word, language);
		const rows = this.queryRows(q);
		const width = this.alphabet.length;
		const top = new TopK<Candidate>(limit, (x, y) => {
			return (
				compareTotals(x.total, x.len, y.total, y.len) ||
				this.charactersOffPlane(x.i, q) - this.charactersOffPlane(y.i, q) ||
				this.compareWords(x.i, y.i)
			);
		});
		const beaten = (total: number, len: number) => {
			const worst = top.cutoff;
			return (
				worst !== undefined &&
				compareTotals(total, len, worst.total, worst.len) > 0
			);
		};
		const { totals, lens, visit } = this.blocks.bounds(rows, width, q.length);
		let scored = 0;
		for (const b of visit) {
			if (beaten(totals[b] as number, lens[b] as number)) continue;
			const first = b * BLOCK_SIZE;
			const end = Math.min(first + BLOCK_SIZE, this.size);
			scored += end - first;
			for (let i = first; i < end; i++) {
				const start = this.offsets[i] as number;
				const len = (this.offsets[i + 1] as number) - start;
				const n = Math.min(len, q.length);
				let total = 0;
				for (let k = 0; k < n; k++) {
					total += rows[
						k * width + (this.chars[start + k] as number)
					] as number;
				}
				if (!beaten(total, len)) top.offer({ i, total, len });
			}
		}
		const matches = top.sorted().map(({ i, total, len }) => ({
			...this.entry(i),
			cosine: cosineOf(total, len, q.length),
		}));
		return { matches, scored };
	}

	/**
	 * The `limit` words a person most likely meant when typing the query, best
	 * first: fewest mistakes, then words with the query's first letter, then
	 * fewest wrong letters, then as in `search`. Language never changes the
	 * number of mistakes. The first call also builds the letter tree.
	 */
	searchTyped(query: DonutEntry, limit = 10): TypedMatch[] {
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_RESULTS) {
			throw new ValidationError(`limit must be an integer in 1-${MAX_RESULTS}`);
		}
		const { word, language } = checkEntry(query);
		const q = this.coordinates.wordAddresses(word, language);
		const masks = queryMasks(
			q.map((address) => address % PLANE_STRIDE),
			this.alphabet.map((address) => address % PLANE_STRIDE),
		);
		const wanted = Math.min(limit, this.size);
		// Words with no mistakes first, then up to one, and so on, until there are
		// enough: every other word has more mistakes than all of these.
		let words: number[] = [];
		let mistakes: number[] = [];
		for (let most = 0; words.length < wanted; most++) {
			words = [];
			mistakes = [];
			this.tree.within(masks, q.length, most, (i, n) => {
				words.push(i);
				mistakes.push(n);
			});
		}
		const top = new TopK<TypedCandidate>(
			limit,
			(x, y) =>
				x.mistakes - y.mistakes ||
				x.otherStart - y.otherStart ||
				x.wrong - y.wrong ||
				this.charactersOffPlane(x.i, q) - this.charactersOffPlane(y.i, q) ||
				this.compareWords(x.i, y.i),
		);
		words.forEach((i, at) => {
			const start = this.offsets[i] as number;
			const letters = this.chars.subarray(start, this.offsets[i + 1]);
			const first = masks[letters[0] as number] as number;
			const count = mistakes[at] as number;
			const otherStart = 1 - (first & 1);
			const worst = top.cutoff;
			if (
				worst !== undefined &&
				(count - worst.mistakes || otherStart - worst.otherStart) > 0
			) {
				return;
			}
			const wrong = wrongLetters(masks, q.length, letters);
			top.offer({ i, mistakes: count, otherStart, wrong });
		});
		return top
			.sorted()
			.map(({ i, mistakes }) => ({ ...this.entry(i), mistakes }));
	}

	/** Every query character against every alphabet character. */
	private queryRows(query: readonly number[]): Float64Array {
		const width = this.alphabet.length;
		const rows = new Float64Array(query.length * width);
		query.forEach((address, k) => {
			const cp = address % PLANE_STRIDE;
			for (let j = 0; j < width; j++) {
				rows[k * width + j] = pairTotal(
					cp,
					(this.alphabet[j] as number) % PLANE_STRIDE,
				);
			}
		});
		return rows;
	}

	private address(k: number): number {
		return this.alphabet[this.chars[k] as number] as number;
	}

	/** Aligned characters of word i on another plane than the query's. */
	private charactersOffPlane(i: number, query: readonly number[]): number {
		const start = this.offsets[i] as number;
		const n = Math.min((this.offsets[i + 1] as number) - start, query.length);
		let off = 0;
		for (let k = 0; k < n; k++) {
			const p = Math.floor(this.address(start + k) / PLANE_STRIDE);
			if (p !== Math.floor((query[k] as number) / PLANE_STRIDE)) off++;
		}
		return off;
	}

	/**
	 * Code point order, then language code. Words with the same text are kept
	 * apart only by the plane of their Latin letters, which is their language,
	 * so two different words never compare equal.
	 */
	private compareWords(i: number, j: number): number {
		const a = this.offsets[i] as number;
		const b = this.offsets[j] as number;
		const lenA = (this.offsets[i + 1] as number) - a;
		const lenB = (this.offsets[j + 1] as number) - b;
		for (let k = 0; k < Math.min(lenA, lenB); k++) {
			const d =
				(this.address(a + k) % PLANE_STRIDE) -
				(this.address(b + k) % PLANE_STRIDE);
			if (d !== 0) return d;
		}
		if (lenA !== lenB) return lenA - lenB;
		const x = this.languages[i] as string;
		const y = this.languages[j] as string;
		return x === y ? 0 : x < y ? -1 : 1;
	}
}
