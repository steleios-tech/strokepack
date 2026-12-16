import { randomBytes } from "node:crypto";
import { ValidationError } from "../../domain/validation.ts";

export const MAX_INDEX_WORDS = 5_000_000;
/** Distinct (plane, character) pairs in one index: positions are 16-bit. */
export const MAX_ALPHABET = 65_536;

/** An index's words, as positions in the sorted list of addresses they use. */
export interface WordParts {
	/** Distinct donut addresses, ascending. */
	readonly alphabet: Uint32Array;
	readonly chars: Uint16Array;
	/** Word i is chars[offsets[i]] .. chars[offsets[i + 1]]. */
	readonly offsets: Uint32Array;
	readonly languages: readonly string[];
}

function larger<T extends Uint16Array | Uint32Array>(
	old: T,
	make: new (size: number) => T,
): T {
	const next = new make(old.length * 2);
	next.set(old);
	return next;
}

/**
 * Collects distinct words, given as donut addresses, in the order they come.
 * Repeats are found with a hash table of numbers. Its multiplier is random,
 * so a word list cannot be written to make every word collide; it never
 * affects the result, because words with equal hashes are still compared.
 */
export class WordTable {
	/** Characters are numbered as they first appear, and sorted at the end. */
	private readonly numbers = new Map<number, number>();
	private readonly languages: string[] = [];
	private chars = new Uint16Array(1_024);
	private offsets = new Uint32Array(256);
	private hashes = new Uint32Array(256);
	/** Word number + 1, or 0 for empty. At most half full; a power of 2. */
	private slots = new Uint32Array(512);
	private readonly multiplier = randomBytes(4).readUInt32LE() | 1;

	/** Returns false, and changes nothing, for a word that is already here. */
	add(addresses: readonly number[], language: string): boolean {
		const count = this.languages.length;
		const start = this.offsets[count] as number;
		if (start + addresses.length > this.chars.length) {
			this.chars = larger(this.chars, Uint16Array);
		}
		let hash = addresses.length;
		for (let k = 0; k < addresses.length; k++) {
			const n = this.numberOf(addresses[k] as number);
			this.chars[start + k] = n;
			hash = (Math.imul(hash, this.multiplier) + n + 1) | 0;
		}
		hash = Math.imul(hash ^ (hash >>> 16), 0x9e3779b1) >>> 0;
		const slot = this.findSlot(hash, start, addresses.length);
		if (this.slots[slot] !== 0) return false;
		if (count === MAX_INDEX_WORDS) {
			throw new ValidationError(
				`an index holds at most ${MAX_INDEX_WORDS} words`,
			);
		}
		this.languages.push(language);
		if (count + 1 === this.offsets.length) {
			this.offsets = larger(this.offsets, Uint32Array);
			this.hashes = larger(this.hashes, Uint32Array);
		}
		this.offsets[count + 1] = start + addresses.length;
		this.hashes[count] = hash;
		this.slots[slot] = count + 1;
		if ((count + 1) * 2 > this.slots.length) this.growSlots();
		return true;
	}

	finish(): WordParts {
		const count = this.languages.length;
		if (count === 0) {
			throw new ValidationError("an index needs at least one word");
		}
		const alphabet = Uint32Array.from(this.numbers.keys()).sort();
		const sorted = new Uint16Array(alphabet.length);
		alphabet.forEach((address, i) => {
			sorted[this.numbers.get(address) as number] = i;
		});
		const chars = this.chars.slice(0, this.offsets[count]);
		for (let k = 0; k < chars.length; k++) {
			chars[k] = sorted[chars[k] as number] as number;
		}
		return {
			alphabet,
			chars,
			offsets: this.offsets.slice(0, count + 1),
			languages: this.languages,
		};
	}

	private numberOf(address: number): number {
		const known = this.numbers.get(address);
		if (known !== undefined) return known;
		const n = this.numbers.size;
		if (n === MAX_ALPHABET) {
			throw new ValidationError(
				`an index holds at most ${MAX_ALPHABET} distinct characters`,
			);
		}
		this.numbers.set(address, n);
		return n;
	}

	/** The slot of the word at chars[start], or the empty slot where it goes. */
	private findSlot(hash: number, start: number, length: number): number {
		const mask = this.slots.length - 1;
		for (let slot = hash & mask; ; slot = (slot + 1) & mask) {
			const held = this.slots[slot] as number;
			if (held === 0) return slot;
			if (this.hashes[held - 1] !== hash) continue;
			const at = this.offsets[held - 1] as number;
			if ((this.offsets[held] as number) - at !== length) continue;
			let k = 0;
			while (k < length && this.chars[at + k] === this.chars[start + k]) k++;
			if (k === length) return slot;
		}
	}

	private growSlots(): void {
		const slots = new Uint32Array(this.slots.length * 2);
		const mask = slots.length - 1;
		for (let i = 0; i < this.languages.length; i++) {
			let slot = (this.hashes[i] as number) & mask;
			while (slots[slot] !== 0) slot = (slot + 1) & mask;
			slots[slot] = i + 1;
		}
		this.slots = slots;
	}
}
