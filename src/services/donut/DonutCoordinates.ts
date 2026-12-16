import type { Plane } from "../../domain/types.ts";
import {
	formatCodePoint,
	isScalarValue,
	isWordCodePoint,
	MAX_CODE_POINT,
} from "../../domain/unicode.ts";
import { ValidationError } from "../../domain/validation.ts";
import {
	type ScriptContext,
	ScriptPlaneResolver,
	scriptContextFor,
} from "../ScriptPlaneResolver.ts";
import { MAX_WORD_LENGTH, validateWord } from "../WordEmbeddingService.ts";

/** What one character says about the scripts that two languages share. */
const KANA = 1;
const URDU = 2;
const PERSIAN = 4;
const UKRAINIAN = 8;

/** The context of a word whose characters have these marks between them. */
function contextOf(marks: number): ScriptContext {
	return {
		han: marks & KANA ? "ja" : "zh",
		arabic: marks & URDU ? "ur" : marks & PERSIAN ? "fa" : "ar",
		cyrillic: marks & UKRAINIAN ? "uk" : "ru",
	};
}

/** The addresses worked out so far for one language and one context. */
interface AddressTable {
	readonly resolver: ScriptPlaneResolver;
	readonly addresses: Map<number, number>;
}

/** 46 language planes and 3 shared ones; address_fits is proved for this many. */
export const PLANE_COUNT = 49;
/** Code points per plane: an address is plane * PLANE_STRIDE + code point. */
export const PLANE_STRIDE = MAX_CODE_POINT + 1;

/** Turns words into donut addresses, refusing words that are not allowed. */
export interface WordCoordinates {
	wordAddresses(word: string, latinLanguage: string): number[];
	addressesOf(codePoints: readonly number[], latinLanguage: string): number[];
}

/**
 * Integer donut coordinates. Around the ring is the plane (its index, not its
 * angle); around the tube is the character. The pair is kept as one integer
 * below 2^26, and it converts back exactly
 * (formal/Formal/Limits.lean: address_roundtrip, address_fits).
 */
export class DonutCoordinates implements WordCoordinates {
	private readonly indexOf: ReadonlyMap<string, number>;
	/** For each language, one table per set of marks. */
	private readonly tables = new Map<string, AddressTable[]>();
	/** Marks of the characters checked so far; only valid ones are kept. */
	private readonly marks = new Map<number, number>();

	constructor(private readonly planes: readonly Plane[]) {
		if (planes.length !== PLANE_COUNT) {
			throw new ValidationError(
				`donut coordinates need ${PLANE_COUNT} planes, got ${planes.length}`,
			);
		}
		this.indexOf = new Map(planes.map((p, i) => [p.code, i]));
		if (this.indexOf.size !== PLANE_COUNT) {
			throw new ValidationError("plane codes must be unique");
		}
	}

	static address(plane: number, codePoint: number): number {
		if (!Number.isInteger(plane) || plane < 0 || plane >= PLANE_COUNT) {
			throw new ValidationError(`plane must be 0-${PLANE_COUNT - 1}`);
		}
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`${String(codePoint)} is not a Unicode scalar value`,
			);
		}
		return plane * PLANE_STRIDE + codePoint;
	}

	/** Inverse of `address`; refuses integers that are no character's address. */
	static locate(address: number): { plane: number; codePoint: number } {
		if (
			!Number.isInteger(address) ||
			address < 0 ||
			address >= PLANE_COUNT * PLANE_STRIDE
		) {
			throw new ValidationError(`${String(address)} is not a donut address`);
		}
		const codePoint = address % PLANE_STRIDE;
		if (!isScalarValue(codePoint)) {
			throw new ValidationError(
				`${formatCodePoint(codePoint)} is not a Unicode scalar value`,
			);
		}
		return { plane: Math.floor(address / PLANE_STRIDE), codePoint };
	}

	/**
	 * A word's addresses, one per character. Script picks the plane, as in
	 * ScriptPlaneResolver; `latinLanguage` is used for Latin letters and
	 * ASCII digits, whose script does not name a language.
	 */
	wordAddresses(word: string, latinLanguage: string): number[] {
		const codePoints = [...validateWord(word)].map(
			(ch) => ch.codePointAt(0) as number,
		);
		return this.addressesOf(codePoints, latinLanguage);
	}

	/**
	 * `wordAddresses` for code points. Every check is made, but only once for
	 * each character: an index repeats the same few characters many times.
	 */
	addressesOf(codePoints: readonly number[], latinLanguage: string): number[] {
		if (!Array.isArray(codePoints)) {
			throw new ValidationError("a word must be a list of code points");
		}
		const length = codePoints.length;
		if (length < 1 || length > MAX_WORD_LENGTH) {
			throw new ValidationError(
				`word must be 1-${MAX_WORD_LENGTH} characters long`,
			);
		}
		let marks = 0;
		for (let k = 0; k < length; k++) {
			const cp = codePoints[k] as number;
			marks |= this.marks.get(cp) ?? this.checkCharacter(cp);
		}
		const table = this.tableFor(latinLanguage, marks);
		const out = new Array<number>(length);
		for (let k = 0; k < length; k++) {
			const cp = codePoints[k] as number;
			let address = table.addresses.get(cp);
			if (address === undefined) {
				const { code } = table.resolver.planeFor(cp);
				address = DonutCoordinates.address(
					this.indexOf.get(code) as number,
					cp,
				);
				table.addresses.set(cp, address);
			}
			out[k] = address;
		}
		return out;
	}

	private checkCharacter(cp: number): number {
		if (!isWordCodePoint(cp)) {
			const name = isScalarValue(cp) ? formatCodePoint(cp) : String(cp);
			throw new ValidationError(
				`unsupported character ${name} in word: no whitespace, controls or unassigned code points`,
			);
		}
		const { han, arabic, cyrillic } = scriptContextFor(
			String.fromCodePoint(cp),
		);
		const marks =
			(han === "ja" ? KANA : 0) |
			(arabic === "ur" ? URDU : arabic === "fa" ? PERSIAN : 0) |
			(cyrillic === "uk" ? UKRAINIAN : 0);
		this.marks.set(cp, marks);
		return marks;
	}

	private tableFor(language: string, marks: number): AddressTable {
		const known = this.tables.get(language);
		let table = known?.[marks];
		if (!table) {
			// Throws for an unknown language, so only valid ones are kept.
			const resolver = new ScriptPlaneResolver(
				this.planes,
				language,
				contextOf(marks),
			);
			table = { resolver, addresses: new Map() };
			const tables = known ?? [];
			tables[marks] = table;
			this.tables.set(language, tables);
		}
		return table;
	}
}
