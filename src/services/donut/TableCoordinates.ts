import planesText from "../../../tools/sfi-v3/planes.txt" with { type: "text" };
import {
	formatCodePoint,
	isScalarValue,
	MAX_CODE_POINT,
} from "../../domain/unicode.ts";
import { ValidationError } from "../../domain/validation.ts";
import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import {
	DonutCoordinates,
	PLANE_COUNT,
	type WordCoordinates,
} from "./DonutCoordinates.ts";

const SHARED_PLANES = ["special", "emoji", "math"];
/** Rules whose plane depends on the word, after the fixed planes. */
const RULES = ["*latin", "*han", "*arabic", "*cyrillic"];
/** What a character says about the shared scripts in its word. */
const MARKS = ["-", "ja", "ur", "fa", "uk"];
const JAPANESE = 1 << 0;
const URDU = 1 << 1;
const PERSIAN = 1 << 2;
const UKRAINIAN = 1 << 3;

const RANGE = /^([0-9a-f]{1,6}) ([0-9a-f]{1,6}) (\S+) (\S+)$/;

interface Range {
	readonly first: number;
	readonly last: number;
	/** A plane number, or PLANE_COUNT + the rule's number in RULES. */
	readonly rule: number;
	/** One bit for each mark in MARKS, and 0 for none. */
	readonly mark: number;
}

function ruleNumber(name: string): number | undefined {
	const at = RULES.indexOf(name);
	return at < 0 ? undefined : PLANE_COUNT + at;
}

/**
 * Word coordinates from the shared table `tools/sfi-v3/planes.txt`, as in the
 * libraries in other languages. `DonutCoordinates` asks the runtime's own
 * Unicode data, which differs between versions of Node.js and Bun; two
 * machines could then rank a tie differently.
 */
export class TableCoordinates implements WordCoordinates {
	private readonly planes = new Map<string, number>();
	private readonly languages: ReadonlySet<string>;
	/** Ascending, without overlaps. */
	private readonly ranges: readonly Range[];
	/** Marks of the characters looked up so far; only valid ones are kept. */
	private readonly marks = new Map<number, number>();
	/** For each language, the addresses worked out so far per set of marks. */
	private readonly addresses = new Map<string, Map<number, number>[]>();

	constructor(table: string = planesText) {
		const broken = () => new ValidationError("the plane table is broken");
		const lines = table
			.split(/\r?\n/)
			.filter((line) => line !== "" && !line.startsWith("#"));
		const [head, ...codes] = (lines.shift() ?? "").split(" ");
		for (const code of [...codes, ...SHARED_PLANES]) {
			this.planes.set(code, this.planes.size);
		}
		this.languages = new Set(codes);
		if (head !== "languages" || this.planes.size !== PLANE_COUNT) {
			throw broken();
		}
		let previous = -1;
		this.ranges = lines.map((line) => {
			const [, from = "", to = "", name = "", markName = ""] =
				RANGE.exec(line) ?? [];
			const first = Number.parseInt(from, 16);
			const last = Number.parseInt(to, 16);
			const rule = this.planes.get(name) ?? ruleNumber(name);
			const mark = MARKS.indexOf(markName);
			if (
				!(first > previous && last >= first && last <= MAX_CODE_POINT) ||
				rule === undefined ||
				mark < 0
			) {
				throw broken();
			}
			previous = last;
			return { first, last, rule, mark: mark === 0 ? 0 : 1 << (mark - 1) };
		});
		if (this.ranges.length === 0) throw broken();
	}

	wordAddresses(word: string, language: string): number[] {
		if (typeof word !== "string") {
			throw new ValidationError("word must be a string");
		}
		const codePoints = Array.from(word, (c) => c.codePointAt(0) as number);
		return this.addressesOf(codePoints, language);
	}

	addressesOf(codePoints: readonly number[], language: string): number[] {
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
		const known = this.addressesFor(language, marks);
		const out = new Array<number>(length);
		for (let k = 0; k < length; k++) {
			const cp = codePoints[k] as number;
			let address = known.get(cp);
			if (address === undefined) {
				address = DonutCoordinates.address(this.plane(cp, language, marks), cp);
				known.set(cp, address);
			}
			out[k] = address;
		}
		return out;
	}

	private addressesFor(language: string, marks: number): Map<number, number> {
		let tables = this.addresses.get(language);
		if (!tables) {
			if (!this.languages.has(language)) {
				throw new ValidationError(
					`unknown language ${JSON.stringify(language)}`,
				);
			}
			tables = [];
			this.addresses.set(language, tables);
		}
		let known = tables[marks];
		if (!known) {
			known = new Map();
			tables[marks] = known;
		}
		return known;
	}

	/** The plane of a checked character, in a word with these marks. */
	private plane(cp: number, language: string, marks: number): number {
		const { rule } = this.rangeOf(cp) as Range;
		if (rule < PLANE_COUNT) return rule;
		const code = [
			language,
			marks & JAPANESE ? "ja" : "zh",
			marks & URDU ? "ur" : marks & PERSIAN ? "fa" : "ar",
			marks & UKRAINIAN ? "uk" : "ru",
		][rule - PLANE_COUNT] as string;
		return this.planes.get(code) as number;
	}

	private checkCharacter(cp: number): number {
		const found = isScalarValue(cp) ? this.rangeOf(cp) : undefined;
		if (!found) {
			const name = isScalarValue(cp) ? formatCodePoint(cp) : String(cp);
			throw new ValidationError(
				`unsupported character ${name} in word: no whitespace, controls or unassigned code points`,
			);
		}
		this.marks.set(cp, found.mark);
		return found.mark;
	}

	/** Binary search. `undefined` for a character that no word may hold. */
	private rangeOf(cp: number): Range | undefined {
		let low = 0;
		let high = this.ranges.length;
		while (low < high) {
			const middle = (low + high) >>> 1;
			if ((this.ranges[middle] as Range).last < cp) low = middle + 1;
			else high = middle;
		}
		const range = this.ranges[low];
		return range && range.first <= cp ? range : undefined;
	}
}
