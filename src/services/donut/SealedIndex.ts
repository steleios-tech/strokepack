import { isScalarValue } from "../../domain/unicode.ts";
import { ValidationError } from "../../domain/validation.ts";
import {
	packedBytes,
	packTrits,
	TritReader,
	TritWriter,
	unpackTrits,
} from "../flat/Trits.ts";
import { STROKE_COUNT } from "../TernaryStrokeEncoder.ts";
import { MAX_WORD_LENGTH } from "../WordEmbeddingService.ts";
import { PLANE_STRIDE, type WordCoordinates } from "./DonutCoordinates.ts";
import {
	DonutWordIndex,
	MAX_ALPHABET,
	MAX_INDEX_WORDS,
} from "./DonutWordIndex.ts";
import {
	IndexCipher,
	NONCE_BYTES,
	SHA384,
	SHA512,
	SUITES,
	type Suite,
} from "./IndexCipher.ts";
import { WordTable } from "./WordTable.ts";

// The format is specified in docs/index-format.md.
const MAGIC = [0x53, 0x46, 0x49]; // "SFI"
const VERSION = 3;
const HEADER_BYTES = 5 + 4 + 4 + NONCE_BYTES;

const LANGUAGE_COUNT_TRITS = 4;
const LETTER_TRITS = 3;
const ALPHABET_COUNT_TRITS = 11;
const LENGTH_TRITS = 3;
/** Longest stroke stream written or read: about 200 MB of file. */
export const MAX_TRITS = 1_000_000_000;
export const MAX_FILE_BYTES =
	HEADER_BYTES + packedBytes(MAX_TRITS) + SHA512.tagBytes;

const DAMAGED = "wrong key or damaged index file";

export interface SealedInfo {
	readonly suite: Suite;
	readonly words: number;
	readonly trits: number;
	readonly bytes: number;
}

/** The fewest strokes that can number `count` things; none for a single one. */
function widthFor(count: number): number {
	let width = 0;
	for (let states = 1; states < count; states *= 3) width++;
	return width;
}

const byNumber = (a: number, b: number) => a - b;

/** Seals a DonutWordIndex into encrypted bytes and opens it again. */
export class SealedIndex {
	constructor(
		private readonly cipher: IndexCipher,
		private readonly coordinates: WordCoordinates,
		/** Must never repeat a nonce under one key. Tests pin it; nothing else should. */
		private readonly newNonce: () => Uint8Array = IndexCipher.newNonce,
	) {}

	seal(index: DonutWordIndex, suite: Suite = SHA384): Uint8Array {
		const plain = writeStream(index);
		if (plain.length > MAX_TRITS) {
			throw new ValidationError("index is too large to seal");
		}
		const nonce = this.newNonce();
		const strokes = packTrits(this.cipher.encrypt(suite, plain, nonce));
		const file = new Uint8Array(HEADER_BYTES + strokes.length + suite.tagBytes);
		const view = new DataView(file.buffer);
		file.set([...MAGIC, VERSION, suite.id]);
		view.setUint32(5, index.size);
		view.setUint32(9, plain.length);
		file.set(nonce, 13);
		file.set(strokes, HEADER_BYTES);
		const end = file.length - suite.tagBytes;
		file.set(this.cipher.tag(suite, file.subarray(0, end)), end);
		return file;
	}

	/**
	 * Checks the header, then the tag, and only then decrypts. The decrypted
	 * words go through the same validation as new ones.
	 */
	open(file: Uint8Array): DonutWordIndex {
		const { suite, words, trits } = SealedIndex.info(file);
		const end = file.length - suite.tagBytes;
		if (!this.cipher.verify(suite, file.subarray(0, end), file.subarray(end))) {
			throw new ValidationError(DAMAGED);
		}
		const strokes = unpackTrits(file.subarray(HEADER_BYTES, end), trits);
		const nonce = file.subarray(13, 13 + NONCE_BYTES);
		const table = new WordTable();
		readStream(
			this.cipher.decrypt(suite, strokes, nonce),
			words,
			(codePoints, language) => {
				const addresses = this.coordinates.addressesOf(codePoints, language);
				if (!table.add(addresses, language)) {
					throw new ValidationError("index file repeats a word");
				}
			},
		);
		return DonutWordIndex.of(this.coordinates, table);
	}

	/** What anyone can see without the key. Nothing here is verified yet. */
	static info(file: Uint8Array): SealedInfo {
		const bad = (reason: string) =>
			new ValidationError(`not a sealed index: ${reason}`);
		if (file.length < HEADER_BYTES) throw bad("too short");
		if (MAGIC.some((b, i) => file[i] !== b)) throw bad("wrong magic");
		if (file[3] !== VERSION) throw bad(`unsupported version ${file[3]}`);
		const suite = SUITES.find((s) => s.id === file[4]);
		if (!suite) throw bad(`unknown cipher suite ${file[4]}`);
		const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
		const words = view.getUint32(5);
		const trits = view.getUint32(9);
		if (words < 1 || words > MAX_INDEX_WORDS) throw bad("bad word count");
		if (trits > MAX_TRITS) throw bad("stroke stream too long");
		if (file.length !== HEADER_BYTES + packedBytes(trits) + suite.tagBytes) {
			throw bad("length does not match the header");
		}
		return { suite, words, trits, bytes: file.length };
	}
}

function writeStream(index: DonutWordIndex): Uint8Array {
	const { alphabet: addresses, chars, offsets, languages: own } = index.parts;
	const languages = [...new Set(own)].sort();
	const codePoints = [...addresses].map((address) => address % PLANE_STRIDE);
	const alphabet = [...new Set(codePoints)].sort(byNumber);

	const out = new TritWriter();
	out.write(languages.length - 1, LANGUAGE_COUNT_TRITS);
	for (const code of languages) {
		out.write(code.length - 2, 1);
		for (const ch of code) out.write(ch.charCodeAt(0) - 0x61, LETTER_TRITS);
	}
	out.write(alphabet.length - 1, ALPHABET_COUNT_TRITS);
	for (const cp of alphabet) out.write(cp, STROKE_COUNT);

	const languageAt = new Map(languages.map((code, i) => [code, i]));
	const characterAt = new Map(alphabet.map((cp, i) => [cp, i]));
	const languageTrits = widthFor(languages.length);
	const characterTrits = widthFor(alphabet.length);
	const numbers = codePoints.map((cp) => characterAt.get(cp) as number);
	own.forEach((language, i) => {
		const start = offsets[i] as number;
		const end = offsets[i + 1] as number;
		out.write(languageAt.get(language) as number, languageTrits);
		out.write(end - start - 1, LENGTH_TRITS);
		for (let k = start; k < end; k++) {
			out.write(numbers[chars[k] as number] as number, characterTrits);
		}
	});
	return out.toTrits();
}

/** Every field is bounds-checked: a valid tag proves who wrote it, not that it is right. */
function readStream(
	plain: Uint8Array,
	words: number,
	onWord: (codePoints: number[], language: string) => void,
): void {
	const bad = (reason: string) => new ValidationError(`index file: ${reason}`);
	const input = new TritReader(plain);

	const languages: string[] = [];
	const languageCount = input.read(LANGUAGE_COUNT_TRITS) + 1;
	for (let i = 0; i < languageCount; i++) {
		const length = input.read(1) + 2;
		if (length > 3) throw bad("bad language code");
		let code = "";
		for (let k = 0; k < length; k++) {
			const letter = input.read(LETTER_TRITS);
			if (letter > 25) throw bad("bad language code");
			code += String.fromCharCode(0x61 + letter);
		}
		if (i > 0 && code <= (languages[i - 1] as string)) {
			throw bad("languages are not in order");
		}
		languages.push(code);
	}

	const alphabet: number[] = [];
	const alphabetCount = input.read(ALPHABET_COUNT_TRITS) + 1;
	if (alphabetCount > MAX_ALPHABET) throw bad("too many characters");
	let previous = -1;
	for (let i = 0; i < alphabetCount; i++) {
		const cp = input.read(STROKE_COUNT);
		// A surrogate could join its other half into a second encoding of a word.
		if (!isScalarValue(cp) || cp <= previous) throw bad("bad character list");
		alphabet.push(cp);
		previous = cp;
	}

	const languageTrits = widthFor(languageCount);
	const characterTrits = widthFor(alphabetCount);
	for (let i = 0; i < words; i++) {
		const language = languages[input.read(languageTrits)];
		const length = input.read(LENGTH_TRITS) + 1;
		if (language === undefined) throw bad("bad language number");
		if (length > MAX_WORD_LENGTH) throw bad("word is too long");
		const word = new Array<number>(length);
		for (let k = 0; k < length; k++) {
			const cp = alphabet[input.read(characterTrits)];
			if (cp === undefined) throw bad("bad character number");
			word[k] = cp;
		}
		onWord(word, language);
	}
	if (input.remaining !== 0) throw bad("strokes left over");
}
