import { describe, expect, test } from "bun:test";
import languages from "../config/languages.json";
import { ValidationError } from "../src/domain/validation.ts";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import {
	type DonutEntry,
	DonutWordIndex,
} from "../src/services/donut/DonutWordIndex.ts";
import {
	IndexCipher,
	parseKeyFile,
	SHA384,
	SHA512,
	SUITES,
	type Suite,
} from "../src/services/donut/IndexCipher.ts";
import { SealedIndex } from "../src/services/donut/SealedIndex.ts";
import { packTrits, TritWriter } from "../src/services/donut/Trits.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { coordinates } from "./helpers.ts";
import vectors from "./index-vectors.json";

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const KEY = bytes(vectors.key);
const cipher = new IndexCipher(KEY);
const sealed = new SealedIndex(cipher, coordinates);
const pinned = new SealedIndex(cipher, coordinates, () => bytes(vectors.nonce));

const entriesOf = (index: DonutWordIndex): DonutEntry[] =>
	Array.from({ length: index.size }, (_, i) => index.entry(i));
const build = (pairs: readonly (readonly string[])[]) =>
	DonutWordIndex.build(
		coordinates,
		pairs.map(([word, language]) => ({ word, language }) as DonutEntry),
	);
const SAMPLE = build([
	["chat", "fr"],
	["chat", "en"],
	["शांति", "en"],
	["🚀", "en"],
	["a+b", "de"],
]);

describe("vectors from an independent writer (Python, from the spec)", () => {
	test.each(vectors.files)("suite $suite, $entries", (v) => {
		const suite = SUITES.find((s) => s.id === v.suite) as Suite;
		const index = build(v.entries);
		const file = pinned.seal(index, suite);
		expect(Buffer.from(file).toString("hex")).toBe(v.hex);
		expect(entriesOf(sealed.open(bytes(v.hex)))).toEqual(entriesOf(index));
	});
});

describe.each([SHA384, SHA512])("$name", (suite) => {
	const file = sealed.seal(SAMPLE, suite);

	test("opens to the same words, order, languages and results", () => {
		const opened = sealed.open(file);
		expect(entriesOf(opened)).toEqual(entriesOf(SAMPLE));
		const query = { word: "chat", language: "fr" };
		expect(opened.search(query)).toEqual(SAMPLE.search(query));
		expect(SealedIndex.info(file)).toMatchObject({ suite, words: 5 });
	});

	test("uses a fresh nonce each time", () => {
		const again = sealed.seal(SAMPLE, suite);
		expect(again.subarray(13, 25)).not.toEqual(file.subarray(13, 25));
		expect(again.subarray(25)).not.toEqual(file.subarray(25));
	});

	test("refuses a change to any single bit", () => {
		for (let i = 0; i < file.length; i++) {
			for (let bit = 0; bit < 8; bit++) {
				const changed = file.slice();
				changed[i] = (changed[i] as number) ^ (1 << bit);
				expect(() => sealed.open(changed)).toThrow(ValidationError);
			}
		}
	});

	test("refuses every shorter file and a longer one", () => {
		for (let n = 0; n < file.length; n++) {
			expect(() => sealed.open(file.subarray(0, n))).toThrow(ValidationError);
		}
		expect(() => sealed.open(Uint8Array.from([...file, 0]))).toThrow(
			ValidationError,
		);
	});

	test("gives one message for a wrong key and for damage", () => {
		const other = new SealedIndex(
			new IndexCipher(KEY.map((b) => b ^ 1)),
			coordinates,
		);
		const damaged = file.slice();
		damaged[30] = (damaged[30] as number) ^ 1;
		const message = "wrong key or damaged index file";
		expect(() => other.open(file)).toThrow(message);
		expect(() => sealed.open(damaged)).toThrow(message);
	});

	test("hides words and languages", () => {
		const text = Buffer.from(file).toString("latin1");
		for (const secret of ["chat", "fr", "a+b"]) {
			expect(text).not.toContain(secret);
		}
	});
});

test("a file cannot be relabelled to the other suite", () => {
	const file = sealed.seal(SAMPLE, SHA384);
	// The other suite's tag is 16 bytes longer: pad so that only the tag fails.
	const relabelled = new Uint8Array(file.length + 16);
	relabelled.set(file);
	relabelled[4] = SHA512.id;
	expect(() => sealed.open(relabelled)).toThrow("wrong key or damaged");
});

test("opens after the language list is reordered", () => {
	const reordered = new DonutCoordinates(
		new LanguageSphereService().build([
			...languages.slice(0, -1).reverse(),
			...languages.slice(-1),
		]),
	);
	const opened = new SealedIndex(cipher, reordered).open(sealed.seal(SAMPLE));
	expect(entriesOf(opened)).toEqual(entriesOf(SAMPLE));
});

describe("a validly signed file with bad contents is still refused", () => {
	/** Seals any stroke stream with the real key, as a faulty writer could. */
	const forge = (words: number, write: (w: TritWriter) => void) => {
		const w = new TritWriter();
		write(w);
		const nonce = bytes(vectors.nonce);
		const body = packTrits(cipher.encrypt(SHA384, w.toTrits(), nonce));
		const file = new Uint8Array(25 + body.length + 48);
		const view = new DataView(file.buffer);
		file.set([0x53, 0x46, 0x49, 3, 3]);
		view.setUint32(5, words);
		view.setUint32(9, w.length);
		file.set(nonce, 13);
		file.set(body, 25);
		file.set(cipher.tag(SHA384, file.subarray(0, -48)), 25 + body.length);
		return file;
	};
	const language = (w: TritWriter, code: string) => {
		w.write(code.length - 2, 1);
		for (const c of code) w.write(c.charCodeAt(0) - 97, 3);
	};
	const start = (w: TritWriter, characters: number[]) => {
		w.write(0, 4);
		language(w, "en");
		w.write(characters.length - 1, 11);
		for (const cp of characters) w.write(cp, 13);
	};

	test("the helper itself makes a file that opens", () => {
		const file = forge(1, (w) => {
			start(w, [97]);
			w.write(0, 3);
		});
		expect(entriesOf(sealed.open(file))).toEqual([
			{ word: "a", language: "en" },
		]);
	});

	const cases: [string, string, number, (w: TritWriter) => void][] = [
		[
			"unknown language",
			"unknown language",
			1,
			(w) => {
				w.write(0, 4);
				language(w, "xx");
				w.write(0, 11);
				w.write(97, 13);
				w.write(0, 3);
			},
		],
		[
			"language letter past z",
			"bad language code",
			1,
			(w) => {
				w.write(0, 4);
				w.write(0, 1);
				w.write(26, 3);
				w.write(0, 3);
			},
		],
		[
			"language length of 4",
			"bad language code",
			1,
			(w) => {
				w.write(0, 4);
				w.write(2, 1);
			},
		],
		[
			"languages out of order",
			"not in order",
			1,
			(w) => {
				w.write(1, 4);
				language(w, "fr");
				language(w, "en");
			},
		],
		[
			"too many characters",
			"too many characters",
			1,
			(w) => {
				w.write(0, 4);
				language(w, "en");
				w.write(65_536, 11);
			},
		],
		[
			"code point past Unicode",
			"bad character list",
			1,
			(w) => start(w, [0x110000]),
		],
		["repeated character", "bad character list", 1, (w) => start(w, [97, 97])],
		["surrogate", "bad character list", 1, (w) => start(w, [0xd800])],
		[
			"surrogate pair that would join into one character",
			"bad character list",
			1,
			(w) => {
				start(w, [0xd800, 0xdc00]);
				w.write(1, 3);
				w.write(0, 1);
				w.write(1, 1);
			},
		],
		[
			"space",
			"unsupported character",
			1,
			(w) => {
				start(w, [0x20]);
				w.write(0, 3);
			},
		],
		[
			"word of 25 characters",
			"word is too long",
			1,
			(w) => {
				start(w, [97]);
				w.write(24, 3);
			},
		],
		[
			"character number past the list",
			"bad character number",
			1,
			(w) => {
				start(w, [97, 98]);
				w.write(0, 3);
				w.write(2, 1);
			},
		],
		[
			"repeated word",
			"repeats a word",
			2,
			(w) => {
				start(w, [97]);
				w.write(0, 3);
				w.write(0, 3);
			},
		],
		[
			"missing words",
			"ends early",
			2,
			(w) => {
				start(w, [97]);
				w.write(0, 3);
			},
		],
		[
			"strokes left over",
			"left over",
			1,
			(w) => {
				start(w, [97]);
				w.write(0, 3);
				w.write(0, 1);
			},
		],
	];
	test.each(cases)("%s", (_, message, words, write) => {
		expect(() => sealed.open(forge(words, write))).toThrow(message);
	});
});

describe("key file", () => {
	const hex = vectors.key;
	const parse = (text: string | Uint8Array) =>
		parseKeyFile(
			typeof text === "string" ? new TextEncoder().encode(text) : text,
		);

	test.each([hex, hex.toUpperCase(), `${hex}\n`, `${hex}\r\n`])(
		"accepts %j",
		(text) => {
			expect(parse(text)).toEqual(KEY);
		},
	);

	test.each([
		"",
		hex.slice(1),
		`${hex}0`,
		`${hex}\n\n`,
		`${hex}\r`,
		` ${hex}`,
		`0x${hex}`,
		`﻿${hex}`,
		`${hex.slice(0, 63)}g`,
		`${hex.slice(0, 63)}а`, // Cyrillic
		`${hex}\n${" ".repeat(100)}`,
	])("refuses %j", (text) => {
		expect(() => parse(text)).toThrow(ValidationError);
	});

	test("the cipher refuses keys and nonces of the wrong size", () => {
		expect(() => new IndexCipher(KEY.subarray(1))).toThrow(ValidationError);
		const short = new SealedIndex(
			cipher,
			coordinates,
			() => new Uint8Array(11),
		);
		expect(() => short.seal(SAMPLE)).toThrow(ValidationError);
	});
});
