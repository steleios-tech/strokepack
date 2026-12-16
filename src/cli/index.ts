import { ValidationError } from "../domain/validation.ts";
import {
	cipherFromEnv,
	readIndexFile,
	readLimited,
	writeIndexFile,
} from "../infra/indexStore.ts";
import { Logger } from "../infra/logger.ts";
import {
	type DonutEntry,
	DonutWordIndex,
} from "../services/donut/DonutWordIndex.ts";
import { SHA384, SHA512, type Suite } from "../services/donut/IndexCipher.ts";
import { SealedIndex } from "../services/donut/SealedIndex.ts";
import { TableCoordinates } from "../services/donut/TableCoordinates.ts";
import { MAX_WORD_LENGTH } from "../services/WordEmbeddingService.ts";

/** The npm package runs this file as `sfi`; here it is `bun run index`. */
const NAME =
	process.env.npm_lifecycle_event === "index" ? "bun run index" : "sfi";

const USAGE = `usage (INDEX_KEY_FILE names the key file):
  ${NAME} build <out.sfi> <words.txt> [language] [--sha512]
                                         one word per line, or word<TAB>language
  ${NAME} search <in.sfi> <word> [language] [limit]
  ${NAME} typed <in.sfi> <word> [language] [limit]
                                         finds mistyped words
  ${NAME} info <in.sfi>                            needs no key`;

/** The same limit as the libraries in tools/sfi-v3/. */
const MAX_WORD_LIST_BYTES = 512 * 1024 * 1024;

const logger = new Logger("cli.index");

const coordinates = new TableCoordinates();

async function readWords(
	path: string,
	language: string,
): Promise<DonutEntry[]> {
	const bytes = await readLimited(path, MAX_WORD_LIST_BYTES, "word list");
	let text: string;
	try {
		text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
	} catch {
		throw new ValidationError("word list is not valid UTF-8");
	}
	const entries: DonutEntry[] = [];
	let tooLong = 0;
	text.split(/\r?\n/).forEach((line, i) => {
		if (line === "") return;
		const [word = "", own = language, ...rest] = line.split("\t");
		if ([...word].length > MAX_WORD_LENGTH) {
			tooLong++;
			return;
		}
		try {
			if (rest.length > 0) throw new ValidationError("too many tabs");
			coordinates.wordAddresses(word, own);
		} catch (error) {
			const reason = error instanceof Error ? error.message : String(error);
			throw new ValidationError(`word list line ${i + 1}: ${reason}`);
		}
		entries.push({ word, language: own });
	});
	if (tooLong > 0) {
		logger.warn("skipped words that are too long", {
			skipped: tooLong,
			longest: MAX_WORD_LENGTH,
		});
	}
	return entries;
}

async function build(
	out: string,
	list: string,
	language: string,
	suite: Suite,
) {
	// The key first: a wrong setup should fail before the slow work.
	const sealed = new SealedIndex(await cipherFromEnv(), coordinates);
	const index = DonutWordIndex.build(
		coordinates,
		await readWords(list, language),
	).hilbertOrdered();
	const bytes = sealed.seal(index, suite);
	await writeIndexFile(out, bytes);
	logger.info("index sealed", {
		file: out,
		suite: suite.name,
		words: index.size,
		bytes: bytes.length,
	});
}

async function search(
	mode: "search" | "typed",
	path: string,
	word: string,
	language = "en",
	limit = "10",
) {
	const sealed = new SealedIndex(await cipherFromEnv(), coordinates);
	const index = sealed.open(await readIndexFile(path));
	const query = { word, language };
	const rows =
		mode === "typed"
			? index
					.searchTyped(query, Number(limit))
					.map((m) => [m.mistakes, m.word, m.language])
			: index
					.search(query, Number(limit))
					.map((m) => [m.cosine.toFixed(4), m.word, m.language]);
	for (const row of rows) process.stdout.write(`${row.join("\t")}\n`);
}

async function info(path: string) {
	const { suite, ...rest } = SealedIndex.info(await readIndexFile(path));
	process.stdout.write(`${JSON.stringify({ suite: suite.name, ...rest })}\n`);
}

const [mode, ...rest] = process.argv.slice(2);
const strong = mode === "build" && rest.at(-1) === "--sha512";
const args = strong ? rest.slice(0, -1) : rest;
const [a = "", b = "", c, d] = args;
try {
	if (mode === "build" && (args.length === 2 || args.length === 3)) {
		await build(a, b, c ?? "en", strong ? SHA512 : SHA384);
	} else if (
		(mode === "search" || mode === "typed") &&
		args.length >= 2 &&
		args.length <= 4
	) {
		await search(mode, a, b, c, d);
	} else if (mode === "info" && args.length === 1) {
		await info(a);
	} else {
		process.stderr.write(`${USAGE}\n`);
		process.exitCode = 2;
	}
} catch (error) {
	logger.error("index command failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
}
