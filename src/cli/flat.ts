import { join } from "node:path";
import { ValidationError } from "../domain/validation.ts";
import { Logger } from "../infra/logger.ts";
import { parseWordListConfig } from "../infra/wordlistConfig.ts";
import {
	DEFAULT_SUITE,
	type SuiteName,
	suiteByName,
} from "../services/flat/CipherSuites.ts";
import {
	cipherFromEnv,
	readSealedBytes,
	writeSealed,
} from "../services/flat/FlatIndexStore.ts";
import { FlatWordIndex, MAX_RESULTS } from "../services/flat/FlatWordIndex.ts";
import { SealedIndexFile } from "../services/flat/SealedIndexFile.ts";
import { tritsToStrokes } from "../services/flat/Trits.ts";
import { parseWordList, verifySha256 } from "../services/WordListParser.ts";

// Usage (the key file comes from FLAT_INDEX_KEY_FILE, never the command line):
//   bun run flat build <out.sfi> [--cipher <suite>]   aes-256-ctr-sha384,
//                                          aes-256-ctr-sha512, aes-256-ctr
//                                          or chacha20: seal the configured
//                                          word list (default
//                                          aes-256-ctr-sha384; search reads
//                                          the cipher from the file)
//   bun run flat search <in.sfi> <word> [limit]
//   bun run flat info <in.sfi>             header + the stored strokes (no key)
const CONFIG_DIR = join(import.meta.dir, "../../config");
const logger = new Logger("cli.flat");
const [mode, a = "", b = "", c] = process.argv.slice(2);
const ms = (t: number) => Math.round((performance.now() - t) * 10) / 10;

async function loadWordList() {
	const config = parseWordListConfig(
		await Bun.file(join(CONFIG_DIR, "wordlist.json")).json(),
	);
	const file = Bun.file(config.filePath);
	if (!(await file.exists())) {
		throw new ValidationError("word list not found in data/");
	}
	const bytes = await file.bytes();
	verifySha256(bytes, config.sha256);
	const { words } = parseWordList(
		new TextDecoder("utf-8", { fatal: true }).decode(bytes),
	);
	return { language: config.language, words, textBytes: bytes.length };
}

try {
	if (mode === "build") {
		let suite: SuiteName = DEFAULT_SUITE;
		if (b !== "" || c !== undefined) {
			if (b !== "--cipher" || c === undefined) {
				throw new ValidationError(
					"usage: flat build <out.sfi> [--cipher <name>]",
				);
			}
			suite = suiteByName(c).name;
		}
		const cipher = await cipherFromEnv(undefined, undefined, suite);
		const { language, words, textBytes } = await loadWordList();
		let t = performance.now();
		const index = FlatWordIndex.build(words);
		const buildMs = ms(t);
		t = performance.now();
		const bytes = await writeSealed(a, index, language, cipher);
		logger.info("sealed index written", {
			cipher: suite,
			words: index.size,
			alphabet: index.alphabet.size,
			wordListBytes: textBytes,
			indexBytes: index.byteSize,
			sealedBytes: bytes,
			buildMs,
			sealMs: ms(t),
		});
	} else if (mode === "search") {
		const limit = c === undefined ? 10 : Number(c);
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_RESULTS) {
			throw new ValidationError(`limit must be an integer in 1-${MAX_RESULTS}`);
		}
		const cipher = await cipherFromEnv();
		const file = await readSealedBytes(a);
		let t = performance.now();
		const { index, cipher: used } = new SealedIndexFile(cipher).open(file);
		const openMs = ms(t);
		t = performance.now();
		const results = index.nearest(b, limit);
		logger.info("search", {
			cipher: used,
			words: index.size,
			openMs,
			searchMs: ms(t),
		});
		for (const r of results) {
			process.stdout.write(
				`${r.cosine.toFixed(4)}  ${((r.angle * 180) / Math.PI).toFixed(2)}°  M=${r.score.m} A=${r.score.a}  ${r.word}\n`,
			);
		}
	} else if (mode === "info") {
		const file = await readSealedBytes(a);
		const info = SealedIndexFile.info(file);
		process.stdout.write(`${JSON.stringify(info)}\n`);
		process.stdout.write(
			`stored strokes: ${tritsToStrokes(SealedIndexFile.surface(file, 60))}…\n`,
		);
	} else {
		throw new ValidationError("usage: flat build|search|info …");
	}
} catch (error) {
	logger.error("flat failed", {
		error: error instanceof Error ? error.message : String(error),
	});
	process.exitCode = 1;
}
