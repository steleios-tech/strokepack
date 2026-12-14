import { join } from "node:path";
import { ValidationError } from "../domain/validation.ts";
import { Logger } from "../infra/logger.ts";
import { parseWordListConfig } from "../infra/wordlistConfig.ts";
import { SUITE_NAMES } from "../services/flat/CipherSuites.ts";
import { FlatWordIndex } from "../services/flat/FlatWordIndex.ts";
import { SealedIndexFile } from "../services/flat/SealedIndexFile.ts";
import { SurfaceCipher } from "../services/flat/SurfaceCipher.ts";
import { LanguageSphereService } from "../services/LanguageSphereService.ts";
import {
	WORD_DIMENSIONS,
	WordEmbeddingService,
} from "../services/WordEmbeddingService.ts";
import { parseWordList, verifySha256 } from "../services/WordListParser.ts";

// Usage: bun run src/cli/flat-bench.ts [sample]
// Compares the flat index with today's 936-number float vectors on the
// configured word list: size, memory, search time and identical results.
// The float baseline uses 64-bit floats and treats scores within 1e-12 as
// ties; exact ties are common, and float rounding would order them at random.
// A throwaway random key is used; nothing is written to disk.
const CONFIG_DIR = join(import.meta.dir, "../../config");
const logger = new Logger("cli.flat-bench");
const sample = Number(process.argv[2] ?? "20000");
if (!Number.isInteger(sample) || sample < 100 || sample > 200_000) {
	throw new ValidationError("sample must be 100-200000");
}
const time = <T>(f: () => T): [T, number] => {
	const t = performance.now();
	const r = f();
	return [r, Math.round((performance.now() - t) * 100) / 100];
};

const config = parseWordListConfig(
	await Bun.file(join(CONFIG_DIR, "wordlist.json")).json(),
);
const bytes = await Bun.file(config.filePath).bytes();
verifySha256(bytes, config.sha256);
const { words } = parseWordList(new TextDecoder().decode(bytes));

const [index, buildMs] = time(() => FlatWordIndex.build(words));
const masterKey = crypto.getRandomValues(new Uint8Array(32));
const perCipher = SUITE_NAMES.map((name) => {
	const sealer = new SealedIndexFile(new SurfaceCipher(masterKey, name));
	const [file, sealMs] = time(() => sealer.seal(index, config.language));
	const [opened, openMs] = time(() => sealer.open(file).index);
	return { name, file, sealMs, openMs, opened };
});
const { file, opened } = perCipher[0] as (typeof perCipher)[0];
const queries = ["cat", "bread", "price", "jerusalem", "quantum", "zebra"];
const searchMs = queries.map((q) => time(() => opened.nearest(q, 10))[1]);

// Float baseline on a sample (all 370k float vectors would not fit in RAM).
const planes = new LanguageSphereService().build(
	await Bun.file(join(CONFIG_DIR, "languages.json")).json(),
);
const embedder = new WordEmbeddingService(planes, config.language);
const sampleWords = words.slice(0, sample);
const [vectors, embedMs] = time(() =>
	sampleWords.map((w) => Float64Array.from(embedder.embed(w).embedding)),
);
const sampleIndex = FlatWordIndex.build(sampleWords);
let same = 0;
const floatMs: number[] = [];
const flatMs: number[] = [];
for (const q of queries) {
	const qv = Float64Array.from(embedder.embed(q).embedding);
	const [floatTop, fms] = time(() => {
		const scored = vectors.map((v, i) => {
			let d = 0;
			for (let k = 0; k < WORD_DIMENSIONS; k++)
				d += (qv[k] as number) * (v[k] as number);
			return { w: sampleWords[i] as string, d };
		});
		// Scores within 1e-12 are the same score (float rounding): text decides.
		scored.sort((a, b) =>
			Math.abs(b.d - a.d) > 1e-12 ? b.d - a.d : a.w < b.w ? -1 : 1,
		);
		return scored.slice(0, 10).map((s) => s.w);
	});
	const [flatTop, xms] = time(() =>
		sampleIndex.nearest(q, 10).map((r) => r.word),
	);
	floatMs.push(fms);
	flatMs.push(xms);
	if (JSON.stringify(floatTop) === JSON.stringify(flatTop)) same++;
}
const avg = (xs: number[]) =>
	Math.round((xs.reduce((a, b) => a + b, 0) / xs.length) * 100) / 100;

logger.info("flat index benchmark", {
	words: index.size,
	alphabet: index.alphabet.size,
	wordListBytes: bytes.length,
	flatIndexBytes: index.byteSize,
	flatCharBytes: index.charBytes,
	sealedFileBytes: file.length,
	// The same words as 936 float32 values each, for comparison.
	float32VectorBytes: index.size * WORD_DIMENSIONS * 4,
	buildMs,
	seal: Object.fromEntries(
		perCipher.map((p) => [p.name, { sealMs: p.sealMs, openMs: p.openMs }]),
	),
	searchMsAll: searchMs,
	sample,
	sampleEmbedMs: embedMs,
	sampleFloatSearchMs: avg(floatMs),
	sampleFlatSearchMs: avg(flatMs),
	sampleTop10Identical: `${same}/${queries.length}`,
	exampleTop5: opened
		.nearest("bread", 5)
		.map((r) => `${r.word} ${r.cosine.toFixed(4)}`),
});
