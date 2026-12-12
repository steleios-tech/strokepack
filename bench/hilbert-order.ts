/**
 * Does storing the flat word index in Hilbert order make `nearest` faster?
 *
 * For each word list, builds the same index six ways: word order
 * (insertion = the list's own order, shuffled = a seeded random order,
 * hilbert = HilbertOrder) × search (plain linear scan, or block skipping
 * with BlockBounds). Measures build time, bytes held, query latency
 * (median / p95 per limit, after a warm-up), words scored vs skipped, and
 * sealed file size. Every result of every case is checked identical
 * (same words, same order, same scores) to the default index; the script
 * fails if one differs.
 *
 * Word lists: the configured list (config/wordlist.json, checked against its
 * SHA-256) and a larger synthetic list made from it by changing letters.
 * Nothing secret is written: sealing uses a throwaway random key.
 * Writes bench/results/hilbert-order.json and docs/hilbert-order.md.
 *
 * Usage: bun run bench/hilbert-order.ts [queries per list, default 200]
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { cpus, release, totalmem } from "node:os";
import { basename, join } from "node:path";
import { Logger } from "../src/infra/logger.ts";
import { parseWordListConfig } from "../src/infra/wordlistConfig.ts";
import {
	DEFAULT_BLOCK_SIZE,
	FlatWordIndex,
	type Match,
	type WordOrder,
} from "../src/services/flat/FlatWordIndex.ts";
import { SealedIndexFile } from "../src/services/flat/SealedIndexFile.ts";
import { SurfaceCipher } from "../src/services/flat/SurfaceCipher.ts";
import { parseWordList, verifySha256 } from "../src/services/WordListParser.ts";

const queriesArg = process.argv[2] ?? "200";
if (!/^[0-9]+$/.test(queriesArg) || +queriesArg < 10 || +queriesArg > 5000) {
	throw new Error("usage: bun run bench/hilbert-order.ts [queries 10-5000]");
}
const QUERIES = Number(queriesArg);
const LIMITS = [1, 10, 1000] as const;
const WARMUP = 10;
const BUILD_RUNS = 3;
const logger = new Logger("bench.hilbert-order");
const repo = join(import.meta.dir, "..");

/** Seeded generator (mulberry32): the same lists and queries every run. */
function rng(seed: number): () => number {
	let s = seed >>> 0;
	return () => {
		s = (s + 0x6d2b79f5) >>> 0;
		let t = s;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function shuffled<T>(xs: readonly T[], seed: number): T[] {
	const r = rng(seed);
	const out = [...xs];
	for (let i = out.length - 1; i > 0; i--) {
		const j = Math.floor(r() * (i + 1));
		[out[i], out[j]] = [out[j] as T, out[i] as T];
	}
	return out;
}

/** Real words with 1-2 letters changed or one appended: realistic, larger. */
function synthetic(words: readonly string[], copies: number): string[] {
	const r = rng(99);
	const letters = "abcdefghijklmnopqrstuvwxyz";
	const pick = () => letters[Math.floor(r() * 26)] as string;
	const out = new Set(words);
	for (let c = 0; c < copies; c++) {
		for (const w of words) {
			const chars = [...w];
			const edits = 1 + Math.floor(r() * 2);
			for (let e = 0; e < edits; e++) {
				if (r() < 0.3 && chars.length < 24) chars.push(pick());
				else chars[Math.floor(r() * chars.length)] = pick();
			}
			out.add(chars.join(""));
		}
	}
	return [...out];
}

const percentile = (xs: number[], p: number): number => {
	const s = [...xs].sort((a, b) => a - b);
	return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] as number;
};
const round = (x: number, d = 3) => Math.round(x * 10 ** d) / 10 ** d;

interface Case {
	readonly name: string;
	readonly order: WordOrder | "shuffled";
	readonly blockSize: number;
}
const CASES: Case[] = [
	{
		name: "insertion, linear scan (default)",
		order: "insertion",
		blockSize: 0,
	},
	{
		name: "insertion + blocks",
		order: "insertion",
		blockSize: DEFAULT_BLOCK_SIZE,
	},
	{ name: "shuffled, linear scan", order: "shuffled", blockSize: 0 },
	{
		name: "shuffled + blocks",
		order: "shuffled",
		blockSize: DEFAULT_BLOCK_SIZE,
	},
	{ name: "hilbert, linear scan", order: "hilbert", blockSize: 0 },
	{ name: "hilbert + blocks", order: "hilbert", blockSize: DEFAULT_BLOCK_SIZE },
];

interface LimitResult {
	readonly limit: number;
	readonly medianMs: number;
	readonly p95Ms: number;
	readonly meanScoredPct: number;
	readonly meanSkippedPct: number;
}
interface CaseResult {
	readonly name: string;
	readonly order: string;
	readonly blockSize: number;
	readonly buildMs: number;
	readonly wordBytes: number;
	readonly blockBytes: number;
	readonly sealedBytes: number;
	readonly gzipWordBytes: number;
	readonly limits: LimitResult[];
	readonly identical: boolean;
}

const sealer = new SealedIndexFile(
	new SurfaceCipher(crypto.getRandomValues(new Uint8Array(32))),
);

/** The positions of every word, back to back: what ordering could compress. */
function plainPositions(ix: FlatWordIndex): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(ix.charBytes + ix.size);
	let at = 0;
	for (let i = 0; i < ix.size; i++) {
		const p = ix.positions(i);
		out[at++] = p.length;
		out.set(p, at);
		at += p.length;
	}
	return out;
}

function runList(label: string, words: string[]) {
	const r = rng(label.length * 7919);
	const queries = Array.from(
		{ length: QUERIES },
		() => words[Math.floor(r() * words.length)] as string,
	);
	const shuffledWords = shuffled(words, 1234);
	const baseline = FlatWordIndex.build(words);
	const want = new Map<string, Match[]>();
	const key = (q: string, k: number) => `${k}:${q}`;
	logger.info("baseline answers", { list: label, words: words.length });
	for (const q of queries)
		for (const k of LIMITS) want.set(key(q, k), baseline.nearest(q, k));

	// Build every case first (median of BUILD_RUNS builds each).
	const built = CASES.map((c) => {
		const input = c.order === "shuffled" ? shuffledWords : words;
		const order: WordOrder = c.order === "hilbert" ? "hilbert" : "insertion";
		const builds: number[] = [];
		let ix = baseline;
		for (let run = 0; run < BUILD_RUNS; run++) {
			Bun.gc(true);
			const t = performance.now();
			ix = FlatWordIndex.build(input, { order, blockSize: c.blockSize });
			builds.push(performance.now() - t);
		}
		return {
			c,
			ix,
			buildMs: percentile(builds, 50),
			limits: [] as LimitResult[],
			identical: true,
		};
	});
	// Time queries round-robin: each query runs on every case in turn, so
	// machine noise (other processes, GC, CPU clock) hits all cases alike.
	for (const k of LIMITS) {
		for (const b of built)
			for (const q of queries.slice(0, WARMUP)) b.ix.search(q, k);
		const ms = built.map(() => [] as number[]);
		const scored = built.map(() => 0);
		const skipped = built.map(() => 0);
		for (const q of queries) {
			const expected = want.get(key(q, k));
			built.forEach((b, n) => {
				const t = performance.now();
				const res = b.ix.search(q, k);
				(ms[n] as number[]).push(performance.now() - t);
				scored[n] = (scored[n] as number) + res.scored;
				skipped[n] = (skipped[n] as number) + res.skipped;
				if (!Bun.deepEquals(res.matches, expected, true)) b.identical = false;
			});
		}
		built.forEach((b, n) => {
			const total = queries.length * b.ix.size;
			b.limits.push({
				limit: k,
				medianMs: round(percentile(ms[n] as number[], 50)),
				p95Ms: round(percentile(ms[n] as number[], 95)),
				meanScoredPct: round((100 * (scored[n] as number)) / total, 2),
				meanSkippedPct: round((100 * (skipped[n] as number)) / total, 2),
			});
		});
	}
	const results: CaseResult[] = built.map(
		({ c, ix, buildMs, limits, identical }) => {
			const result: CaseResult = {
				name: c.name,
				order: c.order,
				blockSize: c.blockSize,
				buildMs: round(buildMs, 1),
				wordBytes: ix.byteSize,
				blockBytes: ix.blockBytes,
				sealedBytes: sealer.seal(ix, "en").length,
				gzipWordBytes: Bun.gzipSync(plainPositions(ix), { level: 9 }).length,
				limits,
				identical,
			};
			logger.info("case done", { list: label, ...result });
			if (!identical) throw new Error(`${label} / ${c.name}: results differ`);
			return result;
		},
	);
	return { list: label, words: words.length, queries: QUERIES, cases: results };
}

const config = parseWordListConfig(
	await Bun.file(join(repo, "config", "wordlist.json")).json(),
);
const bytes = await Bun.file(config.filePath).bytes();
verifySha256(bytes, config.sha256);
const { words: real } = parseWordList(new TextDecoder().decode(bytes));

const lists = [
	runList(`${basename(config.filePath)} (real)`, real),
	runList(
		"synthetic (real words with 1-2 letters changed)",
		synthetic(real, 3),
	),
];

// ── write results ────────────────────────────────────────────────────────
const cpu = cpus()[0]?.model.trim() ?? "unknown CPU";
const machine = `${cpu}, ${cpus().length} logical cores, ${round(totalmem() / 2 ** 30, 1)} GiB RAM, ${process.platform} ${release()}, Bun ${Bun.version}`;
const date = new Date().toISOString().slice(0, 10);
const outDir = join(import.meta.dir, "results");
mkdirSync(outDir, { recursive: true });
writeFileSync(
	join(outDir, "hilbert-order.json"),
	`${JSON.stringify({ date, machine, limits: LIMITS, blockSize: DEFAULT_BLOCK_SIZE, lists }, null, "\t")}\n`,
);

const mib = (n: number) => `${round(n / 2 ** 20, 2)} MiB`;
const pad = (rows: string[][]): string => {
	const w =
		rows[0]?.map((_, i) => Math.max(...rows.map((r) => (r[i] ?? "").length))) ??
		[];
	const line = (r: string[]) =>
		`| ${r.map((c, i) => c.padEnd(w[i] as number)).join(" | ")} |`;
	return [
		line(rows[0] as string[]),
		`| ${w.map((n) => "-".repeat(n)).join(" | ")} |`,
		...rows.slice(1).map(line),
	].join("\n");
};

const sections = lists.map((l) => {
	const base = l.cases[0] as CaseResult;
	const latency = pad([
		[
			"Case",
			...LIMITS.flatMap((k) => [
				`k=${k} median`,
				`k=${k} p95`,
				`k=${k} skipped`,
			]),
		],
		...l.cases.map((c) => [
			c.name,
			...c.limits.flatMap((x) => [
				`${x.medianMs} ms`,
				`${x.p95Ms} ms`,
				`${x.meanSkippedPct}%`,
			]),
		]),
	]);
	const speedup = (c: CaseResult, k: number) => {
		const b = base.limits.find((x) => x.limit === k)?.medianMs ?? 0;
		const v = c.limits.find((x) => x.limit === k)?.medianMs ?? 1;
		return `${round(b / v, 2)}×`;
	};
	const sizes = pad([
		[
			"Case",
			"Build",
			"Words held",
			"Block bounds",
			"Sealed file",
			"gzip of positions",
			"Speed-up k=1 / 10 / 1000",
		],
		...l.cases.map((c) => [
			c.name,
			`${c.buildMs} ms`,
			mib(c.wordBytes),
			c.blockBytes ? mib(c.blockBytes) : "-",
			mib(c.sealedBytes),
			mib(c.gzipWordBytes),
			LIMITS.map((k) => speedup(c, k)).join(" / "),
		]),
	]);
	return `## ${l.list}: ${l.words.toLocaleString("en")} words, ${l.queries} queries\n\n### Query latency and work skipped\n\n${latency}\n\n### Build, memory, size\n\n${sizes}\n`;
});

const md = `# Hilbert order for the flat word index: measured

Generated by \`bun run bench/hilbert-order.ts ${QUERIES}\` on ${date}.
Machine: ${machine}.

## What was tried

\`FlatWordIndex.nearest\` scores every word (an exact linear scan). Two
independent changes were measured:

- **Order** (\`FlatWordIndex.build(words, { order: "hilbert" })\`): words are
  stored sorted along a Hilbert curve through a 6-number point per word (its
  first 5 characters' alphabet positions, which follow stroke order, and its
  length), so words that score alike sit side by side.
- **Blocks** (\`blockSize\`, default ${DEFAULT_BLOCK_SIZE} with Hilbert order): every
  ${DEFAULT_BLOCK_SIZE} consecutive words form a block that remembers which letters
  occur at each position and which lengths occur. For a query this gives an
  exact upper bound on the best score any word in the block can reach.
  Blocks are visited best bound first; once the top k is full, a block whose
  bound is strictly worse than the k-th best is skipped without scoring.

The bound is provably sound (see \`src/services/flat/BlockBounds.ts\`), and
every answer of every case below was checked identical to the default
index: same words, same order, same scores. Ordering never changes results.

"Skipped" is the share of words never scored, averaged over queries.
Queries are words drawn from the list. Latency is per query, after
${WARMUP} warm-up queries per case; queries run round-robin over the cases so
machine noise hits every case alike. Build is the median of ${BUILD_RUNS} builds.

${sections.join("\n")}
## Reading the numbers

- **Order alone does not speed up the linear scan.** It does the same work
  in a different order. One real cost shows at k=1000: in Hilbert order
  without blocks, similar words arrive in runs, so the top-k heap is
  replaced more often and the scan gets slower. Use Hilbert order with
  blocks, not alone.
- **Blocks need clustering to pay off.** With a random (shuffled) order,
  each block holds almost every letter at every position, so the bounds are
  loose and almost nothing is skipped; computing the bounds then makes the
  search slower than the plain scan. The real list is already alphabetical,
  which clusters by first letters, so blocks help it somewhat; Hilbert order
  clusters on all leading positions and the length at once and skips the
  most.
- **Cost:** Hilbert order adds a sort to the build, and the block bounds
  take extra memory (shown above), rebuilt from the word order when a sealed
  file is opened (\`index.withBlocks(n)\`); the sealed file format is
  unchanged.
- **Sealed size does not change** with order: the file stores the same
  words with the same lengths and is encrypted, so it cannot be compressed.
  The "gzip of positions" column shows what ordering would give if the
  plain positions were compressed (not part of the format).
`;
writeFileSync(join(repo, "docs", "hilbert-order.md"), md);
logger.info("wrote results", {
	json: "bench/results/hilbert-order.json",
	doc: "docs/hilbert-order.md",
});
