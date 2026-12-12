import { describe, expect, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { PathFinder } from "../src/services/PathFinder.ts";
import { WordEmbeddingService } from "../src/services/WordEmbeddingService.ts";
import { WordGraph } from "../src/services/WordGraph.ts";

const planes = new LanguageSphereService().build([
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
]);
const DICT = [
	"dog",
	"cog",
	"cot",
	"cat",
	"dot",
	"bat",
	"bot",
	"dat",
	"dag",
	"do",
	"dogs",
	"cats",
	"at",
	"a",
	"zebra",
	"zebras",
];
const graphFor = (words: string[], lang = "en") =>
	new WordGraph(words, new WordEmbeddingService(planes, lang));
const graph = graphFor(DICT);
const finder = new PathFinder(graph);

/** Reference: Floyd-Warshall shortest path lengths over the same edges. */
function allPairs(g: WordGraph, words: string[]): number[][] {
	const n = words.length;
	const d = words.map((_, i) =>
		words.map((_, j) => (i === j ? 0 : Number.POSITIVE_INFINITY)),
	);
	words.forEach((w, i) => {
		for (const nb of g.neighbors(w)) {
			const j = words.indexOf(nb);
			(d[i] as number[])[j] = g.angle(w, nb);
		}
	});
	for (let k = 0; k < n; k++)
		for (let i = 0; i < n; i++)
			for (let j = 0; j < n; j++) {
				const via = (d[i]?.[k] ?? Infinity) + (d[k]?.[j] ?? Infinity);
				if (via < (d[i]?.[j] ?? Infinity)) (d[i] as number[])[j] = via;
			}
	return d;
}

describe("WordGraph", () => {
	test("neighbors are dictionary words one edit away", () => {
		expect(graph.neighbors("dog")).toEqual(["cog", "dag", "do", "dogs", "dot"]);
		expect(graph.neighbors("a")).toEqual(["at"]);
	});

	test("angle is 0 to itself, symmetric, and in [0, pi]", () => {
		expect(graph.angle("dog", "dog")).toBe(0);
		expect(graph.angle("dog", "cat")).toBeCloseTo(
			graph.angle("cat", "dog"),
			12,
		);
		for (const a of DICT)
			for (const b of DICT) {
				const t = graph.angle(a, b);
				expect(t).toBeGreaterThanOrEqual(0);
				expect(t).toBeLessThanOrEqual(Math.PI);
			}
	});

	test("angle obeys the triangle inequality (so A* is admissible)", () => {
		for (const a of DICT)
			for (const b of DICT)
				for (const c of DICT) {
					expect(graph.angle(a, c)).toBeLessThanOrEqual(
						graph.angle(a, b) + graph.angle(b, c) + 1e-12,
					);
				}
	});

	test("letter-only angles are the same on every language plane", () => {
		const es = graphFor(DICT, "es");
		expect(es.angle("dog", "cat")).toBeCloseTo(graph.angle("dog", "cat"), 12);
	});

	test("rejects unknown words, invalid words and an empty dictionary", () => {
		expect(() => graph.neighbors("horse")).toThrow(ValidationError);
		expect(() => graphFor([])).toThrow(ValidationError);
		expect(() => graphFor(["two words"])).toThrow(ValidationError);
	});
});

describe("PathFinder.find", () => {
	test("finds dog -> cat through real words", () => {
		const r = finder.find("dog", "cat");
		expect(r.path[0]).toBe("dog");
		expect(r.path.at(-1)).toBe("cat");
		r.steps.forEach((s) => {
			expect(graph.neighbors(s.from)).toContain(s.to);
		});
		expect(r.totalAngle).toBeGreaterThanOrEqual(r.directAngle);
	});

	test("matches brute-force shortest paths for every connected pair", () => {
		const d = allPairs(graph, DICT);
		DICT.forEach((a, i) => {
			DICT.forEach((b, j) => {
				const best = d[i]?.[j] ?? Infinity;
				if (best === Infinity) {
					expect(() => finder.find(a, b)).toThrow(/not reachable/);
				} else {
					expect(finder.find(a, b).totalAngle).toBeCloseTo(best, 10);
				}
			});
		});
	});

	test("same word is a zero-length path", () => {
		const r = finder.find("dog", "dog");
		expect(r.path).toEqual(["dog"]);
		expect(r.totalAngle).toBe(0);
	});

	test("unreachable words fail with a clear error", () => {
		expect(() => finder.find("dog", "zebra")).toThrow(/not reachable/);
	});

	test("expansion limit fails closed", () => {
		expect(() => finder.find("dog", "cats", 1)).toThrow(/within 1 expansions/);
	});

	test.each([0, -1, 1.5, 2_000_001])("rejects maxExpansions %p", (m) => {
		expect(() => finder.find("dog", "cat", m)).toThrow(ValidationError);
	});

	test("rejects words not in the dictionary", () => {
		expect(() => finder.find("dog", "horse")).toThrow(/not in the dictionary/);
		expect(() => finder.find("", "dog")).toThrow(ValidationError);
	});
});

describe("PathFinder.nearest", () => {
	test("returns neighbors sorted by angle", () => {
		const n = finder.nearest("dog", 10);
		expect(n.map((x) => x.word).sort()).toEqual(graph.neighbors("dog"));
		for (let i = 1; i < n.length; i++) {
			expect(n[i]?.angle).toBeGreaterThanOrEqual(n[i - 1]?.angle ?? 0);
		}
	});

	test("respects the limit", () => {
		expect(finder.nearest("dog", 2)).toHaveLength(2);
	});

	test.each([0, 1001, 2.5])("rejects limit %p", (limit) => {
		expect(() => finder.nearest("dog", limit)).toThrow(ValidationError);
	});
});
