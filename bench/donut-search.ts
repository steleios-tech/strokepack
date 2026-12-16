import languages from "../config/languages.json";
import { ValidationError } from "../src/domain/validation.ts";
import { DonutCoordinates } from "../src/services/donut/DonutCoordinates.ts";
import {
	type DonutEntry,
	DonutWordIndex,
} from "../src/services/donut/DonutWordIndex.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";

// Usage: bun run bench <word list, one English word per line>
// Times the index on one plane, then again with some other-plane words added,
// each in the order given and in Hilbert order.
const path = process.argv[2];
if (!path) throw new ValidationError("give the path of a word list");
const words = (await Bun.file(path).text())
	.split(/\r?\n/)
	.filter((w) => w.length >= 1 && w.length <= 24);
const english = words.map((word): DonutEntry => ({ word, language: "en" }));
const others = ["शांति", "мир", "和平", "🚀", "∑", "a+b"].map(
	(word): DonutEntry => ({ word, language: "en" }),
);
const coordinates = new DonutCoordinates(
	new LanguageSphereService().build(languages),
);
const queries = ["cat", "bread", "price", "jerusalem", "quantum", "zebra"];

for (const [name, entries, hilbert] of [
	["one plane", english, false],
	["one plane, Hilbert", english, true],
	["many planes", [...english, ...others], false],
	["many planes, Hilbert", [...english, ...others], true],
] as const) {
	const t0 = performance.now();
	const built = DonutWordIndex.build(coordinates, entries);
	const index = hilbert ? built.hilbertOrdered() : built;
	const buildMs = performance.now() - t0;
	const times = queries
		.flatMap((word) => Array<string>(5).fill(word))
		.map((word) => {
			const t = performance.now();
			index.search({ word, language: "en" }, 10);
			return performance.now() - t;
		})
		.sort((a, b) => a - b);
	const report = {
		index: name,
		words: index.size,
		bytes: index.byteSize,
		buildMs: Math.round(buildMs),
		medianSearchMs: Number(times[times.length >> 1]?.toFixed(1)),
	};
	process.stdout.write(`${JSON.stringify(report)}\n`);
}
