import { expect, test } from "bun:test";
import { IndexCipher } from "../src/services/donut/IndexCipher.ts";
import { SealedIndex } from "../src/services/donut/SealedIndex.ts";
import { planeTable, TABLE_PATHS } from "../tools/sfi-v3/planes.ts";
import { coordinates, planes } from "./helpers.ts";
import vectors from "./search-vectors.json";

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const index = new SealedIndex(
	new IndexCipher(bytes(vectors.key)),
	coordinates,
).open(bytes(vectors.hex));

// If this fails after a Bun update, Unicode has changed. Newly assigned
// characters can be added; moving a character needs a new format version.
test("the plane table in every library is what the code does", async () => {
	const table = planeTable();
	for (const path of TABLE_PATHS) {
		const url = new URL(`../tools/sfi-v3/${path}`, import.meta.url);
		expect(await Bun.file(url).text()).toBe(table);
	}
}, 60_000);

test.each(vectors.entries)(
	"%s in %s is on planes %s",
	(word, language, want) => {
		const codes = coordinates
			.wordAddresses(word as string, language as string)
			.map((a) => planes[Math.floor(a / 0x110000)]?.code);
		expect(codes.join(" ")).toBe(want as string);
	},
);

test.each(vectors.queries)("ranking for $word in $language", (query) => {
	const found = index.search(query, vectors.entries.length);
	expect(found.map((m) => [m.word, m.language])).toEqual(
		query.ranking.map(([i]) => vectors.entries[i as number]?.slice(0, 2) ?? []),
	);
	found.forEach((m, k) => {
		const [, equal = 0, near = 0] = query.ranking[k] ?? [];
		const length = Math.sqrt([...m.word].length * [...query.word].length);
		expect(m.cosine).toBeCloseTo(
			(equal + near * Math.SQRT1_2) / (13 * length),
			12,
		);
	});
});
