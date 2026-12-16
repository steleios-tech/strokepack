import { expect, test } from "bun:test";
import { IndexCipher } from "../src/services/donut/IndexCipher.ts";
import { SealedIndex } from "../src/services/donut/SealedIndex.ts";
import { coordinates } from "./helpers.ts";
import vectors from "./typed-vectors.json";

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const index = new SealedIndex(
	new IndexCipher(bytes(vectors.key)),
	coordinates,
).open(bytes(vectors.hex));

test.each(vectors.queries)("typed $word in $language", (query) => {
	const want = query.ranking.map(([i, mistakes]) => {
		const [word, language] = vectors.entries[i as number] as string[];
		return { word, language, mistakes };
	});
	expect(want).toHaveLength(index.size);
	for (const limit of [1, 2, 7, 50, want.length, want.length + 1]) {
		expect(index.searchTyped(query, limit) as typeof want).toEqual(
			want.slice(0, limit),
		);
	}
});
