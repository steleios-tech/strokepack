import { describe, expect, mock, test } from "bun:test";
import { ValidationError } from "../src/domain/validation.ts";
import { Logger } from "../src/infra/logger.ts";
import type {
	StoredPlane,
	WordRepository,
} from "../src/repositories/WordRepository.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import type { WordEmbedding } from "../src/services/WordEmbeddingService.ts";
import { WordSeedService } from "../src/services/WordSeedService.ts";

const languageConfig = [
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
];

const seeded: StoredPlane[] = new LanguageSphereService()
	.build([
		{ code: "en", name: "English" },
		{ code: "es", name: "Spanish" },
	])
	.map((p, i) => ({
		id: i === 0 ? 7 : 100 + i,
		code: p.code,
		planeAngle: p.planeAngle,
	}));

function setup(stored: StoredPlane[] = seeded) {
	const logger = new Logger("test", "c", "error", { write: () => {} });
	const repo = {
		listPlanes: mock(async () => stored),
		upsertBatch: mock(
			async (_id: number, words: readonly WordEmbedding[]) => words.length,
		),
		findSimilar: mock(async () => [{ text: "dog", distance: 0 }]),
	} satisfies WordRepository;
	return { repo, service: new WordSeedService(repo, logger) };
}

const base = {
	languageConfig,
	languageCode: "en",
	words: ["cat", "dog", "pig"],
	batchSize: 2,
};

describe("WordSeedService.seed", () => {
	test("embeds and saves all words in batches", async () => {
		const { repo, service } = setup();
		expect(await service.seed(base)).toEqual({ words: 3 });
		expect(repo.upsertBatch).toHaveBeenCalledTimes(2);
		expect(repo.upsertBatch.mock.calls[0]?.[0]).toBe(7);
		expect(repo.upsertBatch.mock.calls[1]?.[1].map((w) => w.text)).toEqual([
			"pig",
		]);
	});

	test("batch size of exactly 5000 is allowed", async () => {
		const { service } = setup();
		expect(await service.seed({ ...base, batchSize: 5000 })).toEqual({
			words: 3,
		});
	});

	test.each([0, -1, 1.5, 5001, Number.NaN])(
		"rejects batchSize %p",
		async (batchSize) => {
			const { repo, service } = setup();
			await expect(service.seed({ ...base, batchSize })).rejects.toThrow(
				ValidationError,
			);
			expect(repo.upsertBatch).not.toHaveBeenCalled();
		},
	);

	test("rejects an empty word list", async () => {
		const { service } = setup();
		await expect(service.seed({ ...base, words: [] })).rejects.toThrow(
			/no words/,
		);
	});

	test("rejects a language missing from the config", async () => {
		const { service } = setup();
		await expect(service.seed({ ...base, languageCode: "fr" })).rejects.toThrow(
			/not in the config/,
		);
	});

	test("fails closed when the language is not seeded", async () => {
		const { repo, service } = setup([]);
		await expect(service.seed(base)).rejects.toThrow(/run bun run seed/);
		expect(repo.upsertBatch).not.toHaveBeenCalled();
	});

	test("fails closed when the database has an extra plane", async () => {
		const { repo, service } = setup([
			...seeded,
			{ id: 999, code: "fr", planeAngle: 3 },
		]);
		await expect(service.seed(base)).rejects.toThrow(/differ from the config/);
		expect(repo.upsertBatch).not.toHaveBeenCalled();
	});

	test("fails closed when the stored plane differs from the config", async () => {
		const shifted = seeded.map((p) =>
			p.code === "math" ? { ...p, planeAngle: p.planeAngle + 0.1 } : p,
		);
		const { repo, service } = setup(shifted);
		await expect(service.seed(base)).rejects.toThrow(/differ from the config/);
		expect(repo.upsertBatch).not.toHaveBeenCalled();
	});

	test("an invalid word stops the seed before that batch is written", async () => {
		const { repo, service } = setup();
		await expect(
			service.seed({ ...base, words: ["cat", "dog", "bad word"] }),
		).rejects.toThrow(ValidationError);
		expect(repo.upsertBatch).toHaveBeenCalledTimes(1);
	});
});

describe("WordSeedService.similar", () => {
	test("embeds the query word and searches its language", async () => {
		const { repo, service } = setup();
		expect(await service.similar(languageConfig, "en", "dog", 5)).toEqual([
			{ text: "dog", distance: 0 },
		]);
		const call = repo.findSimilar.mock.calls[0] as unknown as [
			number,
			number[],
			number,
		];
		expect(call[0]).toBe(7);
		expect(call[1]).toHaveLength(936);
		expect(call[2]).toBe(5);
	});

	test.each([0, 101, 2.5])("rejects limit %p", async (limit) => {
		const { service } = setup();
		await expect(
			service.similar(languageConfig, "en", "dog", limit),
		).rejects.toThrow(ValidationError);
	});

	test("rejects an invalid query word", async () => {
		const { repo, service } = setup();
		await expect(
			service.similar(languageConfig, "en", "two words", 5),
		).rejects.toThrow(ValidationError);
		expect(repo.findSimilar).not.toHaveBeenCalled();
	});
});
