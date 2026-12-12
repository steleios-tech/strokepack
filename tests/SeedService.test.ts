import { describe, expect, mock, test } from "bun:test";
import type { CharEmbedding, Plane } from "../src/domain/types.ts";
import { ValidationError } from "../src/domain/validation.ts";
import { Logger, type LogLevel } from "../src/infra/logger.ts";
import type { LanguageSphereRepository } from "../src/repositories/LanguageSphereRepository.ts";
import { LanguageSphereService } from "../src/services/LanguageSphereService.ts";
import { SeedService } from "../src/services/SeedService.ts";

// A: language, B: language, !: special, +: math, 😀: emoji
const SAMPLE = [0x41, 0x42, 0x21, 0x2b, 0x1f600];

function setup(existing: string[]) {
	const lines: string[] = [];
	const logger = new Logger("test", "corr-1", "debug", {
		write: (line: string, _l: LogLevel) => lines.push(line),
	});
	const written: { planeId: number; codePoints: number[] }[] = [];
	const repo = {
		listPlaneCodes: mock(async () => existing),
		upsertPlanes: mock(
			async (planes: readonly Plane[]) =>
				new Map(planes.map((p, i) => [p.code, i + 1])),
		),
		upsertCharacters: mock(
			async (planeId: number, chars: readonly CharEmbedding[]) => {
				written.push({ planeId, codePoints: chars.map((c) => c.codePoint) });
				return chars.length;
			},
		),
		deletePlanes: mock(async (codes: readonly string[]) => codes.length),
	} satisfies LanguageSphereRepository;
	const service = new SeedService(
		repo,
		logger,
		new LanguageSphereService(),
		() => SAMPLE,
	);
	return { repo, lines, written, service };
}

const config = [
	{ code: "en", name: "English" },
	{ code: "es", name: "Spanish" },
];
const allCodes = ["en", "es", "special", "emoji", "math"];

describe("SeedService", () => {
	test("letters go to every language plane, the rest to their shared plane", async () => {
		const { service, written } = setup([]);
		// 2 letters x 2 languages + 1 special + 1 emoji + 1 math
		expect(await service.seed(config, { prune: false })).toEqual({
			planes: 5,
			characters: 7,
		});
		const byPlane = Object.fromEntries(
			written.map((w) => [w.planeId, w.codePoints]),
		);
		expect(byPlane).toEqual({
			1: [0x41, 0x42],
			2: [0x41, 0x42],
			3: [0x21],
			4: [0x1f600],
			5: [0x2b],
		});
	});

	test("flushes in batches of batchSize", async () => {
		const { repo, service } = setup([]);
		await service.seed(config, { prune: false, batchSize: 1 });
		expect(repo.upsertCharacters).toHaveBeenCalledTimes(7);
	});

	test.each([0, -1, 1.5, 5001])("rejects batchSize %p", async (batchSize) => {
		const { repo, service } = setup([]);
		await expect(
			service.seed(config, { prune: false, batchSize }),
		).rejects.toThrow(ValidationError);
		expect(repo.upsertPlanes).not.toHaveBeenCalled();
	});

	test("logs structured JSON with correlation id", async () => {
		const { service, lines } = setup([]);
		await service.seed(config, { prune: false });
		const log = JSON.parse(lines.at(-1) ?? "{}");
		expect(log).toMatchObject({
			level: "info",
			module: "test",
			correlationId: "corr-1",
			planes: 5,
		});
		expect(log.timestamp).toMatch(/Z$/);
	});

	test("re-seeding the same planes is allowed", async () => {
		const { repo, service } = setup(allCodes);
		await service.seed(config, { prune: false });
		expect(repo.upsertPlanes).toHaveBeenCalledTimes(1);
	});

	test("fails closed on stale planes without --prune", async () => {
		const { repo, service } = setup([...allCodes, "fr"]);
		await expect(service.seed(config, { prune: false })).rejects.toThrow(
			/--prune/,
		);
		expect(repo.upsertPlanes).not.toHaveBeenCalled();
		expect(repo.deletePlanes).not.toHaveBeenCalled();
	});

	test("prunes stale planes with --prune", async () => {
		const { repo, service } = setup([...allCodes, "fr"]);
		await service.seed(config, { prune: true });
		expect(repo.deletePlanes).toHaveBeenCalledWith(["fr"]);
		expect(repo.upsertPlanes).toHaveBeenCalledTimes(1);
	});

	test("invalid config never touches the database", async () => {
		const { repo, service } = setup([]);
		await expect(
			service.seed([{ code: "EN", name: "x" }], { prune: true }),
		).rejects.toThrow(ValidationError);
		expect(repo.listPlaneCodes).not.toHaveBeenCalled();
	});
});
