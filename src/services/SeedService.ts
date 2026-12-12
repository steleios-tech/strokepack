import type { CharEmbedding, Plane, SeedResult } from "../domain/types.ts";
import { assignedCodePoints, classify } from "../domain/unicode.ts";
import { ValidationError } from "../domain/validation.ts";
import type { Logger } from "../infra/logger.ts";
import type { LanguageSphereRepository } from "../repositories/LanguageSphereRepository.ts";
import { LanguageSphereService } from "./LanguageSphereService.ts";

export const DEFAULT_BATCH_SIZE = 2_000;
export const MAX_BATCH_SIZE = 5_000;

export interface SeedOptions {
	/** Delete planes in the database that are not in the config. */
	readonly prune: boolean;
	readonly batchSize?: number;
}

/**
 * Syncs the database to the language config: every plane, and on it every
 * assigned Unicode character of its kind. Plane angles depend on how many
 * planes there are, so planes left over from an older config would sit at
 * stale angles: the seed refuses to run (fails closed) unless prune is set.
 */
export class SeedService {
	constructor(
		private readonly repository: LanguageSphereRepository,
		private readonly logger: Logger,
		private readonly sphere = new LanguageSphereService(),
		private readonly codePoints: () => Iterable<number> = assignedCodePoints,
	) {}

	async seed(
		languageConfig: unknown,
		options: SeedOptions,
	): Promise<SeedResult> {
		const batchSize = options.batchSize ?? DEFAULT_BATCH_SIZE;
		if (
			!Number.isInteger(batchSize) ||
			batchSize < 1 ||
			batchSize > MAX_BATCH_SIZE
		) {
			throw new ValidationError(
				`batchSize must be an integer in 1-${MAX_BATCH_SIZE}`,
			);
		}
		const planes = this.sphere.build(languageConfig);
		const wanted = new Set(planes.map((p) => p.code));
		const stale = (await this.repository.listPlaneCodes()).filter(
			(code) => !wanted.has(code),
		);
		if (stale.length > 0 && !options.prune) {
			throw new ValidationError(
				`database has planes not in the config (${stale.join(", ")}); rerun with --prune to delete them`,
			);
		}
		if (stale.length > 0) {
			const deleted = await this.repository.deletePlanes(stale);
			this.logger.info("planes pruned", { codes: stale, deleted });
		}

		const ids = await this.repository.upsertPlanes(planes);
		const pending = new Map<string, CharEmbedding[]>(
			planes.map((p) => [p.code, []]),
		);
		const counts = new Map<string, number>(planes.map((p) => [p.code, 0]));
		const flush = async (plane: Plane) => {
			const batch = pending.get(plane.code) ?? [];
			if (batch.length === 0) return;
			const id = ids.get(plane.code);
			if (id === undefined) {
				throw new Error(`plane ${plane.code} has no id`);
			}
			const written = await this.repository.upsertCharacters(id, batch);
			counts.set(plane.code, (counts.get(plane.code) ?? 0) + written);
			pending.set(plane.code, []);
		};

		// One pass over Unicode: letters go to every language plane, the rest
		// to the one shared plane of their kind.
		for (const cp of this.codePoints()) {
			const kind = classify(cp);
			for (const plane of planes) {
				if (plane.kind !== kind) continue;
				const batch = pending.get(plane.code) ?? [];
				batch.push(this.sphere.embedCharacter(plane, cp));
				pending.set(plane.code, batch);
				if (batch.length >= batchSize) await flush(plane);
			}
		}
		for (const plane of planes) await flush(plane);

		const characters = [...counts.values()].reduce((a, b) => a + b, 0);
		this.logger.info("language sphere seeded", {
			planes: planes.length,
			characters,
			perPlane: Object.fromEntries(counts),
		});
		return { planes: planes.length, characters };
	}
}
