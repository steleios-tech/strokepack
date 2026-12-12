import type { Plane } from "../domain/types.ts";
import { ValidationError } from "../domain/validation.ts";
import type { Logger } from "../infra/logger.ts";
import type {
	SimilarWord,
	WordRepository,
} from "../repositories/WordRepository.ts";
import { LanguageSphereService } from "./LanguageSphereService.ts";
import { validateWord, WordEmbeddingService } from "./WordEmbeddingService.ts";

export const MAX_BATCH_SIZE = 5_000;
export const MAX_SIMILAR = 100;
const PLANE_TOLERANCE = 1e-9;

export interface WordSeedRequest {
	readonly languageConfig: unknown;
	readonly languageCode: string;
	readonly words: readonly string[];
	readonly batchSize: number;
}

/** Embeds words written in a seeded language and stores/searches them. */
export class WordSeedService {
	constructor(
		private readonly repository: WordRepository,
		private readonly logger: Logger,
		private readonly sphere = new LanguageSphereService(),
	) {}

	async seed(request: WordSeedRequest): Promise<{ words: number }> {
		const { batchSize, words } = request;
		if (
			!Number.isInteger(batchSize) ||
			batchSize < 1 ||
			batchSize > MAX_BATCH_SIZE
		) {
			throw new ValidationError(
				`batchSize must be an integer in 1-${MAX_BATCH_SIZE}`,
			);
		}
		if (words.length === 0) {
			throw new ValidationError("no words to embed");
		}
		const { planes, languageId } = await this.resolveLanguage(
			request.languageConfig,
			request.languageCode,
		);
		const embedder = new WordEmbeddingService(
			planes,
			request.languageCode,
			this.sphere,
		);

		let saved = 0;
		let nextProgress = 50_000;
		for (let i = 0; i < words.length; i += batchSize) {
			const batch = words.slice(i, i + batchSize).map((w) => embedder.embed(w));
			saved += await this.repository.upsertBatch(languageId, batch);
			if (saved >= nextProgress) {
				this.logger.info("word embedding progress", {
					saved,
					total: words.length,
				});
				nextProgress += 50_000;
			}
		}
		this.logger.info("word embeddings seeded", {
			language: request.languageCode,
			words: saved,
		});
		return { words: saved };
	}

	async similar(
		languageConfig: unknown,
		languageCode: string,
		word: string,
		limit: number,
	): Promise<SimilarWord[]> {
		if (!Number.isInteger(limit) || limit < 1 || limit > MAX_SIMILAR) {
			throw new ValidationError(`limit must be an integer in 1-${MAX_SIMILAR}`);
		}
		const text = validateWord(word);
		const { planes, languageId } = await this.resolveLanguage(
			languageConfig,
			languageCode,
		);
		const { embedding } = new WordEmbeddingService(
			planes,
			languageCode,
			this.sphere,
		).embed(text);
		return this.repository.findSimilar(languageId, embedding, limit);
	}

	/**
	 * Every plane from the config must be seeded at the same angle (and no
	 * others), or stored vectors would not match freshly computed ones.
	 */
	private async resolveLanguage(
		languageConfig: unknown,
		code: string,
	): Promise<{ planes: Plane[]; languageId: number }> {
		const planes = this.sphere.build(languageConfig);
		if (!planes.some((p) => p.code === code && p.kind === "language")) {
			throw new ValidationError(
				`language ${JSON.stringify(code)} is not in the config`,
			);
		}
		const stored = new Map(
			(await this.repository.listPlanes()).map((p) => [p.code, p]),
		);
		const mismatch =
			stored.size !== planes.length ||
			planes.some((p) => {
				const s = stored.get(p.code);
				return !s || Math.abs(s.planeAngle - p.planeAngle) > PLANE_TOLERANCE;
			});
		if (mismatch) {
			throw new ValidationError(
				"seeded planes differ from the config; run bun run seed first",
			);
		}
		const languageId = stored.get(code)?.id;
		if (languageId === undefined) {
			throw new ValidationError(`language ${code} is not seeded`);
		}
		return { planes, languageId };
	}
}
