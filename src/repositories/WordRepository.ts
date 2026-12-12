import type { SQL } from "bun";
import { toPgVector } from "../services/SphereGeometry.ts";
import type { WordEmbedding } from "../services/WordEmbeddingService.ts";

export interface StoredPlane {
	readonly id: number;
	readonly code: string;
	readonly planeAngle: number;
}

export interface SimilarWord {
	readonly text: string;
	readonly distance: number;
}

export interface WordRepository {
	listPlanes(): Promise<StoredPlane[]>;
	/** Upserts a batch in one statement; returns rows written. */
	upsertBatch(
		languageId: number,
		words: readonly WordEmbedding[],
	): Promise<number>;
	findSimilar(
		languageId: number,
		embedding: readonly number[],
		limit: number,
	): Promise<SimilarWord[]>;
}

export class PgWordRepository implements WordRepository {
	constructor(private readonly sql: SQL) {}

	async listPlanes(): Promise<StoredPlane[]> {
		const rows: { id: number; code: string; plane_angle: number }[] = await this
			.sql`
			SELECT id, code, plane_angle FROM language ORDER BY code`;
		return rows.map((r) => ({
			id: r.id,
			code: r.code,
			planeAngle: r.plane_angle,
		}));
	}

	async upsertBatch(
		languageId: number,
		words: readonly WordEmbedding[],
	): Promise<number> {
		if (words.length === 0) return 0;
		// One JSON parameter per batch: fully parameterized, one round trip.
		const payload = JSON.stringify(
			words.map((w) => ({ t: w.text, v: toPgVector(w.embedding) })),
		);
		const result = await this.sql`
			INSERT INTO word (language_id, text, embedding)
			SELECT ${languageId}, x->>'t', (x->>'v')::vector
			FROM jsonb_array_elements(${payload}::jsonb) AS x
			ON CONFLICT (language_id, text) DO UPDATE
				SET embedding = EXCLUDED.embedding,
				    updated_at = now()`;
		return result.count;
	}

	async findSimilar(
		languageId: number,
		embedding: readonly number[],
		limit: number,
	): Promise<SimilarWord[]> {
		return this.sql`
			SELECT text, embedding <=> ${toPgVector(embedding)}::vector AS distance
			FROM word
			WHERE language_id = ${languageId}
			ORDER BY distance
			LIMIT ${limit}`;
	}
}
