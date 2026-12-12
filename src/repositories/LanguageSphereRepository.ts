import type { SQL } from "bun";
import type { CharEmbedding, Plane } from "../domain/types.ts";
import { toPgVector } from "../services/SphereGeometry.ts";

export interface LanguageSphereRepository {
	listPlaneCodes(): Promise<string[]>;
	/** Upserts all planes in one transaction; returns plane code -> id. */
	upsertPlanes(planes: readonly Plane[]): Promise<Map<string, number>>;
	/** Upserts one batch of characters on a plane; returns rows written. */
	upsertCharacters(
		planeId: number,
		characters: readonly CharEmbedding[],
	): Promise<number>;
	/** Deletes planes (and, by cascade, their characters and words). */
	deletePlanes(codes: readonly string[]): Promise<number>;
}

export class PgLanguageSphereRepository implements LanguageSphereRepository {
	constructor(private readonly sql: SQL) {}

	async listPlaneCodes(): Promise<string[]> {
		const rows: { code: string }[] = await this
			.sql`SELECT code FROM language ORDER BY code`;
		return rows.map((row) => row.code);
	}

	async upsertPlanes(planes: readonly Plane[]): Promise<Map<string, number>> {
		return this.sql.begin(async (tx) => {
			const ids = new Map<string, number>();
			for (const plane of planes) {
				const [row]: { id: number }[] = await tx`
					INSERT INTO language (code, name, kind, plane_angle, normal)
					VALUES (${plane.code}, ${plane.name}, ${plane.kind}, ${plane.planeAngle},
					        ${toPgVector(plane.normal)}::vector)
					ON CONFLICT (code) DO UPDATE
						SET name = EXCLUDED.name,
						    kind = EXCLUDED.kind,
						    plane_angle = EXCLUDED.plane_angle,
						    normal = EXCLUDED.normal,
						    updated_at = now()
					RETURNING id`;
				if (!row) {
					throw new Error(`failed to upsert plane ${plane.code}`);
				}
				ids.set(plane.code, row.id);
			}
			return ids;
		});
	}

	async upsertCharacters(
		planeId: number,
		characters: readonly CharEmbedding[],
	): Promise<number> {
		if (characters.length === 0) return 0;
		// One JSON parameter per batch: fully parameterized, one round trip.
		const payload = JSON.stringify(
			characters.map((c) => ({
				cp: c.codePoint,
				ch: c.char,
				t: c.ternary,
				s: c.strokes,
				v: toPgVector(c.embedding),
			})),
		);
		const result = await this.sql`
			INSERT INTO char_embedding (language_id, code_point, ch, ternary, strokes, embedding)
			SELECT ${planeId}, (x->>'cp')::integer, x->>'ch', x->>'t', x->>'s', (x->>'v')::vector
			FROM jsonb_array_elements(${payload}::jsonb) AS x
			ON CONFLICT (language_id, code_point) DO UPDATE
				SET ch = EXCLUDED.ch,
				    ternary = EXCLUDED.ternary,
				    strokes = EXCLUDED.strokes,
				    embedding = EXCLUDED.embedding,
				    updated_at = now()`;
		return result.count;
	}

	async deletePlanes(codes: readonly string[]): Promise<number> {
		if (codes.length === 0) return 0;
		const result = await this
			.sql`DELETE FROM language WHERE code IN ${this.sql([...codes])}`;
		return result.count;
	}
}
