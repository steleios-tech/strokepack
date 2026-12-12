/**
 * Exact similarity on one language plane, with integers only.
 *
 * Two aligned strokes are equal (cos 0° = 1), 45° apart (one of them '|',
 * cos 45° = √2/2) or 90° apart ('/' vs '\', cos 0). For a query of length q
 * and a word of length w, with M equal and A 45° stroke pairs:
 *
 *     cos = (2M + A·√2) / (26·√(q·w))
 *
 * which is exactly the cosine of the two 936-dimensional vectors stored in
 * pgvector (formal/Formal/Proofs.lean: dot_vec, kernelSum_eq). Ranking uses
 * `atLeast`, the TypeScript twin of Lean's `Score.atLeast` (atLeast_iff,
 * rank_correct): no floating point, so no rounding ties or flips.
 */
export interface Score {
	/** Equal aligned strokes. */
	readonly m: number;
	/** Aligned strokes 45° apart. */
	readonly a: number;
	/** Candidate word length in characters. */
	readonly len: number;
}

/** Decides 0 <= x + y·√2 exactly (Lean: nonnegSqrt2). */
export function nonnegSqrt2(x: number, y: number): boolean {
	if (x >= 0) return y >= 0 || 2 * y * y <= x * x;
	return y > 0 && x * x <= 2 * y * y;
}

/**
 * True when `s` is at least as similar to the query as `t`:
 * (2M₁ + A₁√2)/√len₁ >= (2M₂ + A₂√2)/√len₂. Both sides are >= 0, so they
 * are squared; (2M + A√2)² = (4M² + 2A²) + 4MA·√2.
 * With M, A <= 13·24 and len <= 24 every product stays below 2^53.
 */
export function atLeast(s: Score, t: Score): boolean {
	return nonnegSqrt2(
		(4 * s.m * s.m + 2 * s.a * s.a) * t.len -
			(4 * t.m * t.m + 2 * t.a * t.a) * s.len,
		4 * s.m * s.a * t.len - 4 * t.m * t.a * s.len,
	);
}

/** Sort order, most similar first: -1, 0 (exactly equal) or 1. */
export function compareScores(s: Score, t: Score): number {
	const st = atLeast(s, t);
	const ts = atLeast(t, s);
	return st && ts ? 0 : st ? -1 : 1;
}

/** Cosine similarity as a float, for display only (never for ranking). */
export function cosine(s: Score, queryLen: number): number {
	return (2 * s.m + s.a * Math.SQRT2) / (26 * Math.sqrt(queryLen * s.len));
}

/** Great-circle angle in radians, 2·asin(chord/2): stable near 0. */
export function angleOf(s: Score, queryLen: number): number {
	const c = Math.min(1, cosine(s, queryLen));
	return 2 * Math.asin(Math.sqrt(Math.max(0, (1 - c) / 2)));
}
