import { STROKE_COUNT } from "../TernaryStrokeEncoder.ts";

/**
 * Similarity of two words after both are rotated onto one plane, with whole
 * numbers only. Turned by an angle Δ, a score is A + B cos Δ; Δ = 0 lines the
 * planes up, so a word's language never changes its score
 * (formal/Formal/Alignment.lean: score_form, aligned_one_iff).
 *
 * Two aligned strokes are then equal (cos 0° = 1), 45° apart ('|' beside a
 * slant, √2/2) or 90° apart ('/' beside '\', 0). A total holds both counts,
 * M equal and A 45° apart, as M * PACK + A, so totals can simply be added.
 */
const PACK = 1024; // above 13 * 24 = 312, the most strokes a word can have

/** The packed stroke counts of one character pair, given as code points. */
export function pairTotal(p: number, q: number): number {
	let total = 0;
	let x = p;
	let y = q;
	for (let i = 0; i < STROKE_COUNT; i++) {
		const a = x % 3; // 0 is '\', 1 is '|', 2 is '/'
		const b = y % 3;
		if (a === b) total += PACK;
		else if (a === 1 || b === 1) total += 1;
		x = (x - a) / 3;
		y = (y - b) / 3;
	}
	return total;
}

function counts(total: number): { m: number; a: number } {
	const a = total % PACK;
	return { m: (total - a) / PACK, a };
}

/** Decides 0 <= x + y * √2 exactly. */
export function nonnegSqrt2(x: number, y: number): boolean {
	if (x >= 0) return y >= 0 || 2 * y * y <= x * x;
	return y > 0 && x * x <= 2 * y * y;
}

/** 2M + A√2, a rounded measure of a total. Never used to rank words. */
export function realValue(total: number): number {
	const { m, a } = counts(total);
	return 2 * m + a * Math.SQRT2;
}

/**
 * Every total one character pair can have (M + A <= 13), worst first. √2 is
 * irrational, so no two are equal.
 */
const PAIR_TOTALS = Array.from({ length: STROKE_COUNT + 1 }, (_, m) =>
	Array.from({ length: STROKE_COUNT + 1 - m }, (_, a) => m * PACK + a),
)
	.flat()
	.sort((p, q) => compareTotals(q, 1, p, 1));
export const PAIR_RANKS = PAIR_TOTALS.length;
const RANK_OF = new Uint8Array(STROKE_COUNT * PACK + STROKE_COUNT + 1);
PAIR_TOTALS.forEach((total, rank) => {
	RANK_OF[total] = rank;
});

/** Where a pair's total comes among all of them: higher is more similar. */
export function pairRank(total: number): number {
	return RANK_OF[total] as number;
}

export function totalOfRank(rank: number): number {
	return PAIR_TOTALS[rank] as number;
}

/**
 * Orders two candidates for one query: negative when the first is more
 * similar, 0 for a tie. There is no rounding
 * (formal/Formal/Alignment.lean: compare_exact).
 */
export function compareTotals(
	totalA: number,
	lenA: number,
	totalB: number,
	lenB: number,
): number {
	const p = counts(totalA);
	const q = counts(totalB);
	// (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
	const x =
		(4 * p.m * p.m + 2 * p.a * p.a) * lenB -
		(4 * q.m * q.m + 2 * q.a * q.a) * lenA;
	const y = 4 * p.m * p.a * lenB - 4 * q.m * q.a * lenA;
	if (!nonnegSqrt2(x, y)) return 1;
	return nonnegSqrt2(-x, -y) ? 0 : -1;
}

/** For display only, never for ranking. */
export function cosineOf(total: number, len: number, queryLen: number): number {
	const { m, a } = counts(total);
	return (m + a * Math.SQRT1_2) / (STROKE_COUNT * Math.sqrt(len * queryLen));
}
