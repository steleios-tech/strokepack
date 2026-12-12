package sfi;

/**
 * Exact integer ranking of spec §6. With M, A at most 13 * 24 and lengths at
 * most 24, every value stays far below 2^53; multiplyExact still guards the
 * squares so an impossible overflow fails loudly instead of silently.
 */
public final class FlatScore {
    private FlatScore() {}

    /** Decides {@code 0 <= x + y·√2} exactly. */
    public static boolean nonnegSqrt2(long x, long y) {
        if (x >= 0) {
            return y >= 0 || Math.multiplyExact(2L, Math.multiplyExact(y, y)) <= Math.multiplyExact(x, x);
        }
        return y > 0 && Math.multiplyExact(x, x) <= Math.multiplyExact(2L, Math.multiplyExact(y, y));
    }

    /** True when (m1, a1, len1) is at least as similar to the query as (m2, a2, len2). */
    public static boolean atLeast(long m1, long a1, long len1, long m2, long a2, long len2) {
        long x = Math.subtractExact(
                Math.multiplyExact(4 * m1 * m1 + 2 * a1 * a1, len2),
                Math.multiplyExact(4 * m2 * m2 + 2 * a2 * a2, len1));
        long y = Math.subtractExact(
                Math.multiplyExact(4 * m1 * a1, len2),
                Math.multiplyExact(4 * m2 * a2, len1));
        return nonnegSqrt2(x, y);
    }

    /** -1 when the first ranks strictly higher, 0 for an exact tie, 1 otherwise. */
    public static int compare(long m1, long a1, long len1, long m2, long a2, long len2) {
        boolean st = atLeast(m1, a1, len1, m2, a2, len2);
        boolean ts = atLeast(m2, a2, len2, m1, a1, len1);
        return st && ts ? 0 : st ? -1 : 1;
    }
}
