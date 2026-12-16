package strokepack.sfi;

/**
 * Strokes a query and a word have in common, over their lined-up characters.
 *
 * @param equal strokes that are equal
 * @param near strokes that are 45 degrees apart
 * @param length the word's, in characters
 */
record Score(int equal, int near, int length) {
    /** Above 13 * 24, so packed counts can be added. */
    private static final int PACK = 1024;

    /** @param total a sum of {@link #pair} values */
    static Score of(int total, int length) {
        return new Score(total / PACK, total % PACK, length);
    }

    /** The strokes two code points have in common, as equal * PACK + near. */
    static int pair(int p, int q) {
        int total = 0;
        int x = p;
        int y = q;
        for (int i = 0; i < Trits.STROKES; i++) {
            int a = x % 3; // 0 is '\', 1 is '|', 2 is '/'
            int b = y % 3;
            if (a == b) {
                total += PACK;
            } else if (a == 1 || b == 1) {
                total++;
            }
            x /= 3;
            y /= 3;
        }
        return total;
    }

    /**
     * Orders {@link #pair} values exactly as equal + near / sqrt(2) does: with
     * at most 13 strokes, 29/41 is close enough. A test checks all 105.
     */
    static int weight(int pair) {
        return 41 * (pair / PACK) + 29 * (pair % PACK);
    }

    /** Decides 0 <= x + y * sqrt(2) exactly. Values stay below 2^25. */
    static boolean nonnegSqrt2(long x, long y) {
        return x >= 0
                ? y >= 0 || 2 * y * y <= x * x
                : y > 0 && x * x <= 2 * y * y;
    }

    /**
     * Negative when this is the better score, without rounding (proved in
     * formal/Formal/Alignment.lean).
     */
    int bestFirst(Score o) {
        long m = equal;
        long a = near;
        long n = o.equal;
        long b = o.near;
        // (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
        long x = (4 * m * m + 2 * a * a) * o.length - (4 * n * n + 2 * b * b) * length;
        long y = 4 * m * a * o.length - 4 * n * b * length;
        if (!nonnegSqrt2(x, y)) {
            return 1;
        }
        return nonnegSqrt2(-x, -y) ? 0 : -1;
    }

    /** For display only, never for ranking. */
    double cosine(int queryLength) {
        return (equal + near * Math.sqrt(0.5))
                / (Trits.STROKES * Math.sqrt((double) length * queryLength));
    }
}
