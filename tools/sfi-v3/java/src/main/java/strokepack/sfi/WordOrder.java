package strokepack.sfi;

import java.util.Arrays;

/**
 * The order a builder stores words in (docs/index-format.md, "Word order").
 * Similar words sit together, so a search can skip more blocks.
 */
final class WordOrder {
    /** Leading characters that place a word; its length is one coordinate more. */
    static final int CHARACTERS = 5;
    private static final int BITS = 8;
    /** Coordinates the characters are spread over. */
    private static final int STEPS = 16;

    private WordOrder() {}

    /**
     * A coordinate from 1 to 16 for each letter, by its character's place among
     * all characters used, in code point order.
     *
     * @param codePoints the character of each letter; two letters may share one
     * @param uses how often each letter is used
     */
    static int[] coordinates(int[] codePoints, long[] uses) {
        Integer[] order = new Integer[codePoints.length];
        Arrays.setAll(order, i -> i);
        Arrays.sort(order, (a, b) -> Integer.compare(codePoints[a], codePoints[b]));
        long total = Arrays.stream(uses).sum();
        int[] steps = new int[codePoints.length];
        long before = 0;
        for (int from = 0; from < order.length; ) {
            int codePoint = codePoints[order[from]];
            long n = 0;
            int to = from;
            for (; to < order.length && codePoints[order[to]] == codePoint; to++) {
                n += uses[order[to]];
            }
            int step = 1 + (int) (STEPS * (2 * before + n) / (2 * total));
            for (; from < to; from++) {
                steps[order[from]] = step;
            }
            before += n;
        }
        return steps;
    }

    /**
     * Position on the Hilbert curve: John Skilling, "Programming the Hilbert
     * curve", AIP Conf. Proc. 707 (2004).
     *
     * @param x the coordinates of the first characters, 0 for missing ones,
     *     then ten times the word's length; changed here
     */
    static long key(int[] x) {
        for (int bit = BITS - 1; bit > 0; bit--) {
            int low = (1 << bit) - 1;
            for (int i = 0; i < x.length; i++) {
                if ((x[i] >> bit & 1) == 1) {
                    x[0] ^= low;
                } else {
                    int t = (x[0] ^ x[i]) & low;
                    x[0] ^= t;
                    x[i] ^= t;
                }
            }
        }
        for (int i = 1; i < x.length; i++) {
            x[i] ^= x[i - 1];
        }
        int turn = 0;
        for (int bit = BITS - 1; bit > 0; bit--) {
            if ((x[x.length - 1] >> bit & 1) == 1) {
                turn ^= (1 << bit) - 1;
            }
        }
        long key = 0;
        for (int bit = BITS - 1; bit >= 0; bit--) {
            for (int v : x) {
                key = key << 1 | ((v ^ turn) >> bit & 1);
            }
        }
        return key;
    }
}
