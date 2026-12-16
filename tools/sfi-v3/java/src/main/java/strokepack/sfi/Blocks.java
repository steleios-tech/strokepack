package strokepack.sfi;

import java.util.Arrays;

/**
 * Words in runs of 256, with a score per run that none of its words can beat.
 * A search skips a run that cannot reach the results. Skipping never changes
 * them (proved in formal/Formal/DonutBlocks.lean).
 */
final class Blocks {
    static final int SIZE = 256;
    private static final int POSITIONS = PlaneTable.MAX_WORD_LENGTH;

    /** A block's number, and a score at least as good as any of its words'. */
    record Bounded(Score bound, int block) {}

    /** The distinct letters of block b at position k, from starts[b * POSITIONS + k]. */
    private final char[] members;
    private final int[] starts;
    /** Bit L - 1 is set when a word of length L is in the block. */
    private final int[] lengths;

    /**
     * @param positions every word's letters
     * @param ends where each word ends in {@code positions}
     * @param letters how many letters there are
     */
    Blocks(char[] positions, int[] ends, int letters) {
        int count = (ends.length + SIZE - 1) / SIZE;
        char[] found = new char[positions.length];
        starts = new int[count * POSITIONS + 1];
        lengths = new int[count];
        int[] addedTo = new int[letters]; // the last list each letter went into, from 1
        int size = 0;
        for (int b = 0; b < count; b++) {
            int first = b * SIZE;
            int end = Math.min(first + SIZE, ends.length);
            for (int k = 0; k < POSITIONS; k++) {
                int list = b * POSITIONS + k + 1;
                for (int i = first; i < end; i++) {
                    int start = i == 0 ? 0 : ends[i - 1];
                    if (k == 0) {
                        lengths[b] |= 1 << (ends[i] - start - 1);
                    }
                    if (start + k < ends[i] && addedTo[positions[start + k]] != list) {
                        addedTo[positions[start + k]] = list;
                        found[size++] = positions[start + k];
                    }
                }
                starts[list] = size;
            }
        }
        members = Arrays.copyOf(found, size);
    }

    /**
     * Every block, the best bound first.
     *
     * @param rows {@link Score#pair} of each query character with each letter
     */
    Bounded[] bestFirst(int[][] rows) {
        Bounded[] out = new Bounded[lengths.length];
        Arrays.setAll(out, b -> new Bounded(bound(b, rows), b));
        Arrays.sort(out, (a, b) -> a.bound().bestFirst(b.bound())); // stable, so ties keep their order
        return out;
    }

    /**
     * The best pair at each position, as if one word had them all, at the
     * length that scores best.
     */
    private Score bound(int b, int[][] rows) {
        Score bound = null;
        int total = 0;
        for (int k = 0; k < POSITIONS; k++) {
            if (k < rows.length) {
                int list = b * POSITIONS + k;
                int best = 0;
                for (int at = starts[list]; at < starts[list + 1]; at++) {
                    int pair = rows[k][members[at]];
                    if (Score.weight(pair) > Score.weight(best)) {
                        best = pair;
                    }
                }
                total += best;
            }
            if ((lengths[b] >> k & 1) == 1) {
                Score score = Score.of(total, k + 1);
                if (bound == null || score.bestFirst(bound) < 0) {
                    bound = score;
                }
            }
        }
        return bound;
    }
}
