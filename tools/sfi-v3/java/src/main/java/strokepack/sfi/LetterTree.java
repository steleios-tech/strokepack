package strokepack.sfi;

import java.util.Arrays;
import java.util.Comparator;

/**
 * Words in letter order. Words that start alike are next to each other, so a
 * shared start is counted once, and one that already has too many mistakes
 * rules out all its words.
 */
final class LetterTree {
    private static final int LONGEST = PlaneTable.MAX_WORD_LENGTH;

    private final char[] positions;
    private final int[] ends;
    private final int[] words;
    /** How many letters each word shares with the one before it. */
    private final byte[] shared;

    /**
     * @param positions every word's letters
     * @param ends where each word ends in {@code positions}
     */
    LetterTree(char[] positions, int[] ends) {
        this.positions = positions;
        this.ends = ends;
        Integer[] order = new Integer[ends.length];
        Arrays.setAll(order, i -> i);
        Comparator<Integer> byLetters =
                (a, b) -> Arrays.compare(positions, start(a), ends[a], positions, start(b), ends[b]);
        Arrays.sort(order, byLetters);
        words = Arrays.stream(order).mapToInt(Integer::intValue).toArray();
        shared = new byte[words.length];
        for (int at = 1; at < words.length; at++) {
            int a = words[at - 1];
            int b = words[at];
            // Two words are never the same, so this is never -1.
            shared[at] = (byte) Arrays.mismatch(
                    positions, start(a), ends[a], positions, start(b), ends[b]);
        }
    }

    private int start(int word) {
        return word == 0 ? 0 : ends[word - 1];
    }

    /** Words found, and the number of mistakes in each. */
    static final class Found {
        int[] words = new int[256];
        int[] mistakes = new int[256];
        int size;

        private void add(int word, int count) {
            if (size == words.length) {
                words = Arrays.copyOf(words, size * 2);
                mistakes = Arrays.copyOf(mistakes, size * 2);
            }
            words[size] = word;
            mistakes[size++] = count;
        }
    }

    /**
     * Every word with at most {@code limit} mistakes.
     *
     * <p>Bit i of each number stands for the query's letter i, so one step
     * handles the whole query (Hyyrö, "A bit-vector algorithm for computing
     * Levenshtein and Damerau edit distances", 2003). Proved exact in
     * formal/Formal/Mistakes.lean.
     *
     * @param masks the query positions that each letter has
     */
    Found within(int[] masks, int queryLength, int limit) {
        Found found = new Found();
        int last = 1 << (queryLength - 1);
        // After each letter of the current word, from 0 letters:
        int[] ups = new int[LONGEST + 1]; // the count rises by 1 from query letter i - 1 to i
        int[] downs = new int[LONGEST + 1]; // it falls by 1
        int[] sames = new int[LONGEST + 1]; // it is the same as one letter back in both words
        int[] equals = new int[LONGEST + 1]; // the last letter's mask
        int[] counts = new int[LONGEST + 1]; // mistakes against the whole query
        ups[0] = -1;
        counts[0] = queryLength;
        int dead = LONGEST + 1; // the letters of a dropped start
        for (int at = 0; at < words.length; at++) {
            int k = shared[at];
            if (k >= dead) {
                continue;
            }
            dead = LONGEST + 1;
            int start = start(words[at]);
            int length = ends[words[at]] - start;
            while (k < length) {
                int up = ups[k];
                int down = downs[k];
                int equal = masks[positions[start + k]];
                int swapped = (~sames[k] & equal) << 1 & equals[k];
                int same = ((equal & up) + up ^ up) | equal | down | swapped;
                int rise = down | ~(same | up);
                int fall = same & up;
                int count = counts[k];
                if ((rise & last) != 0) {
                    count++;
                } else if ((fall & last) != 0) {
                    count--;
                }
                rise = rise << 1 | 1;
                k++;
                ups[k] = fall << 1 | ~(same | rise);
                downs[k] = rise & same;
                sames[k] = same;
                equals[k] = equal;
                counts[k] = count;
                if (!canStay(ups[k], downs[k], k, queryLength, limit)) {
                    dead = k;
                    break;
                }
            }
            if (dead > LONGEST && counts[length] <= limit) {
                found.add(words[at], counts[length]);
            }
        }
        return found;
    }

    /**
     * Whether some start of the query is within {@code limit} mistakes of the
     * {@code k} letters read so far. If none is, no longer word can be either:
     * the least count never falls as letters are added. Only starts of about
     * {@code k} letters can qualify.
     */
    private static boolean canStay(int up, int down, int k, int queryLength, int limit) {
        if (k <= limit) {
            return true; // against no letters at all
        }
        int at = k - limit;
        if (at > queryLength) {
            return false;
        }
        int below = (1 << at) - 1; // at is at most 24
        int count = k + Integer.bitCount(up & below) - Integer.bitCount(down & below);
        int end = Math.min(queryLength, k + limit);
        for (; count > limit; at++) {
            if (at == end) {
                return false;
            }
            count += (up >>> at & 1) - (down >>> at & 1);
        }
        return true;
    }

    /** A mistake, in units that leave room for 24 wrong letters below it. */
    private static final int MISTAKE = 32;

    /**
     * The fewest wrong letters among all the ways to explain a word with the
     * fewest mistakes: people drop, double and swap letters more often than
     * they replace them.
     */
    int wrongLetters(int[] masks, int queryLength, int word) {
        int[] before = new int[queryLength + 1];
        int[] previous = new int[queryLength + 1];
        int[] row = new int[queryLength + 1];
        Arrays.setAll(previous, i -> i * MISTAKE);
        int last = 0;
        for (int at = start(word); at < ends[word]; at++) {
            int equal = masks[positions[at]];
            row[0] = previous[0] + MISTAKE;
            for (int i = 1; i <= queryLength; i++) {
                int bit = 1 << (i - 1);
                int across = previous[i - 1] + ((equal & bit) == 0 ? MISTAKE + 1 : 0);
                int best = Math.min(across, Math.min(previous[i], row[i - 1]) + MISTAKE);
                if (i > 1 && (equal & bit >> 1) != 0 && (last & bit) != 0) { // last starts as 0
                    best = Math.min(best, before[i - 2] + MISTAKE);
                }
                row[i] = best;
            }
            int[] free = before;
            before = previous;
            previous = row;
            row = free;
            last = equal;
        }
        return previous[queryLength] % MISTAKE;
    }
}
