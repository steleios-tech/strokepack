package sfi;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.PriorityQueue;

/**
 * Words flattened onto one language plane: each word is its characters'
 * positions in a sorted alphabet. Immutable once built.
 */
public final class FlatIndex {
    public static final int MAX_WORD_LENGTH = 24;
    public static final int MAX_RESULTS = 1_000;

    private final int[] alphabet;
    private final byte[][] alphabetDigits;
    /** Alphabet positions (0 - 242) of every word, back to back. */
    private final byte[] chars;
    /** Word i is chars[offsets[i] .. offsets[i + 1]). */
    private final int[] offsets;

    /** Takes ownership of already-validated arrays (see SealedIndex). */
    FlatIndex(int[] alphabet, byte[] chars, int[] offsets) {
        this.alphabet = alphabet;
        this.chars = chars;
        this.offsets = offsets;
        this.alphabetDigits = new byte[alphabet.length][];
        for (int i = 0; i < alphabet.length; i++) {
            alphabetDigits[i] = Trits.strokeDigits(alphabet[i]);
        }
    }

    public int size() {
        return offsets.length - 1;
    }

    /** The alphabet's code points, strictly ascending (a copy). */
    public int[] alphabet() {
        return alphabet.clone();
    }

    public String word(int i) {
        if (i < 0 || i >= size()) {
            throw new IndexOutOfBoundsException("word " + i + " is out of range");
        }
        StringBuilder sb = new StringBuilder();
        for (int k = offsets[i]; k < offsets[i + 1]; k++) {
            sb.appendCodePoint(alphabet[chars[k] & 0xff]);
        }
        return sb.toString();
    }

    public List<String> words() {
        List<String> out = new ArrayList<>(size());
        for (int i = 0; i < size(); i++) {
            out.add(word(i));
        }
        return List.copyOf(out);
    }

    private record Scored(int m, int a, int len, int index) {}

    /**
     * The {@code limit} words most similar to {@code query}, most similar
     * first; exact ties are ordered by code points (a prefix first).
     */
    public List<Match> nearest(String query, int limit) throws SfiException {
        if (limit < 1 || limit > MAX_RESULTS) {
            throw SfiException.argument("limit must be 1-" + MAX_RESULTS);
        }
        int[] q = queryCodePoints(query);
        int size = alphabet.length;
        // rows[k][j] = m * 16 + a of query char k against alphabet char j.
        int[][] rows = new int[q.length][size];
        for (int k = 0; k < q.length; k++) {
            byte[] qd = Trits.strokeDigits(q[k]);
            for (int j = 0; j < size; j++) {
                byte[] ad = alphabetDigits[j];
                int m = 0;
                int a = 0;
                for (int s = 0; s < Trits.STROKES; s++) {
                    if (qd[s] == ad[s]) m++;
                    else if (qd[s] == 1 || ad[s] == 1) a++;
                }
                rows[k][j] = m * 16 + a;
            }
        }
        Comparator<Scored> rank = this::rank;
        PriorityQueue<Scored> worstFirst = new PriorityQueue<>(Math.min(limit, size()) + 1, rank.reversed());
        for (int i = 0; i < size(); i++) {
            int start = offsets[i];
            int len = offsets[i + 1] - start;
            int n = Math.min(len, q.length);
            int m = 0;
            int a = 0;
            for (int k = 0; k < n; k++) {
                int v = rows[k][chars[start + k] & 0xff];
                m += v >> 4;
                a += v & 15;
            }
            Scored s = new Scored(m, a, len, i);
            if (worstFirst.size() < limit) {
                worstFirst.add(s);
            } else if (rank(s, worstFirst.peek()) < 0) {
                worstFirst.poll();
                worstFirst.add(s);
            }
        }
        List<Scored> top = new ArrayList<>(worstFirst);
        top.sort(rank);
        List<Match> out = new ArrayList<>(top.size());
        for (Scored s : top) {
            out.add(new Match(word(s.index()), s.m(), s.a()));
        }
        return List.copyOf(out);
    }

    private static int[] queryCodePoints(String query) throws SfiException {
        String msg = "query must be 1-" + MAX_WORD_LENGTH + " letters, marks or digits";
        // A code point is at most 2 UTF-16 units: reject huge strings before decoding.
        if (query == null || query.isEmpty() || query.length() > 2 * MAX_WORD_LENGTH) {
            throw SfiException.argument(msg);
        }
        int[] q = query.codePoints().toArray();
        if (q.length > MAX_WORD_LENGTH) {
            throw SfiException.argument(msg);
        }
        for (int cp : q) {
            if (!LanguagePlane.contains(cp)) { // lone surrogates are rejected here too
                throw SfiException.argument(msg);
            }
        }
        return q;
    }

    private int rank(Scored x, Scored y) {
        int c = FlatScore.compare(x.m(), x.a(), x.len(), y.m(), y.a(), y.len());
        return c != 0 ? c : compareWords(x.index(), y.index());
    }

    /** Code point order; the alphabet is sorted, so positions compare the same. */
    int compareWords(int i, int j) {
        int a = offsets[i];
        int la = offsets[i + 1] - a;
        int b = offsets[j];
        int lb = offsets[j + 1] - b;
        int n = Math.min(la, lb);
        for (int k = 0; k < n; k++) {
            int d = (chars[a + k] & 0xff) - (chars[b + k] & 0xff);
            if (d != 0) return d < 0 ? -1 : 1;
        }
        return Integer.compare(la, lb);
    }
}
