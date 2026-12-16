package strokepack.sfi;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;

/** A word index. Any number of threads may search it at once. */
public final class WordIndex {
    /** Distinct (plane, character) pairs in one index: positions are 16-bit. */
    static final int MAX_LETTERS = 65_536;
    public static final int MAX_RESULTS = 1_000;

    private record Letter(String plane, int codePoint) {}

    private record Candidate(Score score, int word) {}

    private final Letter[] letters;
    /** Each word's characters, as positions in {@code letters}. */
    private final char[] positions;
    /** Where each word ends in {@code positions}; it starts where the last ended. */
    private final int[] ends;
    private final String[] languages;
    private final Blocks blocks;
    /** Null until the first search that needs it. */
    private volatile LetterTree tree;

    private WordIndex(Builder b) {
        letters = b.known.keySet().toArray(new Letter[0]);
        b.known.forEach((letter, at) -> letters[at] = letter);
        positions = Arrays.copyOf(b.positions, b.used);
        ends = Arrays.copyOf(b.ends, b.words);
        languages = Arrays.copyOf(b.languages, b.words);
        blocks = new Blocks(positions, ends, letters.length);
    }

    /** The words of {@code from}, in another order. */
    private WordIndex(WordIndex from, int[] order) {
        letters = from.letters;
        positions = new char[from.positions.length];
        ends = new int[order.length];
        languages = new String[order.length];
        int used = 0;
        for (int i = 0; i < order.length; i++) {
            int word = order[i];
            System.arraycopy(from.positions, from.start(word), positions, used, from.length(word));
            used += from.length(word);
            ends[i] = used;
            languages[i] = from.languages[word];
        }
        blocks = new Blocks(positions, ends, letters.length);
    }

    /**
     * An index ready to search, or to seal with {@link SealedIndex#seal}. A word
     * given again is kept once. Two entries are the same word if their
     * characters are on the same planes; the first one wins. The words are
     * stored in the order that makes searches fastest.
     */
    public static WordIndex build(Iterable<Entry> entries) throws SfiException {
        Builder builder = new Builder();
        int number = 0;
        for (Entry e : entries) {
            if (e == null || e.word() == null) {
                throw SfiException.invalidArgument("entry " + number + ": word must not be null");
            }
            int[] word = e.word().codePoints().toArray();
            try {
                locate(word, e.language()); // names what is wrong
            } catch (SfiException problem) {
                throw SfiException.invalidArgument("entry " + number + ": " + problem.getMessage());
            }
            number++;
            if (builder.known.size() + word.length > MAX_LETTERS && !builder.fits(word, e.language())) {
                throw SfiException.invalidArgument("an index holds at most 65,536 different characters");
            }
            if (builder.add(word, e.language()) && builder.words > SealedIndex.MAX_WORDS) {
                throw SfiException.invalidArgument("an index holds at most 5,000,000 words");
            }
        }
        if (builder.words == 0) {
            throw SfiException.invalidArgument("an index needs at least one word");
        }
        WordIndex index = builder.build();
        return new WordIndex(index, index.curveOrder());
    }

    /** The words' numbers, similar words side by side. Ties keep their order. */
    private int[] curveOrder() {
        long[] uses = new long[letters.length];
        for (char p : positions) {
            uses[p]++;
        }
        int[] steps = WordOrder.coordinates(characters(), uses);
        long[] keys = new long[ends.length];
        Integer[] order = new Integer[ends.length];
        for (int i = 0; i < ends.length; i++) {
            int[] point = new int[WordOrder.CHARACTERS + 1];
            for (int k = 0; k < Math.min(length(i), WordOrder.CHARACTERS); k++) {
                point[k] = steps[letter(i, k)];
            }
            point[WordOrder.CHARACTERS] = 10 * length(i); // at most 240
            keys[i] = WordOrder.key(point);
            order[i] = i;
        }
        Arrays.sort(order, (a, b) -> Long.compare(keys[a], keys[b])); // stable
        return Arrays.stream(order).mapToInt(Integer::intValue).toArray();
    }

    /** The character of each letter. */
    int[] characters() {
        return Arrays.stream(letters).mapToInt(Letter::codePoint).toArray();
    }

    /** Each word's language. */
    String[] languages() {
        return languages.clone();
    }

    /** The characters of all words together. */
    int letterCount() {
        return positions.length;
    }

    /** The number of characters in word {@code i}. */
    int length(int i) {
        return ends[i] - start(i);
    }

    /** Which letter word {@code i} has at position {@code k}. */
    int letter(int i, int k) {
        return positions[start(i) + k];
    }

    /** Collects words, checking each one. */
    static final class Builder {
        private final PlaneTable table = PlaneTable.shared();
        private final Map<Letter, Character> known = new HashMap<>();
        private final Repeats seen = new Repeats();
        /** The last character met in each of 256 groups, looked up only once. */
        private final int[] recent = new int[256];
        private final PlaneTable.CharInfo[] infos = new PlaneTable.CharInfo[256];
        private final Letter[] recentLetters = new Letter[256];
        private final char[] recentPositions = new char[256];
        private char[] positions = new char[1024];
        private int used;
        private int[] ends = new int[128];
        private String[] languages = new String[128];
        private int words;

        /** Takes a word of 1 to 24 code points; false if it is already there. */
        boolean add(int[] word, String language) throws SfiException {
            if (!table.hasLanguage(language)) {
                throw SfiException.badContents("unknown language");
            }
            PlaneTable.CharInfo[] found = new PlaneTable.CharInfo[word.length];
            for (int i = 0; i < word.length; i++) {
                found[i] = info(word[i]);
            }
            String[] planes = PlaneTable.planes(found, language);
            // At most 5,000,000 words of 24 characters: below 2^27.
            if (used + word.length > positions.length) {
                positions = Arrays.copyOf(positions, positions.length * 2);
            }
            if (words == ends.length) {
                ends = Arrays.copyOf(ends, words * 2);
                languages = Arrays.copyOf(languages, words * 2);
            }
            int start = used;
            for (int i = 0; i < word.length; i++) {
                positions[used++] = position(planes[i], word[i]);
            }
            if (!seen.add(words, positions, start, used, ends)) {
                used = start;
                return false;
            }
            ends[words] = used;
            languages[words++] = language;
            return true;
        }

        /** Whether there is room for a word's new letters. */
        private boolean fits(int[] word, String language) {
            String[] planes = table.planes(word, language);
            Set<Letter> all = new HashSet<>();
            for (int i = 0; i < word.length; i++) {
                Letter letter = new Letter(planes[i], word[i]);
                if (!known.containsKey(letter)) {
                    all.add(letter);
                }
            }
            return known.size() + all.size() <= MAX_LETTERS;
        }

        private PlaneTable.CharInfo info(int codePoint) throws SfiException {
            int group = codePoint & 255;
            if (infos[group] == null || recent[group] != codePoint) {
                PlaneTable.CharInfo info = table.info(codePoint);
                if (info == null) {
                    throw SfiException.badContents("unsupported character");
                }
                recent[group] = codePoint;
                infos[group] = info;
            }
            return infos[group];
        }

        private char position(String plane, int codePoint) throws SfiException {
            int group = codePoint & 255;
            Letter last = recentLetters[group];
            if (last == null || last.codePoint() != codePoint || !last.plane().equals(plane)) {
                Letter letter = new Letter(plane, codePoint);
                recentPositions[group] = position(letter);
                recentLetters[group] = letter;
            }
            return recentPositions[group];
        }

        private char position(Letter letter) throws SfiException {
            Character at = known.get(letter);
            if (at == null) {
                if (known.size() == MAX_LETTERS) {
                    throw SfiException.badContents("too many characters");
                }
                at = (char) known.size();
                known.put(letter, at);
            }
            return at;
        }

        WordIndex build() {
            return new WordIndex(this);
        }
    }

    /** The number of words. */
    public int size() {
        return ends.length;
    }

    /** Word {@code i} in file order. */
    public Entry entry(int i) {
        StringBuilder text = new StringBuilder();
        for (int at = start(i); at < ends[i]; at++) {
            text.appendCodePoint(letters[positions[at]].codePoint());
        }
        return new Entry(text.toString(), languages[i]);
    }

    private int start(int i) {
        return i == 0 ? 0 : ends[i - 1];
    }

    /**
     * The plane of each character of a query, whose own language, for its Latin
     * letters and digits, is {@code language}.
     */
    static String[] locate(int[] word, String language) throws SfiException {
        PlaneTable table = PlaneTable.shared();
        if (language == null || !table.hasLanguage(language)) {
            throw SfiException.invalidArgument("unknown language");
        }
        if (word.length < 1 || word.length > PlaneTable.MAX_WORD_LENGTH) {
            throw SfiException.invalidArgument("word must be 1-24 characters long");
        }
        String[] planes = table.planes(word, language);
        if (planes.length == 0) {
            throw SfiException.invalidArgument("unsupported character in word: "
                    + "no whitespace, controls or unassigned code points");
        }
        return planes;
    }

    /**
     * The {@code limit} (1-1000) words most similar to {@code word}, best
     * first, in the order docs/index-format.md defines.
     */
    public List<Match> search(String word, String language, int limit) throws SfiException {
        return searchCounted(word, language, limit).matches();
    }

    /** Results, and how many words had to be scored for them. */
    record Counted(List<Match> matches, int scored) {}

    Counted searchCounted(String word, String language, int limit) throws SfiException {
        int[] query = checked(word, limit);
        String[] planes = locate(query, language);
        int[][] rows = new int[query.length][letters.length];
        for (int k = 0; k < query.length; k++) {
            for (int p = 0; p < letters.length; p++) {
                rows[k][p] = Score.pair(query[k], letters[p].codePoint());
            }
        }

        Comparator<Candidate> order = (a, b) -> compare(a, b, planes);
        PriorityQueue<Candidate> best = new PriorityQueue<>(order.reversed()); // the worst on top
        int scored = 0;
        for (Blocks.Bounded b : blocks.bestFirst(rows)) {
            if (best.size() == limit && b.bound().bestFirst(best.peek().score()) > 0) {
                break; // the blocks come best first, so no later one can do better
            }
            int first = b.block() * Blocks.SIZE;
            int end = Math.min(first + Blocks.SIZE, ends.length);
            scored += end - first;
            for (int i = first; i < end; i++) {
                Candidate c = new Candidate(score(i, rows), i);
                if (best.size() < limit) {
                    best.add(c);
                } else if (order.compare(c, best.peek()) < 0) {
                    best.poll();
                    best.add(c);
                }
            }
        }
        List<Match> matches = best.stream().sorted(order).map(c -> {
            Entry e = entry(c.word());
            Score s = c.score();
            return new Match(e.word(), e.language(), s.equal(), s.near(), s.cosine(query.length));
        }).toList();
        return new Counted(matches, scored);
    }

    /** The query's characters. */
    private static int[] checked(String word, int limit) throws SfiException {
        if (limit < 1 || limit > MAX_RESULTS) {
            throw SfiException.invalidArgument("limit must be 1-1000");
        }
        if (word == null) {
            throw SfiException.invalidArgument("word must not be null");
        }
        return word.codePoints().toArray(); // a lone surrogate stays one, and is refused
    }

    /** A word with what ranks it before the ties of {@link #search}. */
    private record Typed(int mistakes, boolean otherStart, int wrong, int word) {}

    /**
     * The {@code limit} (1-1000) words that {@code word} is most likely a typing
     * of, best first: the fewest mistakes, then the same first letter, then the
     * fewest wrong letters, then as {@link #search} orders words that score the
     * same. Letters are compared without their language.
     */
    public List<TypedMatch> searchTyped(String word, String language, int limit) throws SfiException {
        int[] query = checked(word, limit);
        String[] planes = locate(query, language);
        int[] masks = new int[letters.length]; // the query positions each letter has
        for (int p = 0; p < letters.length; p++) {
            for (int k = 0; k < query.length; k++) {
                if (query[k] == letters[p].codePoint()) {
                    masks[p] |= 1 << k;
                }
            }
        }
        LetterTree sorted = tree();
        int wanted = Math.min(limit, ends.length);
        // Words with no mistakes first, then up to one, and so on, until there
        // are enough: every other word has more mistakes than all of these.
        LetterTree.Found near = sorted.within(masks, query.length, 0);
        for (int most = 1; most <= PlaneTable.MAX_WORD_LENGTH && near.size < wanted; most++) {
            near = sorted.within(masks, query.length, most);
        }

        // The cheap rules first, to leave few words for the others.
        int[] groups = new int[2 * PlaneTable.MAX_WORD_LENGTH + 2];
        int[] group = new int[near.size];
        for (int i = 0; i < near.size; i++) {
            boolean otherStart = (masks[letter(near.words[i], 0)] & 1) == 0;
            group[i] = 2 * near.mistakes[i] + (otherStart ? 1 : 0);
            groups[group[i]]++;
        }
        int worst = 0;
        for (int kept = groups[0]; kept < wanted; kept += groups[worst]) {
            worst++;
        }
        List<Typed> found = new ArrayList<>();
        for (int i = 0; i < near.size; i++) {
            if (group[i] <= worst) {
                int wrong = sorted.wrongLetters(masks, query.length, near.words[i]);
                found.add(new Typed(near.mistakes[i], (group[i] & 1) == 1, wrong, near.words[i]));
            }
        }
        found.sort(Comparator.comparingInt(Typed::mistakes)
                .thenComparing(Typed::otherStart)
                .thenComparingInt(Typed::wrong)
                .thenComparing((a, b) -> compareTies(a.word(), b.word(), planes)));
        return found.stream().limit(limit).map(t -> {
            Entry e = entry(t.word());
            return new TypedMatch(e.word(), e.language(), t.mistakes());
        }).toList();
    }

    private LetterTree tree() {
        LetterTree made = tree;
        if (made == null) {
            synchronized (this) {
                made = tree;
                if (made == null) {
                    made = new LetterTree(positions, ends);
                    tree = made;
                }
            }
        }
        return made;
    }

    private Score score(int i, int[][] rows) {
        int start = start(i);
        int length = ends[i] - start;
        int total = 0;
        for (int k = Math.min(length, rows.length) - 1; k >= 0; k--) {
            total += rows[k][positions[start + k]];
        }
        return Score.of(total, length);
    }

    /**
     * Two different words never compare equal: the same text is only listed
     * twice when its language differs.
     */
    private int compare(Candidate a, Candidate b, String[] planes) {
        int d = a.score().bestFirst(b.score());
        return d != 0 ? d : compareTies(a.word(), b.word(), planes);
    }

    /** The query's own planes first, then by code point, then by language. */
    private int compareTies(int a, int b, String[] planes) {
        int d = Integer.compare(offPlane(a, planes), offPlane(b, planes));
        if (d == 0) {
            d = compareText(a, b);
        }
        return d != 0 ? d : languages[a].compareTo(languages[b]);
    }

    /** Lined-up characters on another plane than the query's. */
    private int offPlane(int i, String[] planes) {
        int start = start(i);
        int off = 0;
        for (int k = Math.min(ends[i] - start, planes.length) - 1; k >= 0; k--) {
            if (!letters[positions[start + k]].plane().equals(planes[k])) {
                off++;
            }
        }
        return off;
    }

    /** Code point order, a prefix first. String.compareTo would put emoji before U+FFFD. */
    private int compareText(int i, int j) {
        int a = start(i);
        int b = start(j);
        for (; a < ends[i] && b < ends[j]; a++, b++) {
            int d = Integer.compare(
                    letters[positions[a]].codePoint(), letters[positions[b]].codePoint());
            if (d != 0) {
                return d;
            }
        }
        return Integer.compare(ends[i] - a, ends[j] - b);
    }
}
