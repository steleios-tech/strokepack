package strokepack.sfi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** Search for mistyped words. */
class TypedTest {
    private static WordIndex english(String... words) throws SfiException {
        return WordIndex.build(Arrays.stream(words).map(w -> new Entry(w, "en")).toList());
    }

    private static List<String> typed(WordIndex index, String word) throws SfiException {
        return index.searchTyped(word, "en", 10).stream().map(m -> m.word() + " " + m.mistakes()).toList();
    }

    @Test
    void vectors() throws Exception {
        Map<?, ?> v = VectorsTest.load("typed-vectors.json");
        List<Entry> entries = new ArrayList<>();
        for (Object e : VectorsTest.list(v.get("entries"))) {
            List<?> pair = VectorsTest.list(e);
            entries.add(new Entry((String) pair.get(0), (String) pair.get(1)));
        }
        WordIndex opened = SealedIndex.open(VectorsTest.hex(v.get("hex")), VectorsTest.hex(v.get("key")));
        // The same words again, in the order this library stores them.
        WordIndex built = WordIndex.build(entries);
        assertTrue(VectorsTest.list(v.get("queries")).size() >= 60);
        for (Object item : VectorsTest.list(v.get("queries"))) {
            Map<?, ?> q = (Map<?, ?>) item;
            String word = (String) q.get("word");
            List<TypedMatch> want = new ArrayList<>();
            for (Object row : VectorsTest.list(q.get("ranking"))) {
                Entry e = entries.get(((Long) VectorsTest.list(row).get(0)).intValue());
                int mistakes = ((Long) VectorsTest.list(row).get(1)).intValue();
                want.add(new TypedMatch(e.word(), e.language(), mistakes));
            }
            assertEquals(opened.size(), want.size());
            for (int limit : new int[] {1, 2, 7, 50, want.size(), want.size() + 1}) {
                for (WordIndex index : List.of(opened, built)) {
                    assertEquals(want.subList(0, Math.min(limit, want.size())),
                            index.searchTyped(word, (String) q.get("language"), limit), word);
                }
            }
        }
    }

    @Test
    void aMistypedWordIsNearerThanAnotherWord() throws Exception {
        WordIndex index = english("dog", "cats");
        assertEquals("dog", index.search("cat", "en", 1).get(0).word());
        assertEquals(List.of("cats 1", "dog 3"), typed(index, "cat"));
    }

    @Test
    void mistakesThenFirstLetterThenWrongLetters() throws Exception {
        WordIndex index = english("bat", "cut", "cats", "cat", "cot", "coats", "at");
        assertEquals(List.of("cat 0", "cats 1", "cot 1", "cut 1", "at 1", "bat 1", "coats 2"),
                typed(index, "cat"));
    }

    private static void check(String word, String query, int mistakes) throws SfiException {
        assertEquals(List.of(word + " " + mistakes), typed(english(word), query));
    }

    @Test
    void edges() throws Exception {
        check("cat", "Cat", 1);
        check("caf\u00e9", "cafe", 1);
        check("caf\u00e9", "cafe\u0301", 2);
        check("\u0430", "a", 1); // Cyrillic
        check("\ud83d\udc4d\ud83c\udffd", "\ud83d\udc4d", 1); // a skin tone is one character
        check("ca", "ac", 1);
        check("abc", "ca", 3); // swapped letters are not changed again
        check("null", "nul", 1);
        check("abcdefghijklmnopqrstuvwx", "\u6f22", 24);
        check("abcdefghijklmnopqrstuvwx", "bcdefghijklmnopqrstuvwxa", 2);
        check("a", "abcdefghijklmnopqrstuvwx", 23);
    }

    private static void refused(String word, String language, int limit) throws SfiException {
        WordIndex index = english("cat");
        SfiException e = assertThrows(SfiException.class, () -> index.searchTyped(word, language, limit));
        assertEquals(SfiException.Problem.INVALID_ARGUMENT, e.problem());
    }

    @Test
    void badQueries() throws Exception {
        for (String word : new String[] {
            null, "", "a b", "a\t", "ca\0t", "\u0378", "\ud800", "a".repeat(25)}) {
            refused(word, "en", 10);
        }
        for (String language : new String[] {null, "", "xx", "EN"}) {
            refused("cat", language, 10);
        }
        for (int limit : new int[] {Integer.MIN_VALUE, -1, 0, 1001}) {
            refused("cat", "en", limit);
        }
    }

    /** Mistakes * 32 + wrong letters, from the full table. */
    private static int textbook(String query, String word) {
        int[][] table = new int[word.length() + 1][query.length() + 1];
        for (int k = 0; k <= word.length(); k++) {
            for (int i = 0; i <= query.length(); i++) {
                if (k == 0 || i == 0) {
                    table[k][i] = 32 * (k + i);
                    continue;
                }
                int wrong = word.charAt(k - 1) == query.charAt(i - 1) ? 0 : 33;
                int best = Math.min(table[k - 1][i - 1] + wrong,
                        Math.min(table[k - 1][i], table[k][i - 1]) + 32);
                if (k > 1 && i > 1 && word.charAt(k - 1) == query.charAt(i - 2)
                        && word.charAt(k - 2) == query.charAt(i - 1)) {
                    best = Math.min(best, table[k - 2][i - 2] + 32);
                }
                table[k][i] = best;
            }
        }
        return table[word.length()][query.length()];
    }

    private static String make(Random random) {
        StringBuilder out = new StringBuilder();
        for (int n = 1 + random.nextInt(24); n > 0; n--) {
            out.append("abc".charAt(random.nextInt(3)));
        }
        return out.toString();
    }

    @Test
    void sameAsTheTextbook() throws Exception {
        // Few different letters make many ways to explain each word.
        Random random = new Random(1);
        Set<String> words = new HashSet<>();
        for (int i = 0; i < 300; i++) {
            words.add(make(random));
        }
        WordIndex index = english(words.toArray(new String[0]));
        for (int n = 0; n < 200; n++) {
            String query = make(random);
            List<TypedMatch> want = words.stream()
                    .sorted(Comparator.comparingInt((String w) -> textbook(query, w) / 32)
                            .thenComparing(w -> w.charAt(0) != query.charAt(0))
                            .thenComparingInt(w -> textbook(query, w) % 32)
                            .thenComparing(Comparator.naturalOrder()))
                    .map(w -> new TypedMatch(w, "en", textbook(query, w) / 32))
                    .toList();
            assertEquals(want, index.searchTyped(query, "en", 1000), query);
        }
    }

    @Test
    void manyThreadsAtOnce() throws Exception {
        WordIndex index = english("cats", "dog");
        long right = IntStream.range(0, 64).parallel().filter(i -> {
            try {
                return index.searchTyped("cat", "en", 1).get(0).word().equals("cats");
            } catch (SfiException e) {
                return false;
            }
        }).count();
        assertEquals(64, right);
    }

    @Test
    void repeatsAreFoundThroughManyGrowths() {
        Random random = new Random(2);
        Repeats seen = new Repeats();
        Set<String> known = new HashSet<>();
        char[] positions = new char[300_000];
        int[] ends = new int[50_000];
        int used = 0;
        int count = 0;
        for (int n = 0; n < 50_000; n++) {
            int end = used;
            for (int length = 1 + random.nextInt(6); length > 0; length--) {
                positions[end++] = (char) random.nextInt(9);
            }
            boolean fresh = known.add(new String(positions, used, end - used));
            assertEquals(fresh, seen.add(count, positions, used, end, ends));
            if (fresh) {
                ends[count++] = end;
                used = end;
            }
        }
        assertTrue(count > 10_000);
    }
}
