package sfi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Search: argument validation, exact integer ranking and the tie-break. */
class SearchTest {
    private static final byte[] KEY = Vectors.get().key();

    private static FlatIndex vectorIndex() throws SfiException {
        return SealedIndex.open(Vectors.file("chacha20"), KEY).index();
    }

    private static FlatIndex index(List<String> words) throws SfiException {
        int[] alphabet = words.stream().flatMapToInt(String::codePoints).distinct().sorted().toArray();
        return SealedIndex.open(TestSealer.seal(CipherSuite.CHACHA20, KEY, alphabet, words), KEY).index();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 1001, Integer.MIN_VALUE, Integer.MAX_VALUE})
    void limitOutsideOneToThousandIsRefused(int limit) throws SfiException {
        FlatIndex index = vectorIndex();
        SfiException e = assertThrows(SfiException.class, () -> index.nearest("cat", limit));
        assertEquals(SfiException.Reason.INVALID_ARGUMENT, e.reason());
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 7, 1000})
    void limitInsideOneToThousandIsAccepted(int limit) throws SfiException {
        assertEquals(Math.min(limit, 7), vectorIndex().nearest("cat", limit).size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "a b", "cat!", "😀", "\uD800", "a\uDC00", "\u0000",
        "aaaaaaaaaaaaaaaaaaaaaaaaa", "-", " "})
    void badQueriesAreRefused(String query) throws SfiException {
        FlatIndex index = vectorIndex();
        SfiException e = assertThrows(SfiException.class, () -> index.nearest(query, 5));
        assertEquals(SfiException.Reason.INVALID_ARGUMENT, e.reason());
        assertEquals("query must be 1-24 letters, marks or digits", e.getMessage());
    }

    @Test
    void nullAndHugeQueriesAreRefused() throws SfiException {
        FlatIndex index = vectorIndex();
        assertThrows(SfiException.class, () -> index.nearest(null, 5));
        assertThrows(SfiException.class, () -> index.nearest("a".repeat(1_000_000), 5));
        // 24 supplementary letters = 48 UTF-16 units: still 24 code points.
        assertEquals(7, index.nearest("𐐀".repeat(24), 7).size());
        assertThrows(SfiException.class, () -> index.nearest("𐐀".repeat(25), 7));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "1", "x1", "über", "é", "一", "𐐀",
        "aaaaaaaaaaaaaaaaaaaaaaaa"})
    void goodQueriesAreAccepted(String query) throws SfiException {
        assertEquals(7, vectorIndex().nearest(query, 7).size());
    }

    @Test
    void exactMatchRanksFirst() throws SfiException {
        for (String w : Vectors.get().words()) {
            Match top = vectorIndex().nearest(w, 1).get(0);
            assertEquals(w, top.word());
            assertEquals(13 * w.codePointCount(0, w.length()), top.m());
            assertEquals(0, top.a());
        }
    }

    @Test
    void tiesAreOrderedByCodePointsNotUtf16() throws SfiException {
        // U+FF21 < U+10400 as code points, but in UTF-16 \uD801 < Ａ.
        String supplementary = "a𐐀";
        String bmp = "aＡ";
        assertTrue(supplementary.compareTo(bmp) < 0, "UTF-16 order is the other way round");
        FlatIndex index = index(List.of(supplementary, bmp));
        List<Match> got = index.nearest("a", 2);
        assertEquals(List.of(new Match(bmp, 13, 0), new Match(supplementary, 13, 0)), got);
    }

    @Test
    void tieWithDifferentLengthsPutsThePrefixFirst() throws SfiException {
        // Query "aa": "a" scores (M 13, len 1), "aaxy" scores (M 26, len 4):
        // 4*13^2/1 = 4*26^2/4, an exact tie broken by code points: prefix first.
        FlatIndex index = index(List.of("aaxy", "a"));
        assertEquals(List.of(new Match("a", 13, 0), new Match("aaxy", 26, 0)), index.nearest("aa", 2));
        assertEquals(0, FlatScore.compare(13, 0, 1, 26, 0, 4));
    }

    @Test
    void insertionOrderDoesNotMatter() throws SfiException {
        List<String> words = Vectors.get().words();
        List<String> reversed = words.reversed();
        for (Vectors.Query q : Vectors.get().queries()) {
            assertEquals(q.top(), index(reversed).nearest(q.query(), 7));
        }
    }

    @Test
    void queryCharactersOutsideTheAlphabetAreFine() throws SfiException {
        Match top = vectorIndex().nearest("一", 1).get(0);
        assertTrue(top.m() <= 13);
    }

    // --- FlatScore ---------------------------------------------------------

    @ParameterizedTest
    @CsvSource({
        "0, 0, true", "1, 0, true", "0, 1, true", "-1, 0, false", "0, -1, false",
        "-1, 1, true", "1, -1, false", "-3, 2, false", "3, -2, true", "-2, 2, true", "2, -2, false",
        "-4, 3, true", "4, -3, false", "-17, 12, false", "17, -12, true",
        "-1414213562, 1000000000, true", "-1414213563, 1000000000, false",
        "1414213562, -1000000000, false", "1414213563, -1000000000, true",
    })
    void nonnegSqrt2(long x, long y, boolean want) {
        assertEquals(want, FlatScore.nonnegSqrt2(x, y));
        double approx = x + y * Math.sqrt(2);
        if (Math.abs(approx) > 1e-6 * Math.max(1, Math.abs(x))) {
            assertEquals(approx >= 0, want, "matches the float sign away from zero");
        }
    }

    @Test
    void nonnegSqrt2OverflowFailsLoudly() {
        assertThrows(ArithmeticException.class, () -> FlatScore.nonnegSqrt2(Long.MAX_VALUE, -1));
    }

    @Test
    void largestScoresStayExact() {
        // M, A <= 13 * 24 = 312, lengths <= 24.
        assertTrue(FlatScore.atLeast(312, 0, 24, 311, 1, 24));
        assertFalse(FlatScore.atLeast(0, 0, 1, 0, 312, 24));
        assertEquals(0, FlatScore.compare(312, 312, 24, 312, 312, 24));
        assertEquals(-1, FlatScore.compare(13, 0, 1, 0, 0, 24));
        assertEquals(1, FlatScore.compare(0, 0, 24, 13, 0, 1));
    }
}
