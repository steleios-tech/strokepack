package strokepack.sfi;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import strokepack.sfi.SfiException.Problem;

/** Everything that must be refused, and the edges that must not be. */
class RefusalTest {
    private static void refused(Problem problem, String text, Executable run) {
        SfiException e = assertThrows(SfiException.class, run, text);
        assertEquals(problem, e.problem(), e.getMessage());
        assertTrue(e.getMessage().contains(text), e.getMessage());
    }

    private static WordIndex open(byte[] file) throws SfiException {
        return SealedIndex.open(file, Writer.KEY);
    }

    @ParameterizedTest
    @EnumSource
    void anyChangedBitIsRefused(Suite suite) throws Exception {
        byte[] file = Writer.sample().seal(suite, 2);
        assertEquals(List.of(new Entry("a", "en"), new Entry("ab", "en")), VectorsTest.entries(open(file)));
        for (int i = 0; i < file.length * 8; i++) {
            byte[] bad = file.clone();
            bad[i / 8] ^= (byte) (1 << i % 8);
            SfiException e = assertThrows(SfiException.class, () -> open(bad), "bit " + i);
            // Never BAD_CONTENTS: nothing may be decrypted before the tag.
            assertTrue(e.problem() == Problem.NOT_SEALED_INDEX
                    || e.problem() == Problem.WRONG_KEY_OR_DAMAGED, e.getMessage());
        }
    }

    @ParameterizedTest
    @EnumSource
    void anyOtherLengthIsRefused(Suite suite) throws Exception {
        byte[] file = Writer.sample().seal(suite, 2);
        for (int n = 0; n <= file.length + 1; n++) {
            byte[] bad = Arrays.copyOf(file, n);
            if (n != file.length) {
                refused(Problem.NOT_SEALED_INDEX, "", () -> open(bad));
            }
        }
    }

    @Test
    void wrongKeyAndDamageLookTheSame() throws Exception {
        String message = "wrong key or damaged index file";
        byte[] file = Writer.sample().seal(Suite.SHA384, 2);
        byte[] damaged = file.clone();
        damaged[30] ^= 1;
        // Relabelled, and padded so that only the other suite's tag can fail.
        byte[] relabelled = Arrays.copyOf(file, file.length + 16);
        relabelled[4] = 4;
        refused(Problem.WRONG_KEY_OR_DAMAGED, message, () -> SealedIndex.open(file, new byte[32]));
        refused(Problem.WRONG_KEY_OR_DAMAGED, message, () -> open(damaged));
        refused(Problem.WRONG_KEY_OR_DAMAGED, message, () -> open(relabelled));
        refused(Problem.INVALID_ARGUMENT, "32 bytes", () -> SealedIndex.open(file, new byte[31]));
    }

    private static byte[] u32(long n) {
        return ByteBuffer.allocate(4).putInt((int) n).array();
    }

    static Stream<Arguments> badHeaders() {
        return Stream.of(
                Stream.of(arguments(0, "sfi".getBytes(StandardCharsets.US_ASCII), "wrong magic")),
                Stream.of(0, 1, 2, 4, 255).map(b ->
                        arguments(3, new byte[] {b.byteValue()}, "unsupported version " + b)),
                Stream.of(0, 1, 2, 5, 255).map(b ->
                        arguments(4, new byte[] {b.byteValue()}, "unknown cipher suite " + b)),
                Stream.of(0L, 5_000_001L, 0xFFFFFFFFL).map(n -> arguments(5, u32(n), "bad word count")),
                Stream.of(1_000_000_001L, 0xFFFFFFFFL).map(n -> arguments(9, u32(n), "too long")),
                Stream.of(0L, 1000L, 1_000_000_000L).map(n -> arguments(9, u32(n), "length does not match"))
        ).flatMap(s -> s);
    }

    @ParameterizedTest
    @MethodSource
    void badHeaders(int at, byte[] value, String want) throws Exception {
        byte[] bad = Writer.sample().seal(Suite.SHA384, 2);
        System.arraycopy(value, 0, bad, at, value.length);
        refused(Problem.NOT_SEALED_INDEX, want, () -> SealedIndex.info(bad));
        refused(Problem.NOT_SEALED_INDEX, want, () -> open(bad));
        refused(Problem.NOT_SEALED_INDEX, "too short", () -> SealedIndex.info(Arrays.copyOf(bad, 24)));
    }

    static Stream<Arguments> badContents() {
        Writer a = Writer.start("en", 'a');
        Writer empty = Writer.empty();
        return Stream.of(
                arguments("ends early", 1, empty),
                arguments("ends early", 1, a.withoutLast()),
                arguments("ends early", 2, a.push(0, 3)),
                arguments("ends early", 5_000_000, a.push(0, 3)),
                arguments("ends early", 1, Writer.start("en", 'a', 'b').push(0, 3)),
                arguments("unknown language", 1, Writer.start("xx", 'a').push(0, 3)),
                arguments("bad language code", 1, empty.push(0, 4).push(0, 1).push(26, 3).push(0, 3)),
                arguments("bad language code", 1, empty.push(0, 4).push(2, 1)),
                arguments("not in order", 1, empty.push(1, 4).language("fr").language("en")),
                arguments("not in order", 1, empty.push(1, 4).language("en").language("en")),
                arguments("too many characters", 1, empty.push(0, 4).language("en").push(65_536, 11)),
                arguments("bad character list", 1, Writer.start("en", 0x110000)),
                arguments("bad character list", 1, Writer.start("en", 0xD800, 0xDC00)),
                arguments("bad character list", 1, Writer.start("en", 0xDFFF)),
                arguments("bad character list", 1, Writer.start("en", 'a', 'a')),
                arguments("bad character list", 1, Writer.start("en", 'b', 'a')),
                arguments("unsupported character", 1, Writer.start("en", 0).push(0, 3)),
                arguments("unsupported character", 1, Writer.start("en", ' ').push(0, 3)),
                arguments("unsupported character", 1, Writer.start("en", 0x378).push(0, 3)),
                arguments("bad language number", 1, Writer.two('a').push(2, 1).push(0, 3)),
                arguments("word is too long", 1, a.push(24, 3)),
                arguments("bad character number", 1, Writer.start("en", 'a', 'b').push(0, 3).push(2, 1)),
                arguments("repeats a word", 2, a.push(0, 3).push(0, 3)),
                // A Hindi letter has its own plane, so "en" and "fr" are the same word.
                arguments("repeats a word", 2,
                        Writer.two(0x915).push(0, 1).push(0, 3).push(1, 1).push(0, 3)),
                arguments("left over", 1, a.push(0, 3).push(0, 1)));
    }

    @ParameterizedTest
    @MethodSource("badContents")
    void signedFilesWithBadContents(String want, int words, Writer stream) throws Exception {
        for (Suite suite : Suite.values()) {
            byte[] file = stream.seal(suite, words);
            refused(Problem.BAD_CONTENTS, want, () -> open(file));
        }
    }

    @Test
    void signedFilesAtTheEdgeOpen() throws Exception {
        byte[] both = Writer.two('a').push(0, 1).push(0, 3).push(1, 1).push(0, 3).seal(Suite.SHA512, 2);
        assertEquals(List.of(new Entry("a", "en"), new Entry("a", "fr")), VectorsTest.entries(open(both)));
        byte[] longest = Writer.start("zgh", 'a').push(23, 3).seal(Suite.SHA384, 1);
        assertEquals(new Entry("a".repeat(24), "zgh"), open(longest).entry(0));
    }

    @Test
    void signedFilesWithBadPacking() throws Exception {
        Writer stream = Writer.start("en", 'a').push(0, 3);
        int trits = stream.trits().size();
        assertNotEquals(0, trits % 5, "the test needs padding");
        for (Suite suite : Suite.values()) {
            byte[] padding = stream.packed(suite);
            padding[padding.length - 1]++;
            byte[] badPadding = Writer.sign(suite, 1, trits, padding);
            refused(Problem.BAD_CONTENTS, "padding", () -> open(badPadding));
            for (int b : new int[] {243, 255}) {
                byte[] group = stream.packed(suite);
                group[0] = (byte) b;
                byte[] badGroup = Writer.sign(suite, 1, trits, group);
                refused(Problem.BAD_CONTENTS, "trit group", () -> open(badGroup));
            }
        }
    }

    /** 65,536 characters fit; a Latin letter in a second language is one too many. */
    @Test
    void tooManyLetters() throws Exception {
        WordIndex.Builder b = new WordIndex.Builder();
        int added = 0;
        for (int cp = 0; added < WordIndex.MAX_LETTERS; cp++) {
            if (PlaneTable.shared().info(cp) != null) {
                b.add(new int[] {cp}, "en");
                added++;
            }
        }
        refused(Problem.BAD_CONTENTS, "too many characters", () -> b.add(new int[] {'a'}, "fr"));
    }

    /** Java strings sort by UTF-16, which puts emoji before U+FFFD; the format does not. */
    @Test
    void tiesAreInCodePointOrder() throws Exception {
        WordIndex.Builder b = new WordIndex.Builder();
        b.add("a🚀".codePoints().toArray(), "en");
        b.add("a�".codePoints().toArray(), "en");
        List<Match> found = b.build().search("a", "en", 2);
        assertEquals(List.of("a�", "a🚀"), found.stream().map(Match::word).toList());
    }

    @Test
    void keyFiles() throws Exception {
        String hex = "0aF9".repeat(16);
        byte[] want = VectorsTest.hex(hex);
        for (String good : List.of(hex, hex.toUpperCase(Locale.ROOT), hex + "\n", hex + "\r\n")) {
            assertArrayEquals(want, KeyFile.parse(good.getBytes(StandardCharsets.UTF_8)));
        }
        for (String bad : List.of("", "\n", "\r\n", hex.substring(1), hex + "0", hex + "\n\n", hex + "\r",
                " " + hex, "0x" + hex, "﻿" + hex, hex.substring(1) + "g",
                hex.substring(2) + "а", // Cyrillic, 2 bytes
                hex + "\n" + " ".repeat(100))) {
            refused(Problem.KEY_FILE, "64 hex",
                    () -> KeyFile.parse(bad.getBytes(StandardCharsets.UTF_8)));
        }
    }

    @Test
    void badQueries() throws Exception {
        WordIndex index = open(Writer.sample().seal(Suite.SHA384, 2));
        for (int limit : new int[] {0, -1, 1001, Integer.MAX_VALUE}) {
            refused(Problem.INVALID_ARGUMENT, "limit", () -> index.search("a", "en", limit));
        }
        for (String word : new String[] {
            null, "", "a".repeat(25), "a b", "\t", "\0", "͸", "\uD800", "\uDC00\uD800"}) {
            refused(Problem.INVALID_ARGUMENT, "word", () -> index.search(word, "en", 1));
        }
        for (String language : new String[] {null, "", "xx", "EN", "math", "*latin"}) {
            refused(Problem.INVALID_ARGUMENT, "unknown language", () -> index.search("a", language, 1));
        }
        // A query may use characters the index does not hold, and 24 of two units each.
        assertEquals(2, index.search("中🚀", "en", 1000).size());
        assertEquals(2, index.search("🚀".repeat(24), "en", 1000).size());
    }

    @Test
    void exactComparison() {
        assertTrue(Score.nonnegSqrt2(0, 0));
        assertTrue(Score.nonnegSqrt2(3, -2));
        assertTrue(Score.nonnegSqrt2(-1, 1));
        assertTrue(Score.nonnegSqrt2(665_857, -470_832)); // less than 0.000001 above 0
        assertEquals(false, Score.nonnegSqrt2(-665_857, 470_832));
        assertEquals(false, Score.nonnegSqrt2(1, -1));
        assertEquals(false, Score.nonnegSqrt2(-2, 1));
        assertEquals(false, Score.nonnegSqrt2(-1, 0));
        assertEquals(-1, new Score(312, 0, 24).bestFirst(new Score(0, 0, 1)));
        assertEquals(1, new Score(0, 0, 1).bestFirst(new Score(0, 312, 24)));
        assertEquals(0, new Score(0, 0, 1).bestFirst(new Score(0, 0, 24)));
        assertEquals(0, new Score(26, 4, 4).bestFirst(new Score(13, 2, 1)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "languages en",
        "codes en\n61 7a *latin -",
        "languages en\n7a 61 *latin -",
        "languages en\n61 7a *latin -\n7a 7b special -",
        "languages en\n61 7a *greek -",
        "languages en\n61 7a  -",
        "languages en\n61 7a *latin xx",
        "languages en\n61 7a *latin",
        "languages en\n61 7a *latin - more",
        "languages en\nzz 7a *latin -",
    })
    void brokenPlaneTables(String text) {
        assertThrows(IllegalArgumentException.class, () -> new PlaneTable(text));
    }
}
