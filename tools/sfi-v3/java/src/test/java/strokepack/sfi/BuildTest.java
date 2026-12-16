package strokepack.sfi;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import strokepack.sfi.SfiException.Problem;

/** Building and sealing indexes, and searching them by blocks. */
class BuildTest {
    private static Map<?, ?> vectors() throws IOException {
        return VectorsTest.load("build-vectors.json");
    }

    private static List<Entry> entries(Map<?, ?> vectors) {
        return VectorsTest.list(vectors.get("entries")).stream()
                .map(VectorsTest::list)
                .map(e -> new Entry((String) e.get(0), (String) e.get(1)))
                .toList();
    }

    private static void invalid(String text, Executable run) {
        SfiException e = assertThrows(SfiException.class, run, text);
        assertEquals(Problem.INVALID_ARGUMENT, e.problem());
        assertTrue(e.getMessage().contains(text), e.getMessage());
    }

    @Test
    void filesAreTheSameAsFromAnyBuilder() throws Exception {
        Map<?, ?> v = vectors();
        WordIndex index = WordIndex.build(entries(v));
        assertEquals(v.get("words"), (long) index.size());
        assertEquals(2, VectorsTest.list(v.get("files")).size());
        for (Object item : VectorsTest.list(v.get("files"))) {
            Map<?, ?> f = (Map<?, ?>) item;
            Suite suite = Suite.byId(Math.toIntExact((Long) f.get("suite")));
            byte[] file = SealedIndex.seal(
                    index, VectorsTest.hex(v.get("key")), suite, VectorsTest.hex(v.get("nonce")));
            assertArrayEquals(VectorsTest.hex(f.get("hex")), file, suite.label());
        }
    }

    @ParameterizedTest
    @EnumSource
    void sealedFilesOpenAgain(Suite suite) throws Exception {
        WordIndex index = WordIndex.build(entries(vectors()));
        byte[] file = SealedIndex.seal(index, Writer.KEY, suite);
        byte[] again = SealedIndex.seal(index, Writer.KEY, suite);
        assertFalse(Arrays.equals(file, 13, 25, again, 13, 25), "a nonce was used twice");
        assertFalse(Arrays.equals(file, 25, file.length, again, 25, again.length));
        assertEquals(VectorsTest.entries(index), VectorsTest.entries(SealedIndex.open(file, Writer.KEY)));
    }

    /**
     * With a limit of every word nothing is skipped, so that ranking is the full
     * one. Smaller limits must give its start while scoring fewer words.
     */
    @Test
    void skippingBlocksNeverChangesAResult() throws Exception {
        List<Entry> given = entries(vectors());
        WordIndex index = WordIndex.build(given);
        int skipped = 0;
        for (int i = 0; i < given.size(); i += 9) {
            Entry e = given.get(i);
            WordIndex.Counted all = index.searchCounted(e.word(), e.language(), 1000);
            assertEquals(index.size(), all.matches().size());
            assertEquals(index.size(), all.scored());
            for (int limit : new int[] {1, 2, 10, 50, 300, 600}) {
                WordIndex.Counted found = index.searchCounted(e.word(), e.language(), limit);
                assertEquals(all.matches().subList(0, limit), found.matches());
                skipped += index.size() - found.scored();
            }
        }
        assertTrue(skipped > 0);
    }

    @Test
    void weightsOrderEveryPairExactly() {
        List<Integer> pairs = new ArrayList<>();
        for (int m = 0; m <= 13; m++) {
            for (int a = 0; a <= 13 - m; a++) {
                pairs.add(m * 1024 + a);
            }
        }
        assertEquals(105, pairs.size());
        for (int p : pairs) {
            for (int q : pairs) {
                int want = Score.of(p, 1).bestFirst(Score.of(q, 1));
                assertEquals(want, Integer.compare(Score.weight(q), Score.weight(p)));
            }
        }
    }

    @Test
    void refusals() throws Exception {
        Entry fine = new Entry("fine", "en");
        for (Entry bad : List.of(new Entry("", "en"), new Entry("a b", "en"), new Entry("a".repeat(25), "en"),
                new Entry("a", "xx"), new Entry("a", "emoji"), new Entry("a\uD800", "en"),
                new Entry(null, "en"), new Entry("a", null))) {
            invalid("entry 1: ", () -> WordIndex.build(List.of(fine, bad)));
        }
        invalid("entry 1: ", () -> WordIndex.build(Arrays.asList(fine, null)));
        invalid("at least one word", () -> WordIndex.build(List.of()));
        WordIndex index = WordIndex.build(
                List.of(new Entry("क", "fr"), new Entry("क", "en"), new Entry("क", "fr")));
        assertEquals(List.of(new Entry("क", "fr")), VectorsTest.entries(index)); // the first one wins
        invalid("32 bytes", () -> SealedIndex.seal(index, new byte[31], Suite.SHA384));
    }

    /** 65,536 characters fit; a Latin letter in a second language is one too many. */
    @Test
    void theMostLetters() throws Exception {
        List<Entry> given = new ArrayList<>();
        for (int cp = 'a'; given.size() < WordIndex.MAX_LETTERS; cp++) {
            if (PlaneTable.shared().info(cp) != null) {
                given.add(new Entry(Character.toString(cp), "en"));
            }
        }
        given.add(new Entry("ab", "en")); // nothing new
        assertEquals(WordIndex.MAX_LETTERS + 1, WordIndex.build(given).size());
        given.add(new Entry("a", "fr"));
        invalid("different characters", () -> WordIndex.build(given));
    }

    private static WordList parse(String text, String language) throws SfiException {
        return WordList.parse(text.getBytes(StandardCharsets.UTF_8), language);
    }

    @Test
    void wordLists() throws Exception {
        String a24 = "a".repeat(24);
        WordList list = parse("﻿chat\tfr\r\nchat\n\n\r\nशांति\n" + a24 + "\n" + "🚀".repeat(25), "en");
        assertEquals(List.of(new Entry("chat", "fr"), new Entry("chat", "en"), new Entry("शांति", "en"),
                new Entry(a24, "en")), list.entries());
        assertEquals(1, list.tooLong());
        assertDoesNotThrow(() -> parse("", "en"));
        invalid("line 3: unsupported character", () -> parse("fine\n\nnot fine", "en"));
        invalid("line 1: too many tabs", () -> parse("a\ten\tx", "en"));
        invalid("line 2: word must be 1-24", () -> parse("a\n\ten", "en"));
        invalid("line 1: unknown language", () -> parse("a\txx", "en"));
        invalid("line 1: unknown language", () -> parse("a\t", "en"));
        invalid("line 1: unknown language", () -> parse("a", "EN"));
        invalid("line 1: unsupported character", () -> parse("a\rb", "en"));
        invalid("not valid UTF-8", () -> WordList.parse(new byte[] {'c', (byte) 0xE9}, "en"));
    }
}
