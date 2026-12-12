package sfi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The decrypted stream is validated in full (spec §3, §4) even though it is
 * authenticated: these files carry a valid tag, so only the stream rules can
 * refuse them. Every failure has the one message.
 */
class StreamValidationTest {
    private static final byte[] KEY = Vectors.get().key();
    private static final int[] ABC = {'a', 'b', 'c'};

    private static void assertDamaged(SfiException.Reason reason, byte[] file) {
        SfiException e = assertThrows(SfiException.class, () -> SealedIndex.open(file, KEY));
        assertEquals(reason, e.reason());
        assertEquals(SfiException.DAMAGED, e.getMessage());
    }

    private static byte[] seal(CipherSuite suite, int words, TestSealer.Stream s) throws SfiException {
        return TestSealer.seal(suite, KEY, "en", words, s.toTrits(), new byte[12]);
    }

    private static byte[] sealAbc(CipherSuite suite, List<String> words) throws SfiException {
        return TestSealer.seal(suite, KEY, ABC, words);
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void validSmallIndexOpens(CipherSuite suite) throws SfiException {
        FlatIndex index = SealedIndex.open(sealAbc(suite, List.of("a", "cab", "ba")), KEY).index();
        assertEquals(List.of("a", "cab", "ba"), index.words());
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void alphabetMustBeStrictlyAscending(CipherSuite suite) throws SfiException {
        assertDamaged(SfiException.Reason.ALPHABET_NOT_SORTED,
                TestSealer.seal(suite, KEY, new int[] {'b', 'a'}, List.of("a")));
        assertDamaged(SfiException.Reason.ALPHABET_NOT_SORTED,
                seal(suite, 1, TestSealer.stream(new int[] {'a', 'a'}, List.of(new int[] {0}))));
    }

    @ParameterizedTest
    @ValueSource(ints = {' ', '-', '!', 0x00, 0x7f, 0xD800, 0xDFFF, 0x110000, 1_594_322, 0x0378, 0xE000, 0x2028, 0x1F600})
    void alphabetMustBeOnTheLanguagePlane(int cp) throws SfiException {
        // Sorted so that only the plane rule can fail.
        int[] alphabet = cp < 'a' ? new int[] {cp, 'a'} : new int[] {'a', cp};
        assertDamaged(SfiException.Reason.ALPHABET_OFF_PLANE,
                seal(CipherSuite.CHACHA20, 1, TestSealer.stream(alphabet, List.of(new int[] {0, 1}))));
    }

    @ParameterizedTest
    @ValueSource(ints = {'0', 'Z', 0x00E9, 0x0301, 0x20E3, 0x2135, 0x2160, 0x00B2, 0x10400, 0x4E00})
    void languagePlaneCharactersAreAccepted(int cp) throws SfiException {
        int[] alphabet = cp < 'a' ? new int[] {cp, 'a'} : new int[] {'a', cp};
        FlatIndex index = SealedIndex.open(
                seal(CipherSuite.CHACHA20, 1, TestSealer.stream(alphabet, List.of(new int[] {0, 1}))), KEY).index();
        assertEquals(2, index.word(0).codePointCount(0, index.word(0).length()));
    }

    @Test
    void fullAlphabetOf243Opens() throws SfiException {
        int[] alphabet = new int[SealedIndex.MAX_ALPHABET];
        for (int i = 0; i < alphabet.length; i++) alphabet[i] = 0x4E00 + i; // CJK ideographs (Lo)
        FlatIndex index = SealedIndex.open(seal(CipherSuite.AES_256_CTR, 1,
                TestSealer.stream(alphabet, List.of(new int[] {242, 0}))), KEY).index();
        assertEquals(new String(Character.toChars(0x4E00 + 242)) + "一", index.word(0));
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void positionMustBeInsideTheAlphabet(CipherSuite suite) throws SfiException {
        assertDamaged(SfiException.Reason.POSITION_OUT_OF_RANGE,
                seal(suite, 1, TestSealer.stream(ABC, List.of(new int[] {0, 3}))));
        assertDamaged(SfiException.Reason.POSITION_OUT_OF_RANGE,
                seal(suite, 1, TestSealer.stream(ABC, List.of(new int[] {242}))));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 23, 24})
    void wordsUpTo24CharactersOpen(int length) throws SfiException {
        String w = "ab".repeat(12).substring(0, length);
        assertEquals(List.of(w), SealedIndex.open(sealAbc(CipherSuite.CHACHA20, List.of(w)), KEY).index().words());
    }

    @ParameterizedTest
    @ValueSource(ints = {25, 26, 27})
    void wordsLongerThan24AreRefused(int length) throws SfiException {
        TestSealer.Stream s = new TestSealer.Stream().write(2, 5);
        for (int cp : ABC) s.write(cp, 13);
        s.write(length - 1, 3);
        for (int k = 0; k < length; k++) s.write(0, 5);
        assertDamaged(SfiException.Reason.WORD_TOO_LONG, seal(CipherSuite.CHACHA20, 1, s));
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void repeatedWordsAreRefused(CipherSuite suite) throws SfiException {
        assertDamaged(SfiException.Reason.DUPLICATE_WORD, sealAbc(suite, List.of("ab", "c", "ab")));
        assertDamaged(SfiException.Reason.DUPLICATE_WORD, sealAbc(suite, List.of("a", "a")));
    }

    @Test
    void prefixesAreDistinctWords() throws SfiException {
        assertEquals(List.of("ab", "a", "abc"),
                SealedIndex.open(sealAbc(CipherSuite.CHACHA20, List.of("ab", "a", "abc")), KEY).index().words());
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 4, 5, 13})
    void trailingTritsAreRefused(int extra) throws SfiException {
        TestSealer.Stream s = TestSealer.stream(ABC, List.of(new int[] {0}));
        for (int i = 0; i < extra; i++) s.write(0, 1);
        assertDamaged(SfiException.Reason.TRAILING_TRITS, seal(CipherSuite.CHACHA20, 1, s));
    }

    @Test
    void streamsEndingEarlyAreRefused() throws SfiException {
        // Inside the alphabet size, the alphabet, a word length and a position.
        assertDamaged(SfiException.Reason.STREAM_ENDS_EARLY,
                seal(CipherSuite.CHACHA20, 1, new TestSealer.Stream().write(0, 4)));
        assertDamaged(SfiException.Reason.STREAM_ENDS_EARLY,
                seal(CipherSuite.CHACHA20, 1, new TestSealer.Stream().write(1, 5).write('a', 13)));
        assertDamaged(SfiException.Reason.STREAM_ENDS_EARLY,
                seal(CipherSuite.CHACHA20, 1, new TestSealer.Stream().write(0, 5).write('a', 13).write(0, 2)));
        assertDamaged(SfiException.Reason.STREAM_ENDS_EARLY,
                seal(CipherSuite.CHACHA20, 1, new TestSealer.Stream().write(0, 5).write('a', 13).write(1, 3)
                        .write(0, 5)));
        assertDamaged(SfiException.Reason.STREAM_ENDS_EARLY,
                seal(CipherSuite.CHACHA20, 1, new TestSealer.Stream()));
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void packedBytesOf243OrMoreAreRefused(CipherSuite suite) throws SfiException {
        byte[] file = Vectors.file(suite.suiteName());
        int ctStart = 6 + 2 + 8 + 12;
        for (int value : new int[] {243, 250, 255}) {
            for (int at : new int[] {ctStart, file.length - 33}) {
                byte[] bad = file.clone();
                bad[at] = (byte) value;
                assertDamaged(SfiException.Reason.BAD_PACKING, TestSealer.retag(bad, KEY));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void nonZeroPaddingIsRefused(CipherSuite suite) throws SfiException {
        // 359 trits: the last byte holds 4 trits and one padding trit.
        byte[] file = Vectors.file(suite.suiteName());
        int last = file.length - 33;
        int b = file[last] & 0xff;
        List<Integer> paddings = new ArrayList<>();
        if (b % 3 == 0) {
            paddings.add(b + 1);
            paddings.add(b + 2);
        }
        assertEquals(2, paddings.size(), "the vector file's padding trit is zero");
        for (int p : paddings) {
            byte[] bad = file.clone();
            bad[last] = (byte) p;
            assertDamaged(SfiException.Reason.BAD_PACKING, TestSealer.retag(bad, KEY));
        }
    }

    @Test
    void paddingOfSeveralTritsIsChecked() throws SfiException {
        // A stream of 5 + 13 + 3 + 5 = 26 trits: the last byte holds 1 trit and 4 padding.
        byte[] file = TestSealer.seal(CipherSuite.CHACHA20, KEY, "en", 1,
                TestSealer.stream(new int[] {'a'}, List.of(new int[] {0})).toTrits(), new byte[12]);
        int last = file.length - 33;
        int b = file[last] & 0xff;
        assertEquals(0, b % 81, "padding trits are zero");
        for (int k = 1; k <= 4; k++) {
            byte[] bad = file.clone();
            bad[last] = (byte) (b + (int) Math.pow(3, 4 - k));
            assertDamaged(SfiException.Reason.BAD_PACKING, TestSealer.retag(bad, KEY));
        }
    }
}
