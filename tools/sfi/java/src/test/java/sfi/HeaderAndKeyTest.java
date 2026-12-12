package sfi;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Key files, master keys, suite names and the visible header. */
class HeaderAndKeyTest {
    private static final byte[] KEY = Vectors.get().key();

    static List<String> suiteNames() {
        return List.of("aes-256-ctr", "chacha20");
    }

    private static SfiException refused(byte[] file) {
        return assertThrows(SfiException.class, () -> SealedIndex.open(file, KEY));
    }

    private static void assertHeader(byte[] file, String detail) {
        SfiException e = refused(file);
        assertEquals(SfiException.Reason.INVALID_HEADER, e.reason());
        assertEquals("not a sealed index: " + detail, e.getMessage());
    }

    // --- key files ---------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"", "\n", "\r\n"})
    void keyFileAcceptsOptionalLineEnding(String ending) throws SfiException {
        byte[] text = ("07".repeat(32) + ending).getBytes(StandardCharsets.US_ASCII);
        assertArrayEquals(KEY, KeyFile.parse(text));
    }

    @Test
    void keyFileAcceptsUpperAndMixedCaseHex() throws SfiException {
        byte[] text = "aB".repeat(32).getBytes(StandardCharsets.US_ASCII);
        byte[] want = new byte[32];
        Arrays.fill(want, (byte) 0xab);
        assertArrayEquals(want, KeyFile.parse(text));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "", "\n", "0707", "07070707070707070707070707070707070707070707070707070707070707", // 62
        "070707070707070707070707070707070707070707070707070707070707070707", // 66
        "0707070707070707070707070707070707070707070707070707070707070707\n\n",
        "0707070707070707070707070707070707070707070707070707070707070707\r",
        "0707070707070707070707070707070707070707070707070707070707070707\n\r",
        "0707070707070707070707070707070707070707070707070707070707070707 ",
        " 0707070707070707070707070707070707070707070707070707070707070707",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "0x07070707070707070707070707070707070707070707070707070707070707",
        "070707070707070707070707070707070707070707070707070707070707070g",
        "070707070707070707070707070707070707070707070707070707070707070é",
    })
    void keyFileRejects(String text) {
        SfiException e = assertThrows(SfiException.class,
                () -> KeyFile.parse(text.getBytes(StandardCharsets.UTF_8)));
        assertEquals(SfiException.Reason.INVALID_KEY_FILE, e.reason());
        assertEquals("key file must hold 64 hex characters", e.getMessage());
    }

    @Test
    void keyFileRejectsNullAndOversized() {
        assertThrows(SfiException.class, () -> KeyFile.parse(null));
        byte[] big = new byte[KeyFile.MAX_BYTES + 1];
        Arrays.fill(big, (byte) '0');
        assertThrows(SfiException.class, () -> KeyFile.parse(big));
        byte[] max = Arrays.copyOf("07".repeat(32).getBytes(StandardCharsets.US_ASCII), KeyFile.MAX_BYTES);
        assertThrows(SfiException.class, () -> KeyFile.parse(max)); // trailing NULs
    }

    @Test
    void keyFileMessageNeverEchoesTheKey() {
        String secret = "07".repeat(31) + "0X";
        SfiException e = assertThrows(SfiException.class,
                () -> KeyFile.parse(secret.getBytes(StandardCharsets.US_ASCII)));
        assertTrue(!e.getMessage().contains("0707"));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 31, 33, 64})
    void masterKeyMustBe32Bytes(int length) {
        SfiException e = assertThrows(SfiException.class,
                () -> SealedIndex.open(Vectors.file("chacha20"), new byte[length]));
        assertEquals(SfiException.Reason.INVALID_ARGUMENT, e.reason());
        assertThrows(SfiException.class, () -> new SurfaceCipher(new byte[length], CipherSuite.CHACHA20));
    }

    @Test
    void nullKeyAndNullFileAreRefused() {
        assertThrows(SfiException.class, () -> SealedIndex.open(Vectors.file("chacha20"), null));
        assertThrows(SfiException.class, () -> SealedIndex.open(null, KEY));
    }

    @Test
    void suiteNamesResolve() {
        assertEquals(CipherSuite.AES_256_CTR, assertDoesNotThrow(() -> CipherSuite.byName("aes-256-ctr")));
        assertEquals(CipherSuite.CHACHA20, assertDoesNotThrow(() -> CipherSuite.byName("chacha20")));
        for (String bad : Arrays.asList("rc4", "", "ChaCha20", "aes-128-ctr", null)) {
            SfiException e = assertThrows(SfiException.class, () -> CipherSuite.byName(bad));
            assertEquals("cipher must be one of: aes-256-ctr, chacha20, aes-256-ctr-sha384, aes-256-ctr-sha512", e.getMessage());
        }
    }

    @Test
    void nonceMustBe12Bytes() throws SfiException {
        SurfaceCipher c = new SurfaceCipher(KEY, CipherSuite.CHACHA20);
        assertThrows(SfiException.class, () -> c.keystream(new byte[11]));
        assertThrows(SfiException.class, () -> c.keystream(new byte[13]));
        assertThrows(SfiException.class, () -> c.keystream(null));
    }

    // --- header ------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(ints = {0, 5, 6, 255})
    void unknownSuiteIdsAreRefused(int id) {
        byte[] file = Vectors.file("chacha20");
        file[4] = (byte) id;
        assertHeader(file, "unknown cipher suite " + id);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 3, 255})
    void otherVersionsAreRefused(int version) {
        byte[] file = Vectors.file("chacha20");
        file[3] = (byte) version;
        assertHeader(file, "unknown version " + version);
    }

    @Test
    void wrongMagic() {
        for (int i = 0; i < 3; i++) {
            byte[] file = Vectors.file("chacha20");
            file[i] = 'X';
            assertHeader(file, "wrong magic");
        }
        assertHeader(new byte[0], "wrong magic");
        assertHeader("SFI\u0002\u0002".getBytes(StandardCharsets.ISO_8859_1), "wrong magic");
    }

    @ParameterizedTest
    @MethodSource("suiteNames")
    void everyTruncationIsRefused(String suite) {
        byte[] file = Vectors.file(suite);
        for (int n = 0; n < file.length; n++) {
            SfiException e = refused(Arrays.copyOf(file, n));
            assertEquals(SfiException.Reason.INVALID_HEADER, e.reason(), "length " + n);
        }
    }

    @ParameterizedTest
    @MethodSource("suiteNames")
    void extendedFilesAreRefused(String suite) {
        byte[] file = Vectors.file(suite);
        for (int extra : new int[] {1, 2, 5, 32, 1000}) {
            assertHeader(Arrays.copyOf(file, file.length + extra), "length does not match the header");
        }
    }

    @Test
    void validSealedFileOpens() {
        assertDoesNotThrow(() -> SealedIndex.open(Vectors.file("aes-256-ctr"), KEY));
    }

    @ParameterizedTest
    @ValueSource(strings = {"de", "fra", "zz", "aaa"})
    void validLanguagesOpen(String lang) throws SfiException {
        byte[] file = sealVectorWords(lang, 7);
        assertEquals(lang, SealedIndex.open(file, KEY).language());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "e", "EN", "En", "e1", "e-", "en\n", "eé", "engl", "en ", "\u0000en"})
    void badLanguagesAreRefusedBeforeTheTag(String lang) throws SfiException {
        byte[] file = sealVectorWords(lang, 7); // validly tagged: the header check must still refuse
        assertHeader(file, "bad language");
    }

    @Test
    void wordCountBounds() throws SfiException {
        assertHeader(sealVectorWords("en", 0), "bad word count");
        assertHeader(sealVectorWords("en", SealedIndex.MAX_WORDS + 1L), "bad word count");
        assertHeader(sealVectorWords("en", 0xFFFFFFFFL), "bad word count");
        // 5,000,000 passes the header; the 7-word stream then ends early (after the tag).
        SfiException e = refused(sealVectorWords("en", SealedIndex.MAX_WORDS));
        assertEquals(SfiException.Reason.STREAM_ENDS_EARLY, e.reason());
        assertEquals(SfiException.DAMAGED, e.getMessage());
        // 8 words declared, 7 present.
        assertEquals(SfiException.Reason.STREAM_ENDS_EARLY, refused(sealVectorWords("en", 8)).reason());
        // 6 words declared, 7 present: the seventh is trailing.
        assertEquals(SfiException.Reason.TRAILING_TRITS, refused(sealVectorWords("en", 6)).reason());
    }

    @Test
    void tritCountBounds() {
        byte[] file = Vectors.file("chacha20");
        int at = 6 + 2 + 4;
        for (long trits : new long[] {SealedIndex.MAX_TRITS + 1, 0xFFFFFFFFL, 0x80000000L}) {
            byte[] bad = file.clone();
            bad[at] = (byte) (trits >>> 24);
            bad[at + 1] = (byte) (trits >>> 16);
            bad[at + 2] = (byte) (trits >>> 8);
            bad[at + 3] = (byte) trits;
            assertHeader(bad, "stroke stream too long");
        }
        byte[] bad = file.clone();
        bad[at + 3] -= 5; // one packed byte fewer than the file holds
        assertHeader(bad, "length does not match the header");
        assertEquals(615_003_164L, SealedIndex.MAX_TRITS);
    }

    private static byte[] sealVectorWords(String lang, long wordsField) throws SfiException {
        int[] alphabet = Vectors.get().alphabet().stream().mapToInt(Integer::intValue).toArray();
        List<int[]> words = Vectors.get().words().stream().map(w -> TestSealer.positions(alphabet, w)).toList();
        return TestSealer.seal(CipherSuite.CHACHA20, KEY, lang, wordsField,
                TestSealer.stream(alphabet, words).toTrits(), new byte[12]);
    }
}
